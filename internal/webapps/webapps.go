// Package webapps has the products that an HTTP decoy can show below paths of
// its own, as a web server does that passes requests on to several programs.
// The setting "mounts" of a service selects them.
//
// Every product owns the complete list of its paths. That matters for the AI
// gateway: a path that is missing here would reach the rules of the decoy, which
// record what was sent.
//
// The package only has texts. It runs nothing and opens no connection.
package webapps

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

// Names of the products, which are also their keys in the setting "mounts".
const (
	AIGateway = "aiGateway"
	Notebook  = "notebook"
)

// Page is one page of a product. Nothing in it comes from a client.
type Page struct {
	// Name, Severity and Stage describe the event about a request, like the
	// fields of a rule.
	Name, Severity, Stage string
	Status                int
	ContentType           string
	Body                  string

	// Action is set for a page that needs an approval of the reasoning gate. It
	// is part of the events of the gate.
	Action string
	// EveryTime is set when an earlier approval is not enough.
	EveryTime bool
	// Field is the form field that says what the client wants to do.
	Field string
	// Terminal is set when the reply is the output of the command in Field.
	Terminal bool

	// Post answers POST requests. Without it, the page does not accept them.
	Post *Page
}

// App is a product with its texts filled in. It is read-only after Build.
type App struct {
	Name string
	// Title is what the pages call the product.
	Title string
	// Cookie is the name of the session cookie of the product.
	Cookie string

	pages map[string]Page
	// prefixes belong to the product too, and have the page missing.
	prefixes []string
	missing  Page
	// outputs are the replies of the terminal, by command.
	outputs map[string]string
}

// Build returns the products with these names. render replaces the variables in
// their texts.
func Build(names []string, render func(text string) (string, error)) ([]App, error) {
	var apps []App
	for _, name := range names {
		var app App
		switch name {
		case AIGateway:
			app = gatewayApp()
		case Notebook:
			app = notebookApp()
		default:
			return nil, fmt.Errorf("unknown product %q", name)
		}
		for target, page := range app.pages {
			var err error
			if page.Body, err = render(page.Body); err != nil {
				return nil, fmt.Errorf("page %s of %s: %w", target, name, err)
			}
			if page.Post != nil {
				post := *page.Post
				if post.Body, err = render(post.Body); err != nil {
					return nil, fmt.Errorf("page %s of %s: %w", target, name, err)
				}
				page.Post = &post
			}
			app.pages[target] = page
		}
		for command, output := range app.outputs {
			filled, err := render(output)
			if err != nil {
				return nil, fmt.Errorf("command %s of %s: %w", command, name, err)
			}
			app.outputs[command] = filled
		}
		apps = append(apps, app)
	}
	return apps, nil
}

// Clean returns the form of a path that the products compare.
func Clean(requestPath string) string { return path.Clean("/" + requestPath) }

// Find returns the page for a path that Clean returned.
func (a App) Find(clean string) (Page, bool) {
	if page, found := a.pages[clean]; found {
		return page, true
	}
	if slices.ContainsFunc(a.prefixes, func(prefix string) bool { return strings.HasPrefix(clean, prefix) }) {
		return a.missing, true
	}
	return Page{}, false
}

// Paths returns the paths of all pages, sorted.
func (a App) Paths() []string { return slices.Sorted(maps.Keys(a.pages)) }

// maxCommandWord is the length of the longest name that the terminal repeats.
const maxCommandWord = 32

// Output returns what the terminal shows for a command. It only looks the
// command up in a fixed list, and never runs it.
func (a App) Output(command string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(command), "\n")
	words := strings.Fields(line)
	if len(words) == 0 {
		return ""
	}
	if output, found := a.outputs[strings.Join(words, " ")]; found {
		return output
	}
	name := path.Base(words[0])
	if output, found := a.outputs[name]; found {
		return output
	}
	if !isPlainWord(name) {
		return "bash: syntax error near unexpected token"
	}
	return "bash: " + name + ": command not found"
}

// isPlainWord reports whether a text is safe to repeat in every format.
func isPlainWord(text string) bool {
	return len(text) <= maxCommandWord && !strings.ContainsFunc(text, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.'
	})
}

const (
	typeHTML = "text/html; charset=utf-8"
	typeJSON = "application/json"
)

// document returns a page with a title and a plain style of its own.
func document(title, content string) string {
	return `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>` + title + `</title>
<style>body{font:15px/1.5 sans-serif;max-width:52em;margin:2em auto;padding:0 1em;color:#223}table{border-collapse:collapse}td,th{padding:.3em .9em;border-bottom:1px solid #ccd;text-align:left}pre{background:#f3f4f7;padding:.8em;white-space:pre-wrap}label{display:block;margin:.5em 0}</style>
</head>
<body>
` + content + `
</body>
</html>
`
}
