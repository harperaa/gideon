// Package bait renders the content of decoy files, such as a .env file or a
// database dump, from templates.
//
// Templates are trusted configuration: they come from the binary or from a
// directory of the operator, and they are rendered while the configuration is
// loaded. Input of a honeypot client is never a template and never reaches one.
// The functions of a template cannot read files, the environment or the
// network, and cannot run programs.
//
// Everything that looks like a secret carries a marker that no real credential
// can have, see the Marker constants.
package bait

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"text/template/parse"

	"github.com/harperaa/gideon/v3/internal/persona"
	log "github.com/sirupsen/logrus"
)

const (
	// maxFileBytes bounds the size of a template, of a rendered file and of
	// every string that a template builds.
	maxFileBytes = 256 << 10
	// maxSteps bounds the work of one rendering: every write, every pass of a
	// loop and every generated item counts.
	maxSteps = 100_000
)

var (
	errTooLarge     = fmt.Errorf("the file is larger than %d bytes", maxFileBytes)
	errTooManySteps = fmt.Errorf("the template takes more than %d steps", maxSteps)
)

// File is a rendered bait file. It is never modified, so it can be shared
// between goroutines.
type File struct {
	// Template is the name of the template.
	Template    string
	Content     string
	ContentType string
	// CanaryIDs are the canaries in Content that a CanaryResolver provided, in
	// the order of their first use. Placeholders are not listed.
	CanaryIDs []string

	// latest is shared by all renderings of a template that uses canaries or has
	// secrets, and nil for the others.
	latest *atomic.Pointer[File]
}

// Current returns the newest rendering of the file. It differs from f only when
// a canary in the file changed. It returns nil for a nil file.
func (f *File) Current() *File {
	if f == nil || f.latest == nil {
		return f
	}
	if latest := f.latest.Load(); latest != nil {
		return latest
	}
	return f
}

// Variable returns a copy of the file, and a function that sets the content that
// Current returns for the copy from then on. The file itself does not change.
func (f *File) Variable() (file *File, set func(content string)) {
	variable := *f.Current()
	variable.latest = new(atomic.Pointer[File])
	return &variable, func(content string) {
		next := variable
		next.Content = content
		variable.latest.Store(&next)
	}
}

// Keys of the event Metadata that describe a bait file.
const (
	MetadataTemplate = "bait_template"
	MetadataCanary   = "canary_id"
)

// Metadata describes the file in the event of the client that read it. It
// returns a new map, or nil for a nil file.
func (f *File) Metadata() map[string]string {
	if f == nil {
		return nil
	}
	metadata := map[string]string{MetadataTemplate: f.Template}
	if len(f.CanaryIDs) > 0 {
		metadata[MetadataCanary] = strings.Join(f.CanaryIDs, ",")
	}
	return metadata
}

// Options configures an Engine. Every field is optional.
type Options struct {
	// Seed selects the generated values. The same seed, persona and templates
	// give the same files. Empty means a random seed.
	Seed string
	// Persona provides names and domains. Nil means an organization with the
	// names of Profile.
	Persona *persona.Persona
	// Profile has the names of the installation. Nil means that they are
	// invented from Seed. It is used only without a Persona.
	Profile *persona.Profile
	// TemplatesDirectory holds the templates of the operator.
	TemplatesDirectory string
	// Templates maps names to the text of further templates of the operator,
	// for content that is not in a directory yet.
	Templates map[string]string
	// Canaries provides the values of canaries. Nil means placeholders only.
	Canaries CanaryResolver
}

// Engine renders templates. It is safe for concurrent use.
type Engine struct {
	seed      string
	random    bool
	persona   *persona.Persona
	canaries  CanaryResolver
	templates map[string]Template
	warnOnce  sync.Once

	mu       sync.Mutex
	rendered map[string]*File
}

// fallbackPersona gives an organization to deployments that select no persona.
func (e *Engine) fallbackPersona(profile *persona.Profile) (*persona.Persona, error) {
	if profile == nil {
		template, err := persona.TemplateFor(persona.DefaultTemplate)
		if err != nil {
			return nil, err
		}
		profile = persona.Invent(e.rand("names", "company").IntN, template)
	}
	return persona.LoadFor(persona.DefaultTemplate, "", nil, profile)
}

// New returns an engine. It reads and renders the templates of the operator, so
// that a mistake in one of them is reported while the configuration is loaded.
func New(options Options) (*Engine, error) {
	e := &Engine{
		seed:      options.Seed,
		persona:   options.Persona,
		canaries:  options.Canaries,
		templates: make(map[string]Template),
		rendered:  make(map[string]*File),
	}
	if e.seed == "" {
		e.seed, e.random = rand.Text(), true
	}
	var err error
	if e.persona == nil {
		if e.persona, err = e.fallbackPersona(options.Profile); err != nil {
			return nil, err
		}
	}
	for _, t := range builtin {
		if t.source, err = readBuiltin(t); err != nil {
			return nil, err
		}
		e.templates[t.Name] = t
	}

	custom, err := readDirectory(options.TemplatesDirectory)
	if err != nil {
		return nil, fmt.Errorf("templates directory: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(options.Templates)) {
		custom = append(custom, Template{
			Name: name, Category: CategoryOperator, File: name, Description: "Template of the operator", source: options.Templates[name],
		})
	}
	for _, t := range custom {
		if _, exists := e.templates[t.Name]; exists {
			return nil, fmt.Errorf("templates directory: %s has the name of a built-in template: rename the file", t.Name+fileSuffix)
		}
		e.templates[t.Name] = t
	}
	for _, t := range custom {
		if _, err := e.Render(t.Name); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// Templates lists the available templates, the built-in ones first.
func (e *Engine) Templates() []Template {
	order := make(map[string]int, len(builtin))
	for i, t := range builtin {
		order[t.Name] = i + 1
	}
	return slices.SortedFunc(maps.Values(e.templates), func(a, b Template) int {
		i, j := order[a.Name], order[b.Name]
		switch {
		case i == 0 && j == 0:
			return strings.Compare(a.Name, b.Name)
		case i == 0:
			return 1
		case j == 0:
			return -1
		}
		return cmp.Compare(i, j)
	})
}

// WarnRandomSeed logs once that the files change with every start, unless a
// seed is set.
func (e *Engine) WarnRandomSeed() {
	if e.random {
		e.warnOnce.Do(func() {
			log.Warn("there is no install seed yet and core.bait.seed is not set: the content of bait files changes with every start")
		})
	}
}

// Render returns the file that a template gives. It renders every template at
// most once. name must come from the configuration.
func (e *Engine) Render(name string) (*File, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if file, ok := e.rendered[name]; ok {
		return file, nil
	}
	t, ok := e.templates[name]
	if !ok {
		return nil, fmt.Errorf("unknown bait template %q, available: %s", name, strings.Join(slices.Sorted(maps.Keys(e.templates)), ", "))
	}
	file, err := e.render(t)
	if err != nil {
		return nil, fmt.Errorf("bait template %q: %w", name, err)
	}
	if file.latest != nil {
		file.latest.Store(file)
	}
	e.rendered[name] = file
	return file, nil
}

func (e *Engine) render(t Template) (*File, error) {
	r := &rendering{engine: e, template: t.Name}
	parsed, err := template.New(t.Name).Option("missingkey=error").Funcs(r.functions()).Parse(t.source)
	if err != nil {
		return nil, err
	}
	for _, part := range parsed.Templates() {
		if part.Tree != nil && part.Root != nil {
			countSteps(part.Root)
			countPasses(part.Root)
		}
	}
	if err := parsed.Execute(r, e.persona.TemplateData()); err != nil {
		return nil, err
	}
	content := r.out.String()
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("the file is empty")
	}
	content += r.prompt()
	file := &File{Template: t.Name, Content: content, ContentType: contentType(t.File), CanaryIDs: r.canaries}
	if r.usesCanary {
		file.latest = new(atomic.Pointer[File])
	}
	return file, nil
}

// countSteps makes every loop in a list write an empty text on each pass, which
// rendering.Write counts. Without it, a loop with an empty body would run
// without any limit.
func countSteps(node parse.Node) {
	switch node := node.(type) {
	case *parse.ListNode:
		if node != nil {
			for _, child := range node.Nodes {
				countSteps(child)
			}
		}
	case *parse.IfNode:
		countSteps(node.List)
		countSteps(node.ElseList)
	case *parse.WithNode:
		countSteps(node.List)
		countSteps(node.ElseList)
	case *parse.RangeNode:
		countSteps(node.List)
		countSteps(node.ElseList)
		countPasses(node.List)
	}
}

func countPasses(list *parse.ListNode) {
	list.Nodes = slices.Insert(list.Nodes, 0, parse.Node(&parse.TextNode{NodeType: parse.NodeText}))
}
