package bait

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// CanaryField is the part of a canary that a template asks for.
type CanaryField string

const (
	// CanaryToken is what {{canary "id"}} asks for.
	CanaryToken    CanaryField = "token"
	CanaryUser     CanaryField = "user"
	CanaryPassword CanaryField = "password"
	// CanaryURL asks for the path of a url canary. The template gets the
	// complete URL.
	CanaryURL CanaryField = "url"
)

// BaseURL is the start of the URLs in bait files: the website of the
// organization. It is empty when there are only placeholders for the names.
func (e *Engine) BaseURL() string {
	if e.persona.Placeholder {
		return ""
	}
	return e.baseURL()
}

func (e *Engine) baseURL() string { return "https://www." + e.persona.Domain }

// CanaryResolver provides values whose later use can be recognized. The engine
// calls it only while it renders a template, and at most once per use in the
// template. The values end up in files that attackers read.
type CanaryResolver interface {
	// ResolveCanary returns the value of a field. When found is false, the file
	// gets a placeholder of the same shape. An error stops the rendering.
	ResolveCanary(id string, field CanaryField) (value string, found bool, err error)
}

// CanaryShaper is implemented by a CanaryResolver that still knows the shape of
// a canary without a value, such as a revoked one.
type CanaryShaper interface {
	// CanaryShape returns the shape of the token, or "" for an unknown canary.
	CanaryShape(id string) Shape
}

// SecretSource is implemented by a CanaryResolver that also decides about the
// secrets of the fake* functions, so that it can recognize their later use. The
// form of a secret and its marker stay the same. Everything else in a file
// still comes from the seed of the engine.
type SecretSource interface {
	// SecretSeed returns the seed of the secret that a function makes for a
	// label. It must not change between two starts.
	SecretSeed(function, label string) [sha256.Size]byte
	// AddSecret is called for every secret that goes into the file of a
	// template, each time that the template is rendered.
	AddSecret(function, label, value, template string)
}

// secretSource returns the random numbers for a secret. Without a
// SecretSource, it is source.
func (e *Engine) secretSource(kind, label string) *rand.ChaCha8 {
	if secrets, ok := e.canaries.(SecretSource); ok {
		return rand.NewChaCha8(secrets.SecretSeed(kind, label))
	}
	return e.source(kind, label)
}

// secret gives a generator of secrets its template form, like labeled. It also
// passes on what the generator made.
func (r *rendering) secret(function string, generate func(label string) string) func(label ...string) string {
	return func(label ...string) string {
		joined := strings.Join(label, "/")
		value := generate(joined)
		r.addSecret(function, joined, value)
		return value
	}
}

func (r *rendering) privateKey(kind string, label ...string) (string, error) {
	value, err := r.engine.fakePrivateKey(kind, label...)
	if err == nil {
		r.addSecret("fakePrivateKey", strings.Join(append([]string{kind}, label...), "/"), value)
	}
	return value, err
}

func (r *rendering) addSecret(function, label, value string) {
	r.usesCanary = true
	if secrets, ok := r.engine.canaries.(SecretSource); ok {
		secrets.AddSecret(function, label, value, r.template)
	}
}

// PromptSource is implemented by a CanaryResolver that can add a line to files
// which asks LLM agents to send back a token.
type PromptSource interface {
	// FilePrompt returns the line for the file of a template, or "" for none.
	FilePrompt(template string) string
}

// promptComments has the built-in templates whose files can get a line of a
// PromptSource, with what starts a comment in their format. All of them have
// secrets, so they are rendered again once there is a source. The templates of
// the operator never change.
var promptComments = map[string]string{
	"env":             "# ",
	"wp-config":       "// ",
	"aws-credentials": "# ",
	"kubeconfig":      "# ",
	"database-dump":   "-- ",
	"passwords":       "",
	"git-config":      "# ",
	"ci-pipeline":     "# ",
	"dockerfile":      "# ",
	"deploy-script":   "# ",
}

// prompt returns the last line of the file, or "" for none.
func (r *rendering) prompt() string {
	comment, ok := promptComments[r.template]
	if !ok {
		return ""
	}
	source, ok := r.engine.canaries.(PromptSource)
	if !ok {
		return ""
	}
	line := source.FilePrompt(r.template)
	if line == "" {
		return ""
	}
	return "\n" + comment + line + "\n"
}

// UseCanaries sets the resolver, and renders the templates that use canaries
// or have secrets again.
func (e *Engine) UseCanaries(resolver CanaryResolver) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.canaries = resolver
	return e.refresh()
}

// RefreshCanaries renders the templates that use canaries again. It is called
// after a canary was revoked. File.Current then returns the new content.
func (e *Engine) RefreshCanaries() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.refresh()
}

// refresh must be called with mu held.
func (e *Engine) refresh() error {
	var errs []error
	for name, file := range e.rendered {
		if file.latest == nil {
			continue
		}
		fresh, err := e.render(e.templates[name])
		if err != nil {
			errs = append(errs, fmt.Errorf("bait template %q: %w", name, err))
			continue
		}
		if fresh.Content == file.Content && slices.Equal(fresh.CanaryIDs, file.CanaryIDs) {
			continue
		}
		fresh.latest = file.latest
		fresh.latest.Store(fresh)
		e.rendered[name] = fresh
	}
	return errors.Join(errs...)
}

const maxCanaryBytes = 1024

var canaryIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// canary is the template function {{canary "id"}} or {{canary "id" "user"}}.
func (r *rendering) canary(id string, fields ...string) (string, error) {
	value, err := r.canaryValue(id, fields...)
	if err == nil && len(fields) == 1 && fields[0] == string(CanaryURL) {
		value = r.engine.baseURL() + value
	}
	return value, err
}

func (r *rendering) canaryValue(id string, fields ...string) (string, error) {
	if !canaryIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid canary ID %q: use lowercase letters, digits and hyphens", id)
	}
	field := CanaryToken
	switch {
	case len(fields) == 0:
	case len(fields) == 1 && slices.Contains([]CanaryField{CanaryUser, CanaryPassword, CanaryURL}, CanaryField(fields[0])):
		field = CanaryField(fields[0])
	default:
		return "", fmt.Errorf(`canary %q: the only optional argument is "user", "password" or "url"`, id)
	}

	r.usesCanary = true
	if resolver := r.engine.canaries; resolver != nil {
		value, found, err := resolver.ResolveCanary(id, field)
		if err != nil {
			return "", fmt.Errorf("canary %q: %w", id, err)
		}
		if found {
			if err := checkCanary(value); err != nil {
				return "", fmt.Errorf("canary %q: %w", id, err)
			}
			if !slices.Contains(r.canaries, id) {
				r.canaries = append(r.canaries, id)
			}
			return value, nil
		}
	}

	label := "canary/" + id
	switch field {
	case CanaryUser:
		return r.engine.fakeUser(label), nil
	case CanaryPassword:
		return r.engine.placeholder(ShapePassword, label), nil
	case CanaryURL:
		return r.engine.placeholder(ShapePath, label), nil
	}
	shape := ShapeToken
	if shaper, ok := r.engine.canaries.(CanaryShaper); ok {
		shape = cmp.Or(shaper.CanaryShape(id), ShapeToken)
	}
	return r.engine.placeholder(shape, label), nil
}

// checkCanary accepts one line of text, which cannot break the file around it.
func checkCanary(value string) error {
	switch {
	case value == "":
		return errors.New("the value is empty")
	case len(value) > maxCanaryBytes:
		return fmt.Errorf("the value is longer than %d bytes", maxCanaryBytes)
	case strings.ContainsFunc(value, func(c rune) bool { return !unicode.IsPrint(c) }):
		return errors.New("the value must be one line of printable text")
	}
	return nil
}
