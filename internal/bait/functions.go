package bait

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"strings"
	"text/template"

	"github.com/harperaa/gideon/v3/internal/persona"
)

// rendering is the state of one execution of a template. It is also the writer
// that the template writes to, so that it can enforce the limits.
type rendering struct {
	engine   *Engine
	out      bytes.Buffer
	steps    int
	canaries []string
	// usesCanary is set when the template asked for a canary, active or not, or
	// for a secret, which can become one.
	usesCanary bool
	// template is the name of the template.
	template string
}

func (r *rendering) Write(p []byte) (int, error) {
	if err := r.spend(1); err != nil {
		return 0, err
	}
	if r.out.Len()+len(p) > maxFileBytes {
		return 0, errTooLarge
	}
	return r.out.Write(p)
}

func (r *rendering) spend(steps int) error {
	r.steps += steps
	if r.steps > maxSteps {
		return errTooManySteps
	}
	return nil
}

// functions is everything that a template can call besides the operators of
// text/template (and, or, not, eq, len, index, slice and the like). None of
// them reads anything but its arguments, the persona and the seed.
func (r *rendering) functions() template.FuncMap {
	e := r.engine
	return template.FuncMap{
		// Secrets that are fake by construction.
		"fakeAWSKey":       r.secret("fakeAWSKey", e.fakeAWSKey),
		"fakeAWSSecret":    r.secret("fakeAWSSecret", e.fakeAWSSecret),
		"fakePassword":     r.secret("fakePassword", e.fakePassword),
		"fakePasswordHash": r.secret("fakePasswordHash", e.fakePasswordHash),
		"fakeToken":        r.secret("fakeToken", e.fakeToken),
		"fakeGitHubToken":  r.secret("fakeGitHubToken", e.fakeGitHubToken),
		"fakeJWT":          r.secret("fakeJWT", e.fakeJWT),
		"fakePrivateKey":   r.privateKey,
		"fakeCertificate":  r.secret("fakeCertificate", e.fakeCertificate),
		"canary":           r.canary,

		// The organization and its people.
		"admin":       e.admin,
		"people":      func(n int) ([]persona.Employee, error) { return counted(r, n, maxPeople, e.people) },
		"contacts":    func(n int) ([]Contact, error) { return counted(r, n, maxPeople, e.contacts) },
		"departments": e.departments,
		"host":        e.host,
		"slug":        e.slug,
		"region":      labeled(e.region),

		// Values that are no secrets.
		"hex":    e.hex,
		"docIP":  labeled(e.docIP),
		"phone":  labeled(e.phone),
		"number": e.number,
		"money":  e.money,
		"pick":   e.pick,
		"date":   e.date,
		"seq":    func(n int) ([]int, error) { return counted(r, n, maxSequence, sequence) },
		"add":    func(a, b int) int { return a + b },

		// Text. These also replace the functions of text/template with the same
		// name, to bound the size of what they return.
		"base64":    limited(func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }),
		"sqlString": limited(func(s string) string { return "'" + sqlEscaper.Replace(s) + "'" }),
		"csv":       limited(csvField),
		"words":     strings.Fields,
		"print":     limitedPrint(fmt.Sprint),
		"println":   limitedPrint(fmt.Sprintln),
		"html":      limitedPrint(template.HTMLEscaper),
		"printf": func(format string, args ...any) (string, error) {
			return checkSize(fmt.Sprintf(format, args...))
		},

		// Built into text/template, but not needed.
		"call":     unavailable("call"),
		"js":       unavailable("js"),
		"urlquery": unavailable("urlquery"),
	}
}

// labeled gives a generator its template form, in which the label is optional.
func labeled(generate func(label string) string) func(label ...string) string {
	return func(label ...string) string { return generate(strings.Join(label, "/")) }
}

// counted calls generate for at most limit items, and counts every item.
func counted[T any](r *rendering, n, limit int, generate func(n int) []T) ([]T, error) {
	if n < 0 || n > limit {
		return nil, fmt.Errorf("%d is not a number from 0 to %d", n, limit)
	}
	if err := r.spend(n); err != nil {
		return nil, err
	}
	return generate(n), nil
}

func checkSize(s string) (string, error) {
	if len(s) > maxFileBytes {
		return "", errTooLarge
	}
	return s, nil
}

func limited(convert func(string) string) func(string) (string, error) {
	return func(s string) (string, error) { return checkSize(convert(s)) }
}

func limitedPrint(format func(...any) string) func(...any) (string, error) {
	return func(args ...any) (string, error) { return checkSize(format(args...)) }
}

func unavailable(name string) func(...any) (string, error) {
	return func(...any) (string, error) {
		return "", errors.New("the function " + name + " is not available in bait templates")
	}
}

const maxSequence = 10_000

func sequence(n int) []int {
	items := make([]int, n)
	for i := range items {
		items[i] = i
	}
	return items
}

var sqlEscaper = strings.NewReplacer(`\`, `\\`, `'`, `''`)

// csvField quotes a value where the format needs it.
func csvField(s string) string {
	var out strings.Builder
	w := csv.NewWriter(&out)
	// A strings.Builder does not fail.
	_ = w.Write([]string{s})
	w.Flush()
	return strings.TrimSuffix(out.String(), "\n")
}
