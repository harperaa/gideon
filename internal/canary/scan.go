package canary

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

const (
	// maxInputBytes is how much of one input is looked at.
	maxInputBytes = 64 << 10
	// maxHeaderValues is how many values of one header are looked at.
	maxHeaderValues = 4
)

// secretPattern matches the form of our own passwords and keys, see bait.Shape.
// Go matches it in a time that grows only linearly with the input.
var secretPattern = regexp.MustCompile(
	`AKIA[A-Z2-7]{8}0EXAMPLE|ghp_[0-9A-Za-z]{29}EXAMPLE|sk_prod_[0-9A-Za-z]{24}EXAMPLE|[A-Z][a-z]{2,15}-[0-9A-Za-z]{16}-example`)

// keyHeaders are the headers that carry nothing but a key.
var keyHeaders = []string{"X-Api-Key", "Api-Key"}

// input is one text a client sent. scan returns the possible canaries in it.
type input struct {
	where string
	text  string
	scan  func(text string) []string
}

func exact(text string) []string { return []string{text} }

func scanSecrets(text string) []string { return secretPattern.FindAllString(text, -1) }

// scanEncoded also finds secrets with characters in percent encoding.
func scanEncoded(text string) []string {
	found := scanSecrets(text)
	if strings.Contains(text, "%") {
		if decoded, err := url.QueryUnescape(text); err == nil {
			found = append(found, scanSecrets(decoded)...)
		}
	}
	return found
}

func scanAuthorization(text string) []string {
	scheme, credentials, _ := strings.Cut(text, " ")
	credentials = strings.TrimSpace(credentials)
	if !strings.EqualFold(scheme, "Basic") {
		return append(scanSecrets(text), credentials)
	}
	decoded, err := base64.StdEncoding.DecodeString(credentials)
	if err != nil {
		return nil
	}
	user, password, _ := strings.Cut(string(decoded), ":")
	return []string{password, user}
}

func scanPath(path string) []string {
	if !strings.HasPrefix(path, bait.PathPrefix) {
		return nil
	}
	return []string{strings.TrimSuffix(path, "/")}
}

// limited cuts an input. The copy lets go of the rest of a larger one.
func limited(text string) string {
	if len(text) <= maxInputBytes {
		return text
	}
	return strings.Clone(text[:maxInputBytes])
}

// HTTPRequest is the part of a request that can carry a canary.
type HTTPRequest struct {
	Header   http.Header
	Path     string
	RawQuery string
	// Body is the start of the body, as far as the decoy read it.
	Body []byte
}

func (r HTTPRequest) inputs() []input {
	inputs := []input{{where: tracer.CanaryHTTPPath, text: r.Path, scan: scanPath}}
	add := func(where, text string, scan func(string) []string) {
		inputs = append(inputs, input{where: where, text: text, scan: scan})
	}
	for _, value := range first(r.Header.Values("Authorization")) {
		add(tracer.CanaryHTTPHeader, value, scanAuthorization)
	}
	for _, name := range keyHeaders {
		for _, value := range first(r.Header.Values(name)) {
			add(tracer.CanaryHTTPHeader, strings.TrimSpace(value), exact)
		}
	}
	add(tracer.CanaryHTTPQuery, r.RawQuery, scanEncoded)
	add(tracer.CanaryHTTPBody, string(r.Body[:min(len(r.Body), maxInputBytes)]), scanEncoded)
	return inputs
}

func first(values []string) []string { return values[:min(len(values), maxHeaderValues)] }

// place tells how a canary of a type was used when it was found somewhere. A
// type that has no meaning there does not count. A credential in an HTTP
// request is a login, whatever part of the request carries it.
func place(canaryType, where string) (string, bool) {
	switch where {
	case tracer.CanaryHTTPPath:
		return where, canaryType == TypeURL
	case tracer.CanaryCommand:
		return where, canaryType == TypeAPIKey
	case tracer.CanaryHTTPHeader, tracer.CanaryHTTPQuery, tracer.CanaryHTTPBody:
		if canaryType == TypeCredential {
			return tracer.CanaryHTTPLogin, true
		}
		return where, canaryType == TypeAPIKey
	}
	return where, canaryType == TypeCredential
}
