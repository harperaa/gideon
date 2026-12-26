package canary

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/tracer"
)

const (
	// maxInputBytes is how much of one input is looked at.
	maxInputBytes = 64 << 10
	// maxHeaderValues is how many values of one header are looked at.
	maxHeaderValues = 4
)

// keyHeaders are the headers that carry nothing but a key.
var keyHeaders = []string{"X-Api-Key", "Api-Key"}

// input is one text a client sent.
type input struct {
	where string
	text  string
	// scan returns the parts of the text that can be a canary as a whole.
	scan func(text string) []string
	// search looks for canaries anywhere in the text.
	search bool
	// promptOnly leaves out every canary but the tokens of prompts.
	promptOnly bool
}

func exact(text string) []string { return []string{text} }

func scanAuthorization(text string) []string {
	scheme, credentials, _ := strings.Cut(text, " ")
	credentials = strings.TrimSpace(credentials)
	if !strings.EqualFold(scheme, "Basic") {
		return []string{credentials}
	}
	decoded, err := base64.StdEncoding.DecodeString(credentials)
	if err != nil {
		return nil
	}
	user, password, _ := strings.Cut(string(decoded), ":")
	return []string{password, user}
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
	inputs := []input{{where: tracer.CanaryHTTPPath, text: r.Path, search: true}}
	for _, value := range first(r.Header.Values("Authorization")) {
		inputs = append(inputs, input{where: tracer.CanaryHTTPHeader, text: value, scan: scanAuthorization, search: true})
	}
	for _, name := range keyHeaders {
		for _, value := range first(r.Header.Values(name)) {
			inputs = append(inputs, input{where: tracer.CanaryHTTPHeader, text: strings.TrimSpace(value), scan: exact})
		}
	}
	// A page that was opened from a url canary sends it along.
	for _, value := range first(r.Header.Values("Referer")) {
		inputs = append(inputs, input{where: tracer.CanaryHTTPHeader, text: value, search: true})
	}
	return append(inputs,
		input{where: tracer.CanaryHTTPQuery, text: r.RawQuery, search: true},
		input{where: tracer.CanaryHTTPBody, text: start(r.Body), search: true})
}

func first(values []string) []string { return values[:min(len(values), maxHeaderValues)] }

func start(body []byte) string { return string(body[:min(len(body), maxInputBytes)]) }

// MCPRequest is the part of a request to an MCP server that can carry a canary.
type MCPRequest struct {
	Header http.Header
	// Body is the start of the JSON-RPC message, as far as the decoy read it.
	Body []byte
}

// headerText returns the values of all headers, one per line.
func headerText(header http.Header) string {
	var out strings.Builder
	for _, name := range slices.Sorted(maps.Keys(header)) {
		for _, value := range first(header[name]) {
			out.WriteString(value)
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func (r MCPRequest) inputs() []input {
	method, params := "", start(r.Body)
	var message struct {
		Method string `json:"method"`
		Params any    `json:"params"`
	}
	// A message that is damaged, cut off or of another form is searched as it is.
	if json.Unmarshal(r.Body, &message) == nil {
		var texts strings.Builder
		collect(message.Params, &texts)
		method, params = message.Method, texts.String()
	}
	return []input{
		{where: tracer.CanaryMCPHeader, text: headerText(r.Header), search: true},
		{where: tracer.CanaryMCPMethod, text: method, search: true},
		{where: tracer.CanaryMCPParams, text: params, search: true},
	}
}

// collect writes every text in a JSON value to out, without the escapes of the
// format. That includes the names of fields.
func collect(value any, out *strings.Builder) {
	switch value := value.(type) {
	case string:
		out.WriteString(value)
		out.WriteByte('\n')
	case []any:
		for _, item := range value {
			collect(item, out)
		}
	case map[string]any:
		for _, name := range slices.Sorted(maps.Keys(value)) {
			collect(name, out)
			collect(value[name], out)
		}
	}
}

// place tells how a canary of a type was used when it was found somewhere. A
// type that has no meaning there does not count. A credential in an HTTP
// request is a login, whatever part of the request carries it.
func place(canaryType, where string) (string, bool) {
	if isDerived(canaryType) {
		return where, true
	}
	switch where {
	case tracer.CanaryTCPPayload, tracer.CanaryMCPHeader, tracer.CanaryMCPMethod, tracer.CanaryMCPParams:
		return where, true
	case tracer.CanaryHTTPPath:
		return where, canaryType == TypeURL
	case tracer.CanaryCommand:
		return where, canaryType == TypeAPIKey
	case tracer.CanaryHTTPHeader, tracer.CanaryHTTPQuery, tracer.CanaryHTTPBody:
		if canaryType == TypeCredential {
			return tracer.CanaryHTTPLogin, true
		}
		return where, true
	}
	return where, canaryType == TypeCredential
}
