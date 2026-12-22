package HTTP

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPersona_ServerHeader(t *testing.T) {
	config := func() parser.GideonServiceConfiguration {
		return parser.GideonServiceConfiguration{
			Protocol: "http",
			Address:  ":80",
			Commands: []parser.Command{
				{RegexStr: "^/plain$", Handler: "ok", StatusCode: 200, Methods: []string{"GET"}, Headers: []string{"Content-Type: text/plain"}},
				{RegexStr: "^/own$", Handler: "ok", StatusCode: 200, Headers: []string{"server: Jetty"}},
			},
		}
	}
	get := func(t *testing.T, svc parser.GideonServiceConfiguration, method, path string) http.Header {
		t.Helper()
		require.NoError(t, svc.CompileCommandRegex())
		recorder := httptest.NewRecorder()
		newHTTPHandler(svc, &mockTracer{})(recorder, httptest.NewRequest(method, path, nil))
		return recorder.Header()
	}

	// Without a persona nothing is added, even when serverVersion is set.
	plain := config()
	plain.ServerVersion = "nginx"
	require.NoError(t, plain.ApplyPersona(nil))
	assert.Equal(t, http.Header{"Content-Type": {" text/plain"}}, get(t, plain, "GET", "/plain"))
	assert.NotContains(t, get(t, plain, "GET", "/unmatched"), "Server")

	p, err := persona.Load("ecommerce", "", nil)
	require.NoError(t, err)
	svc := config()
	require.NoError(t, svc.ApplyPersona(p))
	assert.Equal(t, []string{p.Versions.HTTP}, get(t, svc, "GET", "/plain")["Server"])
	assert.Equal(t, []string{p.Versions.HTTP}, get(t, svc, "POST", "/plain")["Server"], "405 response")
	assert.Equal(t, []string{p.Versions.HTTP}, get(t, svc, "GET", "/unmatched")["Server"])
	assert.Equal(t, []string{" Jetty"}, get(t, svc, "GET", "/own")["Server"], "an explicit header wins")

	explicit := config()
	explicit.ServerVersion = "lighttpd/1.4"
	require.NoError(t, explicit.ApplyPersona(p))
	assert.Equal(t, []string{"lighttpd/1.4"}, get(t, explicit, "GET", "/plain")["Server"])
}

// Variables in a request are text like any other: only the configuration is
// ever rendered.
func TestPersona_RequestIsNotRendered(t *testing.T) {
	p, err := persona.Load("ecommerce", "", nil)
	require.NoError(t, err)
	svc := parser.GideonServiceConfiguration{
		Protocol: "http",
		Address:  ":80",
		Commands: []parser.Command{{RegexStr: ".*", Handler: "{{.Persona.Company}}", StatusCode: 200}},
	}
	require.NoError(t, svc.ApplyPersona(p))
	require.NoError(t, svc.CompileCommandRegex())
	tr := &mockTracer{}
	request := httptest.NewRequest("GET", "/", nil)
	request.Header.Set("User-Agent", "{{.Persona.Company}}")
	recorder := httptest.NewRecorder()
	newHTTPHandler(svc, tr)(recorder, request)
	assert.Equal(t, "Thistlecart", recorder.Body.String())
	require.Len(t, tr.events, 1)
	assert.Equal(t, "{{.Persona.Company}}", tr.events[0].UserAgent)
}
