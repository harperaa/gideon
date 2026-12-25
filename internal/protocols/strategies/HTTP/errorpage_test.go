package HTTP

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErrorPage_MatchesTheServer(t *testing.T) {
	const (
		apache = "The requested URL was not found on this server."
		nginx  = "<hr><center>"
	)
	for server, want := range map[string]struct{ contains, contentType string }{
		"Apache/2.4.52 (Ubuntu)": {apache, "text/html; charset=iso-8859-1"},
		"Apache":                 {apache, "text/html; charset=iso-8859-1"},
		"nginx/1.24.0":           {nginx + "nginx/1.24.0</center>", "text/html"},
		"nginx":                  {nginx + "nginx</center>", "text/html"},
		"nginx/<b>":              {nginx + "nginx/&lt;b&gt;</center>", "text/html"},
		"openresty/1.21":         {nginx + "openresty/1.21</center>", "text/html"},
		"Apache-Coyote/1.1":      {"<h1>404 Not Found</h1>", "text/html; charset=utf-8"},
		"":                       {"<h1>404 Not Found</h1>", "text/html; charset=utf-8"},
	} {
		body, contentType := errorPage(http.StatusNotFound, server)
		assert.Contains(t, body, "<title>404 Not Found</title>", server)
		assert.Contains(t, body, want.contains, server)
		assert.Equal(t, want.contentType, contentType, server)
		assert.NotContains(t, body, "404 Not Found!", server)
	}
}

func TestErrorResponse_KeepsOnlyMatchingHeaders(t *testing.T) {
	headers := []string{"content-type: application/json", "Content-Length: 5", "Server: nginx/1.24.0", "X-Test: 1"}
	resp := errorResponse(parser.GideonServiceConfiguration{}, headers, http.StatusNotFound)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Equal(t, []string{"Server: nginx/1.24.0", "X-Test: 1", "Content-Type:text/html"}, resp.Headers)
	assert.Contains(t, resp.Body, "nginx/1.24.0")
	assert.Equal(t, "content-type: application/json", headers[0], "the configuration is not modified")
}

// failingPagePlugin has its own name, because a name can be registered once.
type failingPagePlugin struct{ testCommandPluginError }

func (*failingPagePlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{Name: "http-test-page-err"}
}

// A client sees the page of the advertised server when a plugin fails.
func TestHTTPHandler_PluginFailurePage(t *testing.T) {
	plugin.Register(&failingPagePlugin{})
	get := func(svc parser.GideonServiceConfiguration) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		newHTTPHandler(svc, &mockTracer{})(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
		assert.Equal(t, http.StatusInternalServerError, recorder.Code)
		return recorder
	}

	recorder := get(parser.GideonServiceConfiguration{FallbackCommand: parser.Command{
		Plugin: "http-test-page-err", StatusCode: 200, Headers: []string{"Server: Apache/2.4.52 (Ubuntu)", "Content-Type: application/json"},
	}})
	assert.Equal(t, []string{"text/html; charset=iso-8859-1"}, recorder.Header()["Content-Type"])
	assert.Contains(t, recorder.Body.String(), "<h1>Internal Server Error</h1>")

	p, err := persona.Load("startup", "", nil)
	require.NoError(t, err)
	recorder = get(parser.GideonServiceConfiguration{
		Persona: p, ServerVersion: "nginx/1.24.0", FallbackCommand: parser.Command{Plugin: "http-test-page-err"},
	})
	assert.Equal(t, "nginx/1.24.0", recorder.Header().Get("Server"))
	assert.Contains(t, recorder.Body.String(), "<center>nginx/1.24.0</center>")
}

func TestShippedMethodExample_NotFoundPage(t *testing.T) {
	svc, ok := loadServices(t, "../../../../configurations/services")["http-methods-8081"]
	require.True(t, ok)
	recorder := httptest.NewRecorder()
	newHTTPHandler(svc, &mockTracer{})(recorder, httptest.NewRequest(http.MethodGet, "/missing", nil))
	body, contentType := errorPage(http.StatusNotFound, "")
	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Equal(t, body, recorder.Body.String())
	assert.Equal(t, contentType, strings.TrimSpace(recorder.Header().Get("Content-Type")))
}
