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
		body, contentType := errorPage(http.StatusNotFound, server, persona.Request{Host: "www.corp.test", Port: 8080})
		assert.Equal(t, want.contains == apache, strings.Contains(body, "<address>"+server+" Server at www.corp.test Port 8080</address>"), server)
		assert.Contains(t, body, "<title>404 Not Found</title>", server)
		assert.Contains(t, body, want.contains, server)
		assert.Equal(t, want.contentType, contentType, server)
		assert.NotContains(t, body, "404 Not Found!", server)
	}
}

// Error pages name the host that the client asked for, like Apache does, and
// never repeat anything that is not a host name or an address.
func TestHostHeader(t *testing.T) {
	plugin.Register(&failingHostPlugin{})
	const variables = "<address>Apache Server at {{.Request.Host}} Port {{.Request.Port}}</address>"
	p, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	headers := []string{"Server: Apache", "X-Host: {{.Request.Host}}"}
	services := map[string]parser.GideonServiceConfiguration{
		"static handler": {Live: p.Live(), FallbackCommand: parser.Command{Handler: variables, StatusCode: 404, Headers: headers}},
		"failed plugin":  {Live: p.Live(), FallbackCommand: parser.Command{Plugin: "http-test-host-err", Headers: headers}},
	}
	for host, want := range map[string]string{
		"www.corp.test":             "www.corp.test Port 80",
		"WWW.corp.test:8080":        "www.corp.test Port 8080",
		"203.0.113.7":               "203.0.113.7 Port 80",
		"[2001:db8::1]:81":          "[2001:db8::1] Port 81",
		"":                          p.FQDN + " Port 80",
		"a\r\nSet-Cookie: x=1":      p.FQDN + " Port 80",
		"<script>alert(1)</script>": p.FQDN + " Port 80",
		`"><img src=x>`:             p.FQDN + " Port 80",
		"{{.Persona.Company}}":      p.FQDN + " Port 80",
		strings.Repeat("a", 5000):   p.FQDN + " Port 80",
	} {
		for name, svc := range services {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Host = host
			recorder := httptest.NewRecorder()
			newHTTPHandler(svc, &mockTracer{})(recorder, request)
			assert.Contains(t, recorder.Body.String(), "<address>Apache Server at "+want+"</address>", "%s: %.40q", name, host)
			sent, _, _ := strings.Cut(want, " Port ")
			// A configured header keeps only its text up to a second colon.
			sent, _, _ = strings.Cut(sent, ":")
			assert.Equal(t, sent, strings.TrimSpace(recorder.Header().Get("X-Host")), "%s: %.40q", name, host)
			assert.Empty(t, recorder.Header().Get("Set-Cookie"))
		}
	}
	assert.Equal(t, "X-Host: {{.Request.Host}}", headers[1], "the configuration is not modified")
}

// failingHostPlugin has its own name, because a name can be registered once.
type failingHostPlugin struct{ testCommandPluginError }

func (*failingHostPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{Name: "http-test-host-err"}
}

func TestErrorResponse_KeepsOnlyMatchingHeaders(t *testing.T) {
	headers := []string{"content-type: application/json", "Content-Length: 5", "Server: nginx/1.24.0", "X-Test: 1"}
	resp := errorResponse(parser.GideonServiceConfiguration{}, headers, http.StatusNotFound, httptest.NewRequest(http.MethodGet, "/", nil))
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
	body, contentType := errorPage(http.StatusNotFound, "", persona.Request{})
	assert.Equal(t, http.StatusNotFound, recorder.Code)
	assert.Equal(t, body, recorder.Body.String())
	assert.Equal(t, contentType, strings.TrimSpace(recorder.Header().Get("Content-Type")))
}
