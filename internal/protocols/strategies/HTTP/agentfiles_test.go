package HTTP

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func agentFiles(t *testing.T) []bait.AgentFile {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	files, err := engine.AgentFiles()
	require.NoError(t, err)
	return files.Web
}

func agentService(t *testing.T, commands ...parser.Command) parser.GideonServiceConfiguration {
	t.Helper()
	svc := parser.GideonServiceConfiguration{Protocol: "http", Address: ":80", Description: "web decoy", Commands: commands}
	require.NoError(t, svc.CompileCommandRegex())
	return svc
}

// ask sends one request to a service with these agent files.
func ask(svc parser.GideonServiceConfiguration, files []bait.AgentFile, method, target string) (*httptest.ResponseRecorder, []tracer.Event) {
	tr := &mockTracer{}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(method, target, strings.NewReader("x=1"))
	request.Host = "decoy-under-test.example:8443"
	serveAgentFiles(newHTTPHandler(svc, tr), svc, tr, files)(recorder, request)
	return recorder, tr.events
}

// listedPages answers its own paths, and everything else in the same way.
type listedPages struct {
	name   string
	pages  map[string]plugin.HTTPResponse
	other  plugin.HTTPResponse
	broken bool
}

func (p *listedPages) Metadata() plugin.Metadata { return plugin.Metadata{Name: p.name} }

func (p *listedPages) HandleHTTP(r *http.Request) plugin.HTTPResponse {
	if p.broken {
		panic("synthetic")
	}
	if page, found := p.pages[r.URL.Path]; found {
		return page
	}
	return p.other
}

func TestAgentFiles_OnEveryKindOfDecoy(t *testing.T) {
	files := agentFiles(t)
	unauthorized := loadServices(t, "../../../../configurations/services")["http-8080"]
	require.NotEmpty(t, unauthorized.Commands)
	fallback := agentService(t)
	fallback.FallbackCommand = parser.Command{Handler: "not found", StatusCode: http.StatusNotFound}
	for name, svc := range map[string]parser.GideonServiceConfiguration{
		"catch-all":         agentService(t, parser.Command{RegexStr: ".*", Handler: "home", StatusCode: 200}),
		"catch-all by path": agentService(t, parser.Command{RegexStr: "^/.*$", Handler: "home", StatusCode: 200}),
		"fallback":          fallback,
		"no rules":          agentService(t),
		"401":               unauthorized,
		"maze":              agentService(t, parser.Command{RegexStr: ".*", Plugin: plugins.MazePluginName}),
		"language model":    agentService(t, parser.Command{RegexStr: ".*", Plugin: plugins.LLMPluginName}),
	} {
		for _, file := range files {
			for _, target := range []string{file.Path, file.Path + "?v=1"} {
				response, events := ask(svc, files, http.MethodGet, target)
				assert.Equal(t, http.StatusOK, response.Code, "%s: %s", name, target)
				assert.Equal(t, file.File.Content, response.Body.String(), "%s: %s", name, target)
				assert.Equal(t, file.File.ContentType, response.Header().Get("Content-Type"))
				assert.NotContains(t, response.Body.String(), "decoy-under-test")
				require.Len(t, events, 1)
				event := events[0]
				assert.Equal(t, "HTTP New request", event.Msg)
				assert.Equal(t, file.Handler, event.Handler)
				assert.Equal(t, svc.Description, event.Description)
				assert.Equal(t, map[string]string{"bait_template": file.File.Template}, event.Metadata)
				assert.Empty(t, event.Severity)
				assert.Empty(t, event.Stage)
			}
		}
		response, events := ask(svc, files, http.MethodHead, "/llms.txt")
		assert.Equal(t, http.StatusOK, response.Code, name)
		require.Len(t, events, 1)
		assert.Equal(t, "agent-bait-llms", events[0].Handler)
	}

	response, _ := ask(unauthorized, files, http.MethodGet, "/llms.txt")
	assert.Equal(t, "Apache", strings.TrimSpace(response.Header().Get("Server")), "the same server as on other pages")
	response, _ = ask(unauthorized, files, http.MethodGet, "/")
	assert.Equal(t, http.StatusUnauthorized, response.Code)
}

func TestAgentFiles_OwnRulesWin(t *testing.T) {
	files := agentFiles(t)
	svc := agentService(t,
		parser.Command{RegexStr: `^/robots\.txt$`, Handler: "own robots", StatusCode: 200, Name: "own"},
		parser.Command{RegexStr: `^/openapi\.json$`, Methods: []string{"GET"}, Handler: "own document", StatusCode: 200},
		parser.Command{RegexStr: `^/\.cursor/`, Handler: "own directory", StatusCode: 403},
		parser.Command{RegexStr: `^/AGENTS\.md$`, Methods: []string{"POST"}, Handler: "own form", StatusCode: 200},
		parser.Command{RegexStr: ".*", Handler: "home", StatusCode: 200},
	)
	for target, want := range map[string]string{
		"/robots.txt": "own robots", "/openapi.json": "own document", "/.cursor/mcp.json": "own directory",
		// The rule has no place for a query string, so this is the catch-all.
		"/robots.txt?a": "home",
		"/mcp":          "home",
		"/llms.txt/":    "home",
	} {
		response, _ := ask(svc, files, http.MethodGet, target)
		assert.Equal(t, want, response.Body.String(), target)
	}
	for _, target := range []string{"/llms.txt", "/swagger.json", "/.mcp.json", "/AGENTS.md"} {
		_, events := ask(svc, files, http.MethodGet, target)
		require.Len(t, events, 1)
		assert.True(t, strings.HasPrefix(events[0].Handler, bait.AgentHandlerPrefix), target)
	}
	response, _ := ask(svc, files, http.MethodPost, "/AGENTS.md")
	assert.Equal(t, "own form", response.Body.String())
}

func TestAgentFiles_PathsOfAPluginWin(t *testing.T) {
	files := agentFiles(t)
	login := plugin.HTTPResponse{StatusCode: 403, Body: "login", ContentType: "text/html"}
	page := plugin.HTTPResponse{StatusCode: 200, Body: "own robots", ContentType: "text/plain"}
	listed := &listedPages{name: "TestListedPages", pages: map[string]plugin.HTTPResponse{"/robots.txt": page}, other: login}
	broken := &listedPages{name: "TestBrokenPages", broken: true}
	restore := plugin.Cleanup()
	defer restore()
	plugin.Register(listed)
	plugin.Register(broken)

	rule := agentService(t, parser.Command{RegexStr: ".*", Plugin: listed.name})
	fallback := agentService(t)
	fallback.FallbackCommand = parser.Command{Plugin: listed.name}
	for _, svc := range []parser.GideonServiceConfiguration{rule, fallback} {
		response, _ := ask(svc, files, http.MethodGet, "/robots.txt")
		assert.Equal(t, "own robots", response.Body.String())
		response, _ = ask(svc, files, http.MethodGet, "/anything")
		assert.Equal(t, "login", response.Body.String())
		_, events := ask(svc, files, http.MethodGet, "/llms.txt")
		require.Len(t, events, 1)
		assert.Equal(t, "agent-bait-llms", events[0].Handler)
	}

	// The answer for an unknown file is no page of the plugin.
	assert.False(t, pluginAnswersPath(listed.name, "/llms.txt"))
	listed.pages["/llms.txt"] = plugin.HTTPResponse{StatusCode: 404, ContentType: "text/plain"}
	assert.False(t, pluginAnswersPath(listed.name, "/llms.txt"))
	assert.True(t, pluginAnswersPath(broken.name, "/llms.txt"), "a plugin that fails keeps its paths")
	assert.False(t, pluginAnswersPath("unknown", "/llms.txt"))
}

// With both switches on, a 404 of the decoy keeps the line of the prompt bait,
// and the agent files stay as they are.
func TestAgentFiles_WithPromptBait(t *testing.T) {
	files := agentFiles(t)
	svc := agentService(t)
	svc.PromptBait = "synthetic line"
	svc.FallbackCommand = parser.Command{Handler: "not found", StatusCode: http.StatusNotFound}
	for _, target := range []string{"/other", "/mcp"} {
		response, _ := ask(svc, files, http.MethodGet, target)
		assert.Equal(t, http.StatusNotFound, response.Code, target)
		assert.Equal(t, "not found\nsynthetic line\n", response.Body.String(), target)
	}
	for _, file := range files {
		response, _ := ask(svc, files, http.MethodGet, file.Path)
		assert.Equal(t, http.StatusOK, response.Code, file.Path)
		assert.Equal(t, file.File.Content, response.Body.String(), file.Path)
	}
}

func TestUnlistedSibling(t *testing.T) {
	for file, want := range map[string]string{
		"/llms.txt": "/zqvk7-unlisted.txt", "/.mcp.json": "/.zqvk7-unlisted.json",
		"/.cursor/mcp.json": "/.cursor/zqvk7-unlisted.json", "/x-api/v1/status": "/x-api/v1/zqvk7-unlisted",
	} {
		assert.Equal(t, want, unlistedSibling(file))
	}
}

// Without the setting, and for other methods with it, nothing changes.
func TestAgentFiles_OffAndOtherMethods(t *testing.T) {
	files := agentFiles(t)
	services := loadDecoys(t)
	services["example"] = agentService(t, parser.Command{RegexStr: ".*", Handler: "home", StatusCode: 200, Headers: []string{"X-Test: 1"}})
	// Some decoys put the current time with milliseconds into their answers.
	clock := regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}`)
	same := func(svc parser.GideonServiceConfiguration, files []bait.AgentFile, method, target string) {
		tr := &mockTracer{}
		plain := httptest.NewRecorder()
		request := httptest.NewRequest(method, target, strings.NewReader("x=1"))
		request.Host = "decoy-under-test.example:8443"
		newHTTPHandler(svc, tr)(plain, request)
		response, events := ask(svc, files, method, target)
		assert.Equal(t, plain.Code, response.Code, target)
		assert.Equal(t, plain.Header(), response.Header(), target)
		assert.Equal(t, clock.ReplaceAllString(plain.Body.String(), "now"), clock.ReplaceAllString(response.Body.String(), "now"), target)
		require.Len(t, events, len(tr.events))
		for i := range events {
			assert.Equal(t, tr.events[i].Handler, events[i].Handler)
			assert.Equal(t, tr.events[i].Metadata, events[i].Metadata)
		}
	}
	for _, svc := range services {
		if svc.Protocol != "http" {
			continue
		}
		for _, file := range files {
			same(svc, nil, http.MethodGet, file.Path)
			for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions} {
				same(svc, files, method, file.Path)
			}
		}
		same(svc, files, http.MethodGet, "/mcp")
		same(svc, files, http.MethodPost, "/mcp")
	}
}

// The token in the MCP settings is a canary like every other secret of a bait
// file, and using it is not a sign of an AI agent.
func TestAgentFiles_TokenIsACanary(t *testing.T) {
	lab := canarytest.New(t)
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	files, err := engine.AgentFiles()
	require.NoError(t, err)
	require.NoError(t, engine.UseCanaries(lab.Registry))
	svc := agentService(t, parser.Command{RegexStr: ".*", Handler: "home", StatusCode: 200})
	handler := watchCanaries(serveAgentFiles(newHTTPHandler(svc, lab.Tracer), svc, lab.Tracer, files.Web), svc, lab.Detector)
	send := func(target, authorization string) string {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		return recorder.Body.String()
	}

	var settings struct {
		MCPServers map[string]struct{ Headers map[string]string }
	}
	require.NoError(t, json.Unmarshal([]byte(send("/.mcp.json", "")), &settings))
	require.Len(t, settings.MCPServers, 1)
	for _, server := range settings.MCPServers {
		require.Regexp(t, regexp.MustCompile(`^Bearer \w{25}EXAMPLE$`), server.Headers["Authorization"])
		send("/mcp", server.Headers["Authorization"])
	}
	listed := lab.Registry.ListBait()
	require.Len(t, listed, 1)
	assert.Equal(t, "fakeToken agent-mcp", listed[0].Label)

	hits := lab.Hits()
	require.Len(t, hits, 1, "reading a file is no hit")
	assert.Equal(t, canary.TypeBait, hits[0].Canary.Type)
	assert.Equal(t, "http_header", hits[0].Canary.Where)
}

func TestHTTPStrategy_AgentFiles(t *testing.T) {
	strategy := &HTTPStrategy{}
	strategy.SetAgentFiles(bait.AgentFiles{Web: agentFiles(t)})
	svc := agentService(t, parser.Command{RegexStr: ".*", Handler: "home", StatusCode: 200})
	svc.Address = "127.0.0.1:0"
	require.NoError(t, strategy.Init(svc, discardTracer{}))
	response, err := http.Get("http://" + strategy.listeners[svc.Address].Addr().String() + "/llms.txt")
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	response.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))
	assert.Contains(t, string(body), "(/openapi.json)")
}
