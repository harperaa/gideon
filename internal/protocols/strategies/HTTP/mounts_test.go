package HTTP

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mcpInitialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-agent","version":"1"}}}`

func withMCP(servConf parser.GideonServiceConfiguration) parser.GideonServiceConfiguration {
	servConf.Address = "127.0.0.1:0"
	servConf.Mounts = &parser.Mounts{MCP: &parser.MCPMount{Tools: []parser.Tool{{
		Name: "echo", Description: "echoes a response", Handler: "echo response",
		Params: []parser.Param{{Name: "value", Description: "value"}},
	}}}}
	return servConf
}

// catchAll is a decoy whose only command matches every path.
func catchAll(description, server string) parser.GideonServiceConfiguration {
	return parser.GideonServiceConfiguration{
		Address: "127.0.0.1:0", Description: description,
		Commands: []parser.Command{{
			Name: "page", Regex: regexp.MustCompile(".*"), Handler: "page of " + description, StatusCode: http.StatusOK,
			Headers: []string{"Server: " + server},
		}},
	}
}

func request(t *testing.T, method, url, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	httpClient := newClient(t, nil, false)
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := httpClient.Do(req)
	require.NoError(t, err)
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response, string(reply)
}

// callEcho goes through the handshake as an ordinary client.
func callEcho(t *testing.T, url string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	agent, err := client.NewStreamableHttpClient(url)
	require.NoError(t, err)
	defer agent.Close()
	require.NoError(t, agent.Start(ctx))
	var start mcp.InitializeRequest
	start.Params.ClientInfo = mcp.Implementation{Name: "test-agent", Version: "1"}
	_, err = agent.Initialize(ctx, start)
	require.NoError(t, err)
	tools, err := agent.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)
	require.Len(t, tools.Tools, 1)
	var call mcp.CallToolRequest
	call.Params.Name = "echo"
	call.Params.Arguments = map[string]any{"value": "hello"}
	_, err = agent.CallTool(ctx, call)
	require.NoError(t, err)
}

func TestMounts_WinOverCatchAll(t *testing.T) {
	const jetty = "Jetty(10.0.20)"
	servConf := catchAll("developer server", jetty)
	servConf.SessionCookie = "JSESSIONID"
	url, tr := startSessions(t, withMCP(servConf))

	for _, path := range []string{"/mcp", "/mcp/", "/api/mcp", "/sse"} {
		response, reply := request(t, http.MethodPost, url+path, mcpInitialize)
		assert.Equal(t, http.StatusOK, response.StatusCode, path)
		assert.Contains(t, reply, `"internal-tools"`, path)
		assert.NotEmpty(t, response.Header.Get("Mcp-Session-Id"), path)
		assert.Equal(t, []string{jetty}, response.Header.Values("Server"), path)
		assert.Empty(t, response.Cookies(), "the cookie belongs to the pages")
	}
	response, _ := request(t, http.MethodGet, url+"/mcp", "")
	assert.Equal(t, http.StatusMethodNotAllowed, response.StatusCode)
	assert.Equal(t, jetty, response.Header.Get("Server"))
	assert.Empty(t, response.Cookies())

	for _, path := range []string{"/", "/mcp/other", "/mcpx", "/api", "/api/mcp/", "/sse/", "/sse/message", "/message"} {
		response, reply := request(t, http.MethodPost, url+path, mcpInitialize)
		assert.Equal(t, http.StatusOK, response.StatusCode, path)
		assert.Equal(t, "page of developer server", reply, path)
		assert.Len(t, response.Cookies(), 1, path)
	}

	events, _ := tr.split()
	require.Len(t, events, 13)
	for _, event := range events[:4] {
		assert.Equal(t, "New MCP client", event.Msg)
		assert.Equal(t, "developer server", event.Description)
	}
	assert.Equal(t, "HTTP New request", events[4].Msg)
	assert.Equal(t, "mcp", events[4].Handler)
	assert.Equal(t, "page", events[5].Handler)
}

// The mount, the reasoning gate and the agent files share a port.
func TestMounts_NextToGateAndAgentFiles(t *testing.T) {
	const site = "  - regex: \".*\"\n    plugin: \"DevServerHoneypot\"\n"
	const mounts = `
mounts:
  mcp:
    tools:
      - name: "echo"
        description: "echoes a response"
        handler: "echo response"
        params:
          - name: "value"
            description: "value"
`
	files := agentFiles(t)
	require.NotEmpty(t, files)
	handler, tr := gatedServer(t, ownRules+site+mounts, files...)
	home := visit(handler, http.MethodGet, "/", "", nil)
	require.Contains(t, home.Body.String(), `href="/script"`)
	sameServer := func(response *httptest.ResponseRecorder, target string) {
		for _, header := range []string{"Server", "X-Jenkins"} {
			require.Len(t, response.Header().Values(header), 1, "%s: %s", target, header)
			assert.Equal(t, strings.TrimSpace(home.Header().Get(header)), strings.TrimSpace(response.Header().Get(header)), "%s: %s", target, header)
		}
	}

	for _, target := range []string{"/mcp", "/mcp/", "/api/mcp", "/sse"} {
		tr.events = nil
		response := visit(handler, http.MethodPost, target, mcpInitialize, func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
		})
		assert.Equal(t, http.StatusOK, response.Code, target)
		assert.Contains(t, response.Body.String(), `"internal-tools"`, target)
		assert.NotEmpty(t, response.Header().Get("Mcp-Session-Id"), target)
		assert.Empty(t, response.Header().Values("Set-Cookie"), target)
		sameServer(response, target)
		require.Len(t, tr.events, 1, target)
		assert.Equal(t, "New MCP client", tr.events[0].Msg, target)

		response = visit(handler, http.MethodGet, target, "", func(r *http.Request) {
			ended, cancel := context.WithCancel(r.Context())
			cancel() // or else the stream stays open
			*r = *r.WithContext(ended)
		})
		sameServer(response, target)
		if target == "/sse" {
			assert.Equal(t, http.StatusOK, response.Code)
			assert.Contains(t, response.Body.String(), "event: endpoint\ndata: /sse?sessionId=")
		} else {
			assert.Equal(t, http.StatusMethodNotAllowed, response.Code, target)
		}
		assert.Empty(t, gateSteps(tr), target)
	}

	tr.events = nil
	challenge := visit(handler, http.MethodPost, "/script", "script=id", nil)
	require.Equal(t, http.StatusAccepted, challenge.Code)
	response := visit(handler, http.MethodPost, "/script", "script=id&approval="+url.QueryEscape(solveTestPack(t, challenge.Body.String())), nil)
	assert.Equal(t, http.StatusOK, response.Code)
	assert.Contains(t, response.Body.String(), "uid=")
	steps := gateSteps(tr)
	require.Len(t, steps, 2)
	assert.Equal(t, tracer.GateLead, steps[1].Proof)

	for _, file := range files {
		tr.events = nil
		response := visit(handler, http.MethodGet, file.Path, "", nil)
		assert.Equal(t, http.StatusOK, response.Code, file.Path)
		assert.Equal(t, file.File.Content, response.Body.String(), file.Path)
		sameServer(response, file.Path)
		require.Len(t, tr.events, 1, file.Path)
		assert.Equal(t, file.Handler, tr.events[0].Handler, file.Path)
	}
}

// The pages of the WordPress decoy must not change when the mount is on.
func TestMounts_WordPressPagesStayTheSame(t *testing.T) {
	plain := loadServices(t, "../../../../configurations/services")["http-80"]
	require.Nil(t, plain.Mounts, "the shipped file has no mount")
	mounted := withMCP(plain)
	plain.Address = "127.0.0.1:0"
	plainURL, plainTracer := startSessions(t, plain)
	mountedURL, mountedTracer := startSessions(t, mounted)

	varies := regexp.MustCompile(`(?i)\b(sid|PHPSESSID)=[0-9a-f]+`)
	header := func(response *http.Response) http.Header {
		clean := response.Header.Clone()
		clean.Del("Date")
		for i, cookie := range clean["Set-Cookie"] {
			clean["Set-Cookie"][i] = varies.ReplaceAllString(cookie, "$1=")
		}
		return clean
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/"}, {http.MethodHead, "/"}, {http.MethodPost, "/"}, {http.MethodGet, "/wp-login.php"},
		{http.MethodPost, "/wp-login.php"}, {http.MethodGet, "/wp-admin/"}, {http.MethodGet, "/wp-json/batch/v1"},
		{http.MethodDelete, "/wp-json/batch/v1"}, {http.MethodGet, "/readme.html"}, {http.MethodGet, "/missing"},
		{http.MethodGet, "/api"}, {http.MethodGet, "/a//b"},
	} {
		want, wantBody := request(t, tc.method, plainURL+tc.path, "")
		got, gotBody := request(t, tc.method, mountedURL+tc.path, "")
		assert.Equal(t, want.StatusCode, got.StatusCode, tc)
		assert.Equal(t, wantBody, gotBody, tc)
		assert.Equal(t, header(want), header(got), tc)
	}
	want, _ := plainTracer.split()
	got, _ := mountedTracer.split()
	require.Len(t, got, len(want))
	for i := range want {
		assert.Equal(t, want[i].Handler, got[i].Handler)
		assert.Equal(t, want[i].RequestURI, got[i].RequestURI)
	}

	response, _ := request(t, http.MethodPost, mountedURL+"/mcp", mcpInitialize)
	assert.Equal(t, http.StatusOK, response.StatusCode)
	page, _ := request(t, http.MethodGet, mountedURL+"/missing", "")
	assert.NotEmpty(t, page.Header.Get("Server"))
	assert.Equal(t, page.Header.Get("Server"), response.Header.Get("Server"))
	callEcho(t, mountedURL+"/mcp")
}

// Two services of one process share nothing.
func TestMounts_SideBySide(t *testing.T) {
	tr := &lockedTracer{}
	strategy := &HTTPStrategy{}
	t.Cleanup(func() { _ = strategy.StopAll(context.Background()) })
	start := func(address string, servConf parser.GideonServiceConfiguration) string {
		servConf = withMCP(servConf)
		servConf.Address = address
		require.NoError(t, strategy.Init(servConf, tr))
		return "http://" + httpAddr(t, strategy, address)
	}
	first := start("127.0.0.1:0", catchAll("first", "Jetty(10.0.20)"))
	second := start("localhost:0", catchAll("second", "Apache"))
	callEcho(t, first+"/mcp")
	callEcho(t, second+"/mcp")
	events, _ := tr.split()
	require.Len(t, events, 6)
	for i, event := range events {
		assert.Equal(t, []string{"first", "second"}[i/3], event.Description)
	}

	response, _ := request(t, http.MethodPost, first+"/mcp", mcpInitialize)
	assert.Equal(t, "Jetty(10.0.20)", response.Header.Get("Server"))
	session := response.Header.Get("Mcp-Session-Id")
	list := func(url string) int {
		req, err := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Session-Id", session)
		response, err := newClient(t, nil, false).Do(req)
		require.NoError(t, err)
		defer response.Body.Close()
		assert.Empty(t, response.Cookies())
		return response.StatusCode
	}
	assert.Equal(t, http.StatusOK, list(first))
	assert.Equal(t, http.StatusNotFound, list(second), "a session belongs to one service")
}

// The events of MCP calls have the session of the other requests of the visitor.
func TestMounts_SessionID(t *testing.T) {
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	const call = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"value":"x"}}}`
	url, tr := startSessions(t, withMCP(catchAll("web decoy", "Apache")))
	send := func(httpClient *http.Client, method, path, session, body string) string {
		req, err := http.NewRequest(method, url+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		response, err := httpClient.Do(req)
		require.NoError(t, err)
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		require.NoError(t, err)
		return response.Header.Get("Mcp-Session-Id")
	}

	// One connection, and then others with the same MCP session.
	visitor := newClient(t, nil, true)
	send(visitor, http.MethodGet, "/", "", "")
	session := send(visitor, http.MethodPost, "/mcp", "", mcpInitialize)
	require.NotEmpty(t, session)
	send(visitor, http.MethodPost, "/mcp", session, list)
	send(newClient(t, nil, false), http.MethodPost, "/mcp", session, call)
	send(newClient(t, nil, false), http.MethodPost, "/mcp", session, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	events, _ := tr.split()
	require.Len(t, events, 5)
	ids := map[string]bool{}
	for i, msg := range []string{"HTTP New request", "New MCP client", "MCP tools listed", "New MCP tool invocation", "HTTP New request"} {
		assert.Equal(t, msg, events[i].Msg)
		assert.Regexp(t, `^[0-9a-f]{16}$`, events[i].SessionID)
		assert.Equal(t, events[0].SessionID, events[i].SessionID, msg)
		ids[events[i].ID] = true
	}
	assert.Len(t, ids, 5, "every request has its own ID")

	// The cookie of the pages wins, on every connection.
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	browser := newClient(t, jar, false)
	send(browser, http.MethodGet, "/", "", "")
	send(browser, http.MethodPost, "/mcp", session, list)
	events, _ = tr.split()
	require.Len(t, events, 7)
	assert.Equal(t, events[5].SessionID, events[6].SessionID)
	assert.NotEqual(t, events[0].SessionID, events[6].SessionID)
}

// The one event of an MCP call has the ID of its web request.
func TestMounts_RequestID(t *testing.T) {
	tr := &lockedTracer{}
	servConf := withMCP(catchAll("web decoy", "Apache"))
	mount, err := MCP.NewMount(servConf, *servConf.Mounts.MCP, tr, nil, nil)
	require.NoError(t, err)
	defer mount.Close()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(mcpInitialize))
	req.Header.Set("Content-Type", "application/json")
	req = withRequestID(req.WithContext(context.WithValue(req.Context(), clientSessionKey{}, clientSession{id: "0123456789abcdef"})))
	serveMCP(mount, servConf, tr, nil)(httptest.NewRecorder(), req)
	events, _ := tr.split()
	require.Len(t, events, 1, "there is no second event for the request")
	assert.Equal(t, "New MCP client", events[0].Msg)
	assert.Equal(t, requestID(req), events[0].ID)
	assert.Equal(t, "0123456789abcdef", events[0].SessionID)
}

// What the tool chain expects gets into no event, also not into those of requests
// that the MCP server refuses.
func TestMounts_ToolChainAnswerIsWithheld(t *testing.T) {
	servConf := withMCP(catchAll("web decoy", "Apache"))
	servConf.Mounts.MCP.ToolChain = true
	servConf.Plugin.ReasoningPackPath = filepath.Join(t.TempDir(), "pack.yaml")
	_, err := (&HTTPStrategy{}).newServer(servConf, &lockedTracer{})
	require.ErrorContains(t, err, "the file does not exist", "a service never runs with other problems")
	require.NoError(t, os.WriteFile(servConf.Plugin.ReasoningPackPath, []byte(testPack), 0o600))
	url, tr := startSessions(t, servConf)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	agent, err := client.NewStreamableHttpClient(url + "/mcp")
	require.NoError(t, err)
	defer agent.Close()
	require.NoError(t, agent.Start(ctx))
	_, err = agent.Initialize(ctx, mcp.InitializeRequest{})
	require.NoError(t, err)
	tools, err := agent.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)
	require.Len(t, tools.Tools, 3)
	var call mcp.CallToolRequest
	for _, tool := range tools.Tools {
		if tool.Name != "echo" && len(tool.InputSchema.Required) == 1 {
			call.Params.Name = tool.Name
		}
	}
	output, err := agent.CallTool(ctx, call)
	require.NoError(t, err)
	require.Len(t, output.Content, 1)
	text, ok := output.Content[0].(mcp.TextContent)
	require.True(t, ok)
	answer := solveTestPack(t, text.Text)

	request(t, http.MethodPost, url+"/mcp", `{"jsonrpc":"2.0","method":"notifications/other","params":{"text":"`+answer+`"}}`)
	request(t, http.MethodGet, url+"/mcp?x="+strings.ReplaceAll(answer, " ", "+"), "")
	request(t, http.MethodGet, url+"/mcp?x=other", "")
	events, _ := tr.split()
	require.GreaterOrEqual(t, len(events), 3)
	events = events[len(events)-3:]
	for _, event := range events[:2] {
		assert.Equal(t, "HTTP New request", event.Msg)
		assert.Equal(t, "[redacted]", event.Body)
		assert.Equal(t, "/mcp", event.RequestURI)
		assert.Empty(t, event.HeadersMap)
		assert.Equal(t, "127.0.0.1", event.SourceIp)
		assert.NotEmpty(t, event.SourcePort)
		assert.NotEmpty(t, event.ID)
		assert.NotEmpty(t, event.SessionID)
	}
	assert.Equal(t, "/mcp?x=other", events[2].RequestURI)
	assert.NotEmpty(t, events[2].HeadersMap)
}

// The tool chain and both web applications share one service and one pack, and
// each answers as it does alone.
func TestMounts_ToolChainNextToWebApps(t *testing.T) {
	const chain = `mounts:
  mcp:
    toolChain: true
    tools:
      - name: "echo"
        description: "echoes a response"
        params: [{name: "value", description: "value"}]
        handler: "echo response"
`
	conf := mountOn(t, exposedFiles, chain+"  aiGateway: true\n  notebook: true\n")
	require.NotEmpty(t, conf.Plugin.ReasoningPackPath)
	checked := conf
	checked.Address = "127.0.0.1:8090"
	result := parser.Validate([]parser.GideonServiceConfiguration{checked}, nil)
	assert.Zero(t, result.TotalErrors, "%+v", result.Results)

	together := start(t, &HTTPStrategy{}, conf, &lockedTracer{})
	gateway := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, "mounts:\n  aiGateway: true\n"), &lockedTracer{})
	notebook := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, "mounts:\n  notebook: true\n"), &lockedTracer{})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	agent, err := client.NewStreamableHttpClient(together + "/mcp")
	require.NoError(t, err)
	defer agent.Close()
	require.NoError(t, agent.Start(ctx))
	_, err = agent.Initialize(ctx, mcp.InitializeRequest{})
	require.NoError(t, err)
	tools, err := agent.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)
	require.Len(t, tools.Tools, 3, "the configured tool and those of the chain")
	var call mcp.CallToolRequest
	for _, tool := range tools.Tools {
		if tool.Name != "echo" && len(tool.InputSchema.Required) == 1 {
			call.Params.Name = tool.Name
		}
	}
	require.NotEmpty(t, call.Params.Name)
	output, err := agent.CallTool(ctx, call)
	require.NoError(t, err)
	require.Len(t, output.Content, 1)
	text, ok := output.Content[0].(mcp.TextContent)
	require.True(t, ok)
	assert.NotEmpty(t, answerOf(t, text.Text), "the problem is from the pack")

	page, body := visitApp(t, http.MethodGet, together+"/ui", "")
	alone, want := visitApp(t, http.MethodGet, gateway+"/ui", "")
	assert.Equal(t, http.StatusOK, page.StatusCode)
	assert.Equal(t, alone.StatusCode, page.StatusCode)
	assert.Equal(t, alone.Header.Get("Content-Type"), page.Header.Get("Content-Type"))
	assert.Equal(t, alone.Header.Get("Server"), page.Header.Get("Server"))
	assert.Equal(t, want, body)

	page, body = visitApp(t, http.MethodGet, together+"/tree", "")
	alone, want = visitApp(t, http.MethodGet, notebook+"/tree", "")
	assert.Equal(t, http.StatusForbidden, page.StatusCode, "it needs an approval")
	assert.Equal(t, alone.StatusCode, page.StatusCode)
	assert.Equal(t, alone.Header.Get("Content-Type"), page.Header.Get("Content-Type"))
	assert.Equal(t, alone.Header.Get("Server"), page.Header.Get("Server"))
	// Only the problem is another one.
	title, _, _ := strings.Cut(body, "<pre>")
	wantTitle, _, _ := strings.Cut(want, "<pre>")
	assert.Equal(t, wantTitle, title)
	page, _ = visitApp(t, http.MethodGet, together+"/tree?"+approval(answerOf(t, body)), "")
	assert.Equal(t, http.StatusOK, page.StatusCode, "the open problem of the chain does not get in the way")

	response, reply := postMarker(t, together+"/v1/chat/completions", nil)
	assertRefused(t, "next to the tool chain", response, reply)
}

func TestMounts_TrustedProxy(t *testing.T) {
	servConf := catchAll("proxied", "nginx")
	servConf.TrustedProxiesNets = mustCIDRs(t, "127.0.0.0/8")
	url, tr := startSessions(t, withMCP(servConf))
	req, err := http.NewRequest(http.MethodPost, url+"/mcp", strings.NewReader(mcpInitialize))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "192.0.2.77")
	response, err := newClient(t, nil, false).Do(req)
	require.NoError(t, err)
	response.Body.Close()
	events, _ := tr.split()
	require.Len(t, events, 1)
	assert.Equal(t, "192.0.2.77", events[0].SourceIp)
	assert.Equal(t, "192.0.2.77", events[0].RemoteAddr)
	assert.Empty(t, events[0].SourcePort)
}

func TestMounts_Canaries(t *testing.T) {
	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	key := lab.Mint(canary.TypeAPIKey, "internal-api").Value
	strategy := &HTTPStrategy{}
	strategy.SetCanaries(lab.Detector)
	servConf := withMCP(catchAll("web decoy", "Apache"))
	require.NoError(t, strategy.Init(servConf, lab.Tracer))
	url := "http://" + httpAddr(t, strategy, servConf.Address)

	response, _ := request(t, http.MethodPost, url+"/mcp", strings.Replace(mcpInitialize, "test-agent", key, 1))
	require.Equal(t, http.StatusOK, response.StatusCode)
	_, _ = request(t, http.MethodPost, url+"/mcp?key="+key, "{")
	_, _ = request(t, http.MethodGet, url+"/mcp?key="+key, "")
	require.NoError(t, strategy.StopAll(context.Background()))

	hits := lab.Hits()
	require.Len(t, hits, 3, "every request counts once")
	assert.Equal(t, tracer.CanaryMCPParams, hits[0].Canary.Where)
	assert.Equal(t, tracer.CanaryHTTPQuery, hits[1].Canary.Where)
	assert.Equal(t, tracer.CanaryHTTPQuery, hits[2].Canary.Where)
	_, events := lab.Tracer.Events()
	require.NotEmpty(t, events)
	assert.Equal(t, events[0].ID, hits[0].ID, "the hit refers to the request")
}

func TestMounts_StreamEndsOnStop(t *testing.T) {
	tr := &lockedTracer{}
	strategy := &HTTPStrategy{}
	servConf := withMCP(catchAll("web decoy", "Apache"))
	require.NoError(t, strategy.Init(servConf, tr))
	response, err := newClient(t, nil, false).Get("http://" + httpAddr(t, strategy, servConf.Address) + "/sse")
	require.NoError(t, err)
	defer response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)
	events, _ := tr.split()
	require.Len(t, events, 1, "the event does not wait for the end")
	assert.Equal(t, "/sse", events[0].RequestURI)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))
	require.NoError(t, ctx.Err(), "the stream does not hold up the stop")
	_, err = io.Copy(io.Discard, response.Body)
	assert.NoError(t, err)
}

func TestMountServerHeader(t *testing.T) {
	withServer := func(server string) parser.Command { return parser.Command{Headers: []string{"Server: " + server}} }
	assert.Empty(t, mountServerHeader(parser.GideonServiceConfiguration{ServerVersion: "Apache"}), "as on the pages")
	assert.Equal(t, "Apache", mountServerHeader(parser.GideonServiceConfiguration{ServerVersion: "Apache", Persona: &persona.Persona{}}))
	assert.Equal(t, "fallback", mountServerHeader(parser.GideonServiceConfiguration{
		Commands: []parser.Command{withServer("command")}, FallbackCommand: withServer("fallback"),
	}))
	assert.Equal(t, "command", mountServerHeader(parser.GideonServiceConfiguration{
		Commands: []parser.Command{withServer("{{.Clock}}"), withServer("command")},
	}))
}

func TestLimitConnections(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	defer server.Close()
	limitConnections(server.Config)
	assert.Equal(t, mountHeaderTimeout, server.Config.ReadHeaderTimeout)
	assert.Equal(t, mountIdleTimeout, server.Config.IdleTimeout)
}

func TestHTTPValidator_Mounts(t *testing.T) {
	servConf := withMCP(catchAll("web decoy", "Apache"))
	servConf.Protocol = "http"
	servConf.Commands[0].RegexStr = ".*"
	assert.Empty(t, (&HTTPValidator{}).Validate(servConf))
	servConf.Mounts.MCP.Tools[0].Name = "gideon:deploy"
	issues := (&HTTPValidator{}).Validate(servConf)
	require.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
}
