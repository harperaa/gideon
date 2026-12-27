package MCP

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	mountConnection = "connection-0123456789"
	mountClient     = "192.0.2.10:4000"
)

func echoTool(name string) parser.Tool {
	return parser.Tool{
		Name: name, Description: "echoes a response", Handler: "echo response",
		Params: []parser.Param{{Name: "value", Description: "value"}},
	}
}

// startMount serves a mount, and returns its URL. adjust can change its limits.
func startMount(t *testing.T, adjust func(*Mount), tools ...parser.Tool) (url string, tr *canarytest.Tracer) {
	t.Helper()
	tr = &canarytest.Tracer{}
	if len(tools) == 0 {
		tools = []parser.Tool{echoTool("echo")}
	}
	servConf := parser.GideonServiceConfiguration{Address: "127.0.0.1:0", Protocol: "http", Description: "web decoy", ServerName: "www"}
	mount, err := NewMount(servConf, parser.MCPMount{ServerName: "crm-tools", Tools: tools}, tr, nil, nil)
	require.NoError(t, err)
	if adjust != nil {
		adjust(mount)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mount.Serve(w, r, Origin{RequestID: uuid.New().String(), SessionID: mountConnection, RemoteAddr: mountClient})
	}))
	t.Cleanup(server.Close)
	t.Cleanup(mount.Close)
	return server.URL, tr
}

func send(t *testing.T, method, url, session, body string) (*http.Response, string) {
	t.Helper()
	request, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		request.Header.Set(sessionHeader, session)
	}
	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	response, err := httpClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response, string(reply)
}

const (
	initializeMessage = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-agent","version":"1.2.3"}}}`
	listMessage       = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
)

// The client of the library must get through the whole handshake on every
// transport.
func TestMount_LibraryClient(t *testing.T) {
	streamable := func(url string) transport.Interface {
		trans, err := transport.NewStreamableHTTP(url)
		require.NoError(t, err)
		return trans
	}
	older := func(url string) transport.Interface {
		trans, err := transport.NewSSE(url)
		require.NoError(t, err)
		return trans
	}
	for name, tc := range map[string]struct {
		path      string
		transport func(string) transport.Interface
		options   []client.ClientOption
		connects  string
	}{
		"handshake":                {"/mcp", streamable, []client.ClientOption{client.WithLegacyProtocolOnly()}, "initialize"},
		"handshake on /sse":        {"/sse", streamable, []client.ClientOption{client.WithLegacyProtocolOnly()}, "initialize"},
		"newest protocol":          {"/api/mcp", streamable, nil, "server/discover"},
		"older transport":          {"/sse", older, []client.ClientOption{client.WithLegacyProtocolOnly()}, "initialize"},
		"older transport, no pins": {"/sse", older, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			url, tr := startMount(t, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			agent := client.NewClient(tc.transport(url+tc.path), tc.options...)
			require.NoError(t, agent.Start(ctx))
			defer agent.Close()

			var start mcp.InitializeRequest
			start.Params.ClientInfo = mcp.Implementation{Name: "test-agent", Version: "1.2.3"}
			result, err := agent.Initialize(ctx, start)
			require.NoError(t, err)
			assert.Equal(t, "crm-tools", result.ServerInfo.Name)
			assert.NotEmpty(t, result.ProtocolVersion)

			tools, err := agent.ListTools(ctx, mcp.ListToolsRequest{})
			require.NoError(t, err)
			require.Len(t, tools.Tools, 1)
			assert.Equal(t, "echo", tools.Tools[0].Name)

			var call mcp.CallToolRequest
			call.Params.Name = "echo"
			call.Params.Arguments = map[string]any{"value": "hello"}
			output, err := agent.CallTool(ctx, call)
			require.NoError(t, err)
			require.Len(t, output.Content, 1)
			text, ok := output.Content[0].(mcp.TextContent)
			require.True(t, ok)
			assert.Equal(t, "echo response", text.Text)

			_, events := tr.Events()
			require.Len(t, events, 3)
			assert.Equal(t, "New MCP client", events[0].Msg)
			assert.Equal(t, "MCP tools listed", events[1].Msg)
			assert.Equal(t, "New MCP tool invocation", events[2].Msg)
			if tc.connects != "" {
				assert.Equal(t, tc.connects, events[0].Command)
			}
			require.NotNil(t, events[0].MCP)
			assert.Equal(t, "test-agent", events[0].MCP.ClientName)
			assert.Equal(t, "1.2.3", events[0].MCP.ClientVersion)
			assert.NotEmpty(t, events[0].MCP.ProtocolVersion)
			assert.False(t, events[0].MCP.ToolsListed)
			assert.Equal(t, "tools/list", events[1].Command)
			require.NotNil(t, events[1].MCP)
			assert.True(t, events[1].MCP.ToolsListed)
			assert.Nil(t, events[2].MCP)
			for _, event := range events {
				assert.Equal(t, events[0].SessionID, event.SessionID, "the session groups the events")
				assert.NotEmpty(t, event.SessionID)
				assert.Equal(t, "MCP", event.Protocol)
				assert.Equal(t, "web decoy", event.Description)
				assert.Equal(t, mountClient, event.RemoteAddr)
				assert.Equal(t, "192.0.2.10", event.SourceIp)
				assert.Equal(t, "4000", event.SourcePort)
				assert.Equal(t, http.MethodPost, event.HTTPMethod)
				assert.True(t, strings.HasPrefix(event.RequestURI, tc.path), event.RequestURI)
				assert.NotEmpty(t, event.HostHTTPRequest)
			}
		})
	}
}

func TestMount_Handshake(t *testing.T) {
	url, tr := startMount(t, nil)
	response, reply := send(t, http.MethodPost, url+"/mcp", "", initializeMessage)
	assert.Equal(t, http.StatusOK, response.StatusCode)
	assert.Contains(t, reply, `"protocolVersion":"2025-06-18"`, "a known version is kept")
	session := response.Header.Get(sessionHeader)
	require.Regexp(t, `^mcp-session-[0-9a-f-]{36}$`, session)

	_, reply = send(t, http.MethodPost, url+"/mcp", "", strings.Replace(initializeMessage, "2025-06-18", "1999-01-01", 1))
	assert.Contains(t, reply, `"protocolVersion":"`+mcp.LATEST_LEGACY_PROTOCOL_VERSION+`"`, "an unknown one is negotiated")

	response, reply = send(t, http.MethodPost, url+"/mcp", session, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	assert.Equal(t, http.StatusAccepted, response.StatusCode)
	assert.Empty(t, reply)
	response, _ = send(t, http.MethodPost, url+"/mcp", session, listMessage)
	assert.Equal(t, http.StatusOK, response.StatusCode)

	response, _ = send(t, http.MethodPost, url+"/mcp", "", listMessage)
	assert.Equal(t, http.StatusBadRequest, response.StatusCode, "a request needs its session")
	response, _ = send(t, http.MethodPost, url+"/mcp", "mcp-session-of-somebody-else", listMessage)
	assert.Equal(t, http.StatusNotFound, response.StatusCode)

	response, _ = send(t, http.MethodDelete, url+"/mcp", session, "")
	assert.Equal(t, http.StatusOK, response.StatusCode)
	response, _ = send(t, http.MethodPost, url+"/mcp", session, listMessage)
	assert.Equal(t, http.StatusNotFound, response.StatusCode, "the client ended the session")

	_, events := tr.Events()
	require.Len(t, events, 3)
	assert.Equal(t, "1999-01-01", events[1].MCP.ProtocolVersion, "the version that the client asked for")
	for _, event := range events {
		assert.Equal(t, mountConnection, event.SessionID, "that of the web service, also with an MCP session")
	}
}

func TestMount_OtherMethods(t *testing.T) {
	url, tr := startMount(t, nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/mcp"}, {http.MethodPut, "/api/mcp"}, {http.MethodPut, streamPath},
	} {
		response, reply := send(t, tc.method, url+tc.path, "", "")
		assert.Equal(t, http.StatusMethodNotAllowed, response.StatusCode, tc)
		assert.Equal(t, "POST, DELETE", response.Header.Get("Allow"))
		assert.JSONEq(t, `{"jsonrpc":"2.0","error":{"code":-32000,"message":"Method not allowed."},"id":null}`, reply)
	}
	response, _ := send(t, http.MethodPost, url+streamPath+"?sessionId=unknown", "", listMessage)
	assert.Equal(t, http.StatusNotFound, response.StatusCode)
	_, events := tr.Events()
	assert.Empty(t, events)
}

func TestMount_CleansClaims(t *testing.T) {
	url, tr := startMount(t, nil)
	name := `agent\r\n\u001b[31m\u0000\u202e` + strings.Repeat("x", 5000)
	_, _ = send(t, http.MethodPost, url+"/mcp", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+
		strings.Repeat("9", 500)+`","capabilities":{},"clientInfo":{"name":"`+name+`","version":"`+strings.Repeat("ü", 500)+`"}}}`)
	_, events := tr.Events()
	require.Len(t, events, 1)
	details := events[0].MCP
	require.NotNil(t, details)
	assert.True(t, strings.HasPrefix(details.ClientName, "agent"), details.ClientName)
	assert.NotRegexp(t, `[\x00-\x1f\x7f\x{202e}]`, details.ClientName)
	assert.LessOrEqual(t, len(details.ClientName), maxClientName)
	assert.LessOrEqual(t, len(details.ClientVersion), maxClientVersion)
	assert.LessOrEqual(t, len(details.ProtocolVersion), maxProtocolVersion)
}

// The deploy tool must not be reachable, whatever the configuration says.
func TestMount_NeverHasTheDeployTool(t *testing.T) {
	url, tr := startMount(t, nil, echoTool("echo"), echoTool("gideon:deploy"), echoTool(" Gideon:Deploy "))
	response, _ := send(t, http.MethodPost, url+"/mcp", "", initializeMessage)
	session := response.Header.Get(sessionHeader)
	_, reply := send(t, http.MethodPost, url+"/mcp", session, listMessage)
	assert.Contains(t, reply, `"echo"`)
	assert.NotContains(t, strings.ToLower(reply), "deploy")
	for _, name := range []string{"gideon:deploy", " Gideon:Deploy "} {
		_, reply = send(t, http.MethodPost, url+"/mcp", session,
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+name+`","arguments":{"value":"x","config_yaml":"protocol: tcp","auth_token":"token"}}}`)
		assert.Contains(t, reply, `"error"`)
	}
	_, events := tr.Events()
	assert.Len(t, events, 2, "no call reached a tool")
}

func TestMount_Sessions(t *testing.T) {
	now := time.Now()
	sessions := newMountSessions(func() time.Time { return now })
	valid := func(id string) bool {
		_, err := sessions.Validate(id)
		return err == nil
	}
	assert.Empty(t, sessions.Generate())
	other := sessions.issue("192.0.2.1", "web session")
	first := sessions.issue("192.0.2.2", "")
	for range maxMountSourceSessions {
		sessions.issue("192.0.2.2", "")
	}
	assert.False(t, valid(first), "a source replaces its own oldest session")
	assert.True(t, valid(other), "and no session of others")
	assert.Equal(t, "web session", sessions.webSession(other), "also after its use")
	assert.Empty(t, sessions.webSession("unknown"))

	now = now.Add(mountSessionTTL - time.Second)
	assert.True(t, valid(other))
	now = now.Add(mountSessionTTL - time.Second)
	assert.True(t, valid(other), "a session in use stays")
	now = now.Add(mountSessionTTL)
	assert.False(t, valid(other))

	for i := range maxMountSessions + 10 {
		sessions.issue(fmt.Sprint("source ", i), "")
	}
	ended := sessions.issue("192.0.2.3", "")
	_, err := sessions.Terminate(ended)
	require.NoError(t, err)
	assert.False(t, valid(ended))
}

func TestGate(t *testing.T) {
	g := newGate(3, 2)
	assert.True(t, g.enter("a"))
	assert.True(t, g.enter("a"))
	assert.False(t, g.enter("a"), "limit of a source")
	assert.True(t, g.enter("b"))
	assert.False(t, g.enter("c"), "limit of all")
	g.leave("a")
	assert.True(t, g.enter("c"))
	for _, source := range []string{"a", "b", "c"} {
		g.leave(source)
	}
	assert.Zero(t, g.total)
	assert.Empty(t, g.sources)
}

func TestMount_Limits(t *testing.T) {
	url, tr := startMount(t, func(m *Mount) { m.gate = newGate(0, 0) })
	response, _ := send(t, http.MethodPost, url+"/mcp", "", initializeMessage)
	assert.Equal(t, http.StatusServiceUnavailable, response.StatusCode)
	assert.NotEmpty(t, response.Header.Get("Retry-After"))

	url, _ = startMount(t, nil)
	response, reply := send(t, http.MethodPost, url+"/mcp", "", strings.Repeat(" ", maxMountBody+1))
	assert.Equal(t, http.StatusRequestEntityTooLarge, response.StatusCode)
	assert.NotContains(t, reply, "127.0.0.1")
	_, events := tr.Events()
	assert.Empty(t, events)
}

// dial sends the start of a request that never ends.
func dial(t *testing.T, url, text string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(url, "http://"))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	_, err = io.WriteString(conn, text)
	require.NoError(t, err)
	return conn
}

func TestMount_SlowClient(t *testing.T) {
	url, _ := startMount(t, func(m *Mount) { m.timeout = 100 * time.Millisecond })
	conn := dial(t, url, "POST /mcp HTTP/1.1\r\nHost: decoy.example\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
	assertConnClosed(t, conn)
}

// openStream returns the message URL of a new stream, and a reader for the rest.
func openStream(t *testing.T, url string) (string, *bufio.Reader, *http.Response) {
	t.Helper()
	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 20 * time.Second}
	response, err := httpClient.Get(url + streamPath)
	require.NoError(t, err)
	t.Cleanup(func() { response.Body.Close() })
	reader := bufio.NewReader(response.Body)
	if response.StatusCode != http.StatusOK {
		return "", reader, response
	}
	assert.Equal(t, "text/event-stream", response.Header.Get("Content-Type"))
	line, err := reader.ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "event: endpoint\n", line)
	line, err = reader.ReadString('\n')
	require.NoError(t, err)
	return url + strings.TrimSpace(strings.TrimPrefix(line, "data: ")), reader, response
}

func TestMount_Streams(t *testing.T) {
	url, tr := startMount(t, func(m *Mount) { m.streamGate = newGate(10, 1) })
	messages, reader, first := openStream(t, url)
	response, _ := send(t, http.MethodPost, messages, "", initializeMessage)
	assert.Equal(t, http.StatusAccepted, response.StatusCode)
	assert.Empty(t, response.Header.Get(sessionHeader), "the stream is the session")
	for {
		line, err := reader.ReadString('\n')
		require.NoError(t, err)
		if strings.HasPrefix(line, "data: ") {
			assert.Contains(t, line, `"crm-tools"`)
			break
		}
	}
	response, _ = send(t, http.MethodPost, messages, "", "no JSON")
	assert.Equal(t, http.StatusBadRequest, response.StatusCode)

	_, _, second := openStream(t, url)
	assert.Equal(t, http.StatusServiceUnavailable, second.StatusCode, "the source has its stream")
	first.Body.Close()
	require.Eventually(t, func() bool {
		response, _ := send(t, http.MethodPost, messages, "", listMessage)
		return response.StatusCode == http.StatusNotFound
	}, 10*time.Second, 10*time.Millisecond, "the session ends with the stream")

	_, events := tr.Events()
	require.NotEmpty(t, events)
	assert.Equal(t, mountConnection, events[0].SessionID)
}

func TestMount_StreamsEnd(t *testing.T) {
	for name, adjust := range map[string]func(*Mount){
		"lifetime": func(m *Mount) { m.streamLifetime = 50 * time.Millisecond },
		"shutdown": func(m *Mount) { m.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			url, _ := startMount(t, adjust)
			response, err := http.Get(url + streamPath)
			require.NoError(t, err)
			defer response.Body.Close()
			_, err = io.Copy(io.Discard, response.Body)
			assert.NoError(t, err, "the stream ends in order")
		})
	}
}

// The service on its own port records the same as the mount.
func TestNew_RecordsClients(t *testing.T) {
	strategy, tr := New(), &canarytest.Tracer{}
	config := parser.GideonServiceConfiguration{
		Address: "127.0.0.1:0", Protocol: "mcp", Description: "mcp decoy", Tools: []parser.Tool{echoTool("echo")},
	}
	require.NoError(t, strategy.Init(config, tr))
	defer strategy.StopAll(context.Background())
	url := "http://" + mcpAddr(t, strategy, config.Address) + "/mcp"
	response, _ := send(t, http.MethodPost, url, "", initializeMessage)
	session := response.Header.Get(sessionHeader)
	require.NotEmpty(t, session)
	_, _ = send(t, http.MethodPost, url, session, listMessage)

	_, events := tr.Events()
	require.Len(t, events, 2)
	assert.Equal(t, &tracer.MCPDetails{ClientName: "test-agent", ClientVersion: "1.2.3", ProtocolVersion: "2025-06-18"}, events[0].MCP)
	assert.Equal(t, &tracer.MCPDetails{ToolsListed: true}, events[1].MCP)
	assert.Equal(t, session, events[0].SessionID)
	assert.Equal(t, session, events[1].SessionID)
	assert.Len(t, events[0].ID, 36)
	assert.NotEqual(t, events[0].ID, events[1].ID)
	assert.Empty(t, events[0].HTTPMethod, "only a web service has these fields")
}

func TestValidateMount(t *testing.T) {
	assert.Empty(t, ValidateMount(parser.MCPMount{Tools: []parser.Tool{echoTool("echo")}}))
	issues := ValidateMount(parser.MCPMount{Tools: []parser.Tool{{Name: "empty"}, echoTool("GIDEON:deploy")}})
	require.Len(t, issues, 2)
	assert.Equal(t, parser.LevelWarning, issues[0].Level)
	assert.Equal(t, parser.LevelError, issues[1].Level)
}
