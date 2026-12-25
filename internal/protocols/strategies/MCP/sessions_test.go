package MCP

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namedSession is a client session with a fixed ID.
type namedSession struct {
	server.ClientSession
	id string
}

func (s namedSession) SessionID() string { return s.id }

func TestEventSessionID(t *testing.T) {
	mcpServer := server.NewMCPServer("test", "1.0.0")
	connection := withConnectionID(context.Background(), nil)
	fallback := eventSessionID(connection)
	assert.Len(t, fallback, 36)
	assert.Equal(t, fallback, eventSessionID(connection), "calls on one connection share the ID")
	assert.NotEqual(t, fallback, eventSessionID(withConnectionID(context.Background(), nil)))
	assert.NotEqual(t, eventSessionID(context.Background()), eventSessionID(context.Background()))

	const valid = "mcp-session-1b4e28ba-2fa1-41d2-883f-0016d3cca427"
	for _, id := range []string{valid, strings.Repeat("a", 16), strings.Repeat("a", 128)} {
		ctx := mcpServer.WithContext(connection, namedSession{id: id})
		assert.Equal(t, id, eventSessionID(ctx))
	}
	for _, id := range []string{
		"",
		"short",
		strings.Repeat("a", 129),
		valid + "\n",
		"id with spaces 0123456789",
		"<script>alert(1)</script>-0123456789",
	} {
		ctx := mcpServer.WithContext(connection, namedSession{id: id})
		assert.Equal(t, fallback, eventSessionID(ctx), "%q", id)
	}
}

func TestMCPStrategy_SessionIDOnEvents(t *testing.T) {
	strategy := &MCPStrategy{}
	tr := &mockTracer{}
	config := parser.GideonServiceConfiguration{
		Address:  "127.0.0.1:0",
		Protocol: "mcp",
		Tools: []parser.Tool{{
			Name: "echo", Description: "echoes a response", Handler: "echo response",
			Params: []parser.Param{{Name: "value", Description: "value"}},
		}},
	}
	require.NoError(t, strategy.Init(config, tr))
	defer strategy.StopAll(context.Background())
	addr := mcpAddr(t, strategy, config.Address)
	call := func(session string) int {
		response := postMCP(t, addr, session, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"value":"hello"}}}`)
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		return response.StatusCode
	}

	first, _ := initialize(t, addr)
	second, _ := initialize(t, addr)
	for _, session := range []string{first, first, second} {
		require.Equal(t, http.StatusOK, call(session))
	}
	assert.NotEqual(t, http.StatusOK, call("injected-session-0123456789"))

	require.Len(t, tr.events, 3)
	assert.Equal(t, first, tr.events[0].SessionID)
	assert.Equal(t, first, tr.events[1].SessionID)
	assert.Equal(t, second, tr.events[2].SessionID)
	assert.NotEqual(t, tr.events[0].ID, tr.events[1].ID, "the ID stays that of the call")
}
