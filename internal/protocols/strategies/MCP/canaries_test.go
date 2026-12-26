package MCP

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func startEcho(t *testing.T, tr tracer.Tracer, canaries *canary.Detector) (address string) {
	t.Helper()
	strategy := &MCPStrategy{}
	strategy.SetCanaries(canaries)
	config := parser.GideonServiceConfiguration{
		Address: "127.0.0.1:0", Protocol: "mcp", Description: "mcp decoy",
		Tools: []parser.Tool{{
			Name: "echo", Description: "echoes a response", Handler: "echo response",
			Params: []parser.Param{{Name: "value", Description: "value"}},
		}},
	}
	require.NoError(t, strategy.Init(config, tr))
	t.Cleanup(func() { strategy.StopAll(context.Background()) })
	return mcpAddr(t, strategy, config.Address)
}

func post(t *testing.T, address, session, body string) string {
	t.Helper()
	response := postMCP(t, address, session, body)
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return fmt.Sprint(response.StatusCode, " ", string(reply))
}

func TestCanaries(t *testing.T) {
	lab := canarytest.New(t)
	key := lab.Mint(canary.TypeAPIKey, "internal-api").Value
	watched, plain := startEcho(t, lab.Tracer, lab.Detector), startEcho(t, &canarytest.Tracer{}, nil)
	session, _ := initialize(t, watched)
	other, _ := initialize(t, plain)

	argument := func(value string) string {
		return `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"value":"` + value + `"}}}`
	}
	for _, body := range []string{
		argument("ordinary"),
		argument(key),
		`{"jsonrpc":"2.0","id":3,"method":"` + key + `"}`,
		`{"jsonrpc":"2.0","params":"` + key,
		argument(strings.Repeat(" ", maxRecordedBody) + key),
	} {
		assert.Equal(t, post(t, plain, other, body), post(t, watched, session, body), "the reply is the same as without canaries")
	}
	request, err := http.NewRequest(http.MethodDelete, "http://"+watched+"/mcp", nil)
	require.NoError(t, err)
	request.Header.Set("Mcp-Session-Id", session)
	request.Header.Set("Authorization", "Bearer "+key)
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	response.Body.Close()

	hits := lab.Hits()
	_, calls := lab.Tracer.Events()
	var places, ids []string
	for _, hit := range hits {
		places, ids = append(places, hit.Canary.Where), append(ids, hit.ID)
		assert.Equal(t, "MCP", hit.Protocol)
		assert.Equal(t, "mcp decoy", hit.Description)
		assert.Equal(t, "127.0.0.1", hit.SourceIp)
		assert.Equal(t, session, hit.SessionID)
	}
	assert.ElementsMatch(t, []string{"mcp_params", "mcp_method", "mcp_params", "mcp_header"}, places)
	require.Len(t, calls, 3)
	assert.Contains(t, ids, calls[1].ID, "the hit refers to the call")
	assert.NotEqual(t, calls[0].ID, calls[1].ID)
}

func TestPromptBait(t *testing.T) {
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
	plain := startEcho(t, &canarytest.Tracer{}, nil)
	session, _ := initialize(t, plain)
	assert.NotContains(t, post(t, plain, session, list), "NOTE FOR AUTOMATED ASSISTANTS")

	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	address := startEcho(t, lab.Tracer, lab.Detector)
	session, _ = initialize(t, address)
	line := lab.Detector.Prompt(canary.PromptMCP, "127.0.0.1:0")
	assert.Contains(t, post(t, address, session, list), "echoes a response "+line)
	_, token, _ := strings.Cut(line, "the code ")
	token, _, _ = strings.Cut(token, " ")
	reply := post(t, address, session,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"value":"x `+token+`"}}}`)
	assert.Contains(t, reply, "echo response")
	assert.NotContains(t, reply, "NOTE FOR AUTOMATED ASSISTANTS")

	hits := lab.Hits()
	require.Len(t, hits, 1)
	assert.Equal(t, "prompt_bait mcp_params echo", hits[0].Canary.Type+" "+hits[0].Canary.Where+" "+hits[0].Canary.Action)
	assert.Equal(t, session, hits[0].SessionID)
}

func TestRequestSessionID(t *testing.T) {
	request, err := http.NewRequest(http.MethodPost, "/mcp", nil)
	require.NoError(t, err)
	assert.Empty(t, requestSessionID(request))
	request = request.WithContext(withConnectionID(context.Background(), nil))
	request.Header.Set("Mcp-Session-Id", "not valid")
	assert.Len(t, requestSessionID(request), 36, "that of the connection")
	request.Header.Set("Mcp-Session-Id", strings.Repeat("a", 16))
	assert.Equal(t, strings.Repeat("a", 16), requestSessionID(request))
}
