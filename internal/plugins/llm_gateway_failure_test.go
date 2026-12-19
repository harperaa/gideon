package plugins

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/pkg/plugin"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	stubKey   = "stub-key-6b1f0c2e-not-real"
	stubModel = "stub-model-name-9f3a"
)

// gatewayStub is a local OpenAI-compatible chat completions endpoint whose
// behaviour each test chooses.
func gatewayStub(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

// hangingStub never answers until the test ends. Its handlers are released
// before the server closes (cleanups run last-in first-out), so Close does not
// wait on them.
func hangingStub(t *testing.T) *httptest.Server {
	t.Helper()
	release := make(chan struct{})
	srv := gatewayStub(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	t.Cleanup(func() { close(release) })
	return srv
}

func okHandler(t *testing.T, content string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/v1/chat/completions", r.URL.Path, "host is used as the full request URL")
		assert.Equal(t, "Bearer "+stubKey, r.Header.Get("Authorization"))
		var req Request
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		assert.Equal(t, stubModel, req.Model)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{Choices: []Choice{{Message: Message{Role: "assistant", Content: content}}}})
	}
}

// captureLogs sends every log line, at debug level, to a buffer for the test.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prevOut, prevLevel := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(&buf)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		log.SetOutput(prevOut)
		log.SetLevel(prevLevel)
	})
	return &buf
}

func executeLLM(t *testing.T, host, protocol string, rateLimited bool) (string, error) {
	t.Helper()
	t.Setenv("OPEN_AI_SECRET_KEY", "")
	t.Setenv("STUB_API_KEY", stubKey)
	cfg := plugin.Config{
		LLMProvider:     "openai",
		LLMModel:        stubModel,
		OpenAISecretKey: "${STUB_API_KEY}",
		Host:            host,
		Prompt:          "You are a PostgreSQL server.",
	}
	if rateLimited {
		cfg.RateLimitEnabled = true
		cfg.RateLimitRequests = 1
		cfg.RateLimitWindowSeconds = 3600
	}
	cp, ok := plugin.GetCommand(LLMPluginName)
	require.True(t, ok)
	return cp.Execute(context.Background(), plugin.CommandRequest{
		Command:  "ls -la",
		ClientIP: "198.51.100.7-" + t.Name(), // own rate-limit bucket per test
		Protocol: protocol,
		Config:   cfg,
	})
}

func closedPortURL(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return "http://" + addr + "/v1/chat/completions"
}

func TestLLMGatewayFailuresAreRedacted(t *testing.T) {
	prevTimeout := LLMRequestTimeout
	LLMRequestTimeout = 300 * time.Millisecond
	t.Cleanup(func() { LLMRequestTimeout = prevTimeout })

	statusHandler := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
	}
	tests := []struct {
		name    string
		host    func(t *testing.T) string
		wantErr string
	}{
		{
			name:    "unreachable",
			host:    closedPortURL,
			wantErr: "llm gateway request failed: unreachable",
		},
		{
			name:    "unresolvable host",
			host:    func(*testing.T) string { return "http://gateway.invalid/v1/chat/completions" },
			wantErr: "llm gateway request failed: unreachable",
		},
		{
			name: "HTTP 500",
			host: func(t *testing.T) string {
				return gatewayStub(t, statusHandler(500, `{"error":{"message":"upstream `+stubModel+` crashed"}}`)).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: HTTP 500",
		},
		{
			name: "HTTP 401",
			host: func(t *testing.T) string {
				return gatewayStub(t, statusHandler(401, `{"error":{"message":"Incorrect API key provided: `+stubKey+`"}}`)).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: HTTP 401",
		},
		{
			name: "HTTP 429",
			host: func(t *testing.T) string {
				return gatewayStub(t, statusHandler(429, `{"error":{"message":"Rate limit reached for `+stubModel+`"}}`)).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: rate limited (HTTP 429)",
		},
		{
			name: "malformed JSON",
			host: func(t *testing.T) string {
				return gatewayStub(t, statusHandler(200, `{"choices":[{"message":{"content":`)).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: invalid response body",
		},
		{
			name: "wrong JSON shape",
			host: func(t *testing.T) string {
				return gatewayStub(t, statusHandler(200, `{"choices":"nope"}`)).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: invalid response body",
		},
		{
			name: "empty choices",
			host: func(t *testing.T) string {
				return gatewayStub(t, statusHandler(200, `{"choices":[]}`)).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: response has no choices",
		},
		{
			name: "timeout",
			host: func(t *testing.T) string {
				return hangingStub(t).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: timeout",
		},
		{
			name: "redirect is not followed",
			host: func(t *testing.T) string {
				var hits atomic.Int32
				target := gatewayStub(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) })
				t.Cleanup(func() { assert.Zero(t, hits.Load(), "key must not be replayed to a redirect target") })
				return gatewayStub(t, func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
				}).URL + "/v1/chat/completions"
			},
			wantErr: "llm gateway request failed: unreachable",
		},
	}

	for _, tt := range tests {
		for _, protocol := range []string{"ssh", "tcp"} {
			t.Run(tt.name+"/"+protocol, func(t *testing.T) {
				host := tt.host(t)
				logs := captureLogs(t)

				start := time.Now()
				out, err := executeLLM(t, host, protocol, false)
				elapsed := time.Since(start)

				require.Error(t, err)
				assert.ErrorIs(t, err, ErrLLMGateway)
				assert.Equal(t, tt.wantErr, err.Error())
				assert.Empty(t, out)
				assert.Less(t, elapsed, 5*time.Second, "a failing gateway must not hold the session")
				assertNoGatewayDetails(t, err.Error(), host)
				// At debug level the request body (with the model name) is
				// logged; the key and the gateway URL never are.
				assert.NotContains(t, logs.String(), stubKey)
				assertNoGatewayURL(t, logs.String(), host)
			})
		}
	}
}

func TestLLMLocalRateLimitIsRedacted(t *testing.T) {
	srv := gatewayStub(t, okHandler(t, "total 0"))
	host := srv.URL + "/v1/chat/completions"
	logs := captureLogs(t)

	out, err := executeLLM(t, host, "ssh", true)
	require.NoError(t, err)
	assert.Equal(t, "total 0", out)

	_, err = executeLLM(t, host, "ssh", true)
	require.ErrorIs(t, err, ErrRateLimited)
	assertNoGatewayDetails(t, err.Error(), host)
	assert.NotContains(t, logs.String(), stubKey)
	assertNoGatewayURL(t, logs.String(), host)
}

func TestLLMGatewaySuccessUsesHostAsFullURL(t *testing.T) {
	srv := gatewayStub(t, okHandler(t, "```\nDocuments  Downloads\n```"))
	logs := captureLogs(t)

	out, err := executeLLM(t, srv.URL+"/v1/chat/completions", "ssh", false)
	require.NoError(t, err)
	assert.Equal(t, "Documents  Downloads\n", out)
	assert.NotContains(t, logs.String(), stubKey)
}

func TestLLMContextCancelStopsRequest(t *testing.T) {
	srv := hangingStub(t)
	t.Setenv("STUB_API_KEY", stubKey)
	t.Setenv("OPEN_AI_SECRET_KEY", "")

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	cp, _ := plugin.GetCommand(LLMPluginName)
	start := time.Now()
	_, err := cp.Execute(ctx, plugin.CommandRequest{
		Command:  "id",
		ClientIP: "198.51.100.8",
		Protocol: "ssh",
		Config:   plugin.Config{LLMProvider: "openai", LLMModel: stubModel, OpenAISecretKey: "${STUB_API_KEY}", Host: srv.URL + "/v1/chat/completions"},
	})
	require.ErrorIs(t, err, ErrLLMGateway)
	assert.Less(t, time.Since(start), 2*time.Second)
	assertNoGatewayDetails(t, err.Error(), srv.URL)
}

func assertNoGatewayDetails(t *testing.T, text, host string) {
	t.Helper()
	assert.NotContains(t, text, stubKey)
	assert.NotContains(t, text, stubModel)
	assertNoGatewayURL(t, text, host)
}

func assertNoGatewayURL(t *testing.T, text, host string) {
	t.Helper()
	u, err := url.Parse(host)
	require.NoError(t, err)
	assert.NotContains(t, text, host)
	assert.NotContains(t, text, u.Host)
	if name := u.Hostname(); name != "127.0.0.1" {
		assert.NotContains(t, text, name)
	} else {
		assert.False(t, strings.Contains(text, u.Host), "gateway address in %q", text)
	}
}
