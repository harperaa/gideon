package plugins

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var chatMessages = []Message{{Role: "system", Content: "analyze"}, {Role: "user", Content: "data"}}

func TestChatClient_OpenAI(t *testing.T) {
	// The decoy key must never replace the operator's key.
	t.Setenv("OPEN_AI_SECRET_KEY", "another-key-not-real")
	srv := gatewayStub(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer "+stubKey, r.Header.Get("Authorization"))
		var body map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, stubModel, body["model"])
		assert.EqualValues(t, 100, body["max_tokens"])
		assert.NotContains(t, body, "format")
		assert.NotContains(t, body, "options")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{Choices: []Choice{{Message: Message{Content: "```json\n{\"ok\":true}\n```"}}}})
	})
	client := NewChatClient(ChatConfig{Provider: OpenAI, Host: srv.URL + "/v1/chat/completions", Model: stubModel, APIKey: stubKey, MaxTokens: 100})
	got, err := client.Complete(context.Background(), chatMessages)
	require.NoError(t, err)
	assert.Equal(t, `{"ok":true}`, strings.TrimSpace(got))
}

func TestChatClient_Ollama(t *testing.T) {
	srv := gatewayStub(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Empty(t, r.Header.Get("Authorization"), "no key is sent to a local model")
		var body Request
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		assert.Equal(t, "json", body.Format)
		assert.Equal(t, 100, body.Options.NumPredict)
		assert.Equal(t, chatMessages, body.Messages)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{Message: Message{Content: "{}"}})
	})
	client := NewChatClient(ChatConfig{Provider: Ollama, Host: srv.URL + "/api/chat", Model: stubModel, APIKey: stubKey, MaxTokens: 100})
	got, err := client.Complete(context.Background(), chatMessages)
	require.NoError(t, err)
	assert.Equal(t, "{}", got)
}

func TestChatClient_FailsClosed(t *testing.T) {
	logs := captureLogs(t)
	large := gatewayStub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{Choices: []Choice{{Message: Message{Content: strings.Repeat("a", 10_000)}}}})
	})
	redirect := gatewayStub(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, large.URL, http.StatusTemporaryRedirect)
	})
	for name, tc := range map[string]struct{ host, want string }{
		"no host":     {"", "no LLM host"},
		"too large":   {large.URL, "too large"},
		"redirect":    {redirect.URL, ErrLLMGateway.Error()},
		"unreachable": {closedPortURL(t), "unreachable"},
	} {
		t.Run(name, func(t *testing.T) {
			client := NewChatClient(ChatConfig{Provider: OpenAI, Host: tc.host, Model: stubModel, APIKey: stubKey, MaxResponseBytes: 1000})
			got, err := client.Complete(context.Background(), chatMessages)
			assert.Empty(t, got)
			require.ErrorContains(t, err, tc.want)
			assert.NotContains(t, err.Error(), stubKey)
			assert.NotContains(t, err.Error(), "127.0.0.1")
		})
	}
	assert.NotContains(t, logs.String(), stubKey)
}

func TestSetLimits_OpenAIHostUsesCurrentName(t *testing.T) {
	var request Request
	(&LLMHoneypot{Provider: OpenAI, Host: openAIEndpoint, maxTokens: 5}).setLimits(&request)
	assert.Equal(t, 5, request.MaxCompletionTokens)
	assert.Zero(t, request.MaxTokens)

	// Decoy requests are unchanged.
	request = Request{}
	(&LLMHoneypot{Provider: Ollama}).setLimits(&request)
	assert.Equal(t, Request{}, request)
}
