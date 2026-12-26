package plugins

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/go-resty/resty/v2"
	log "github.com/sirupsen/logrus"
)

// ErrResponseFormatRejected means that an OpenAI-compatible host does not
// accept the field response_format.
var ErrResponseFormatRejected = errors.New("provider rejected response_format")

// ChatConfig configures a ChatClient.
type ChatConfig struct {
	Provider LLMProvider
	// Host is the full request URL.
	Host   string
	Model  string
	APIKey string
	// MaxTokens limits the length of the reply. Zero sends no limit.
	MaxTokens int
	// MaxResponseBytes rejects longer HTTP responses. Zero means no limit.
	MaxResponseBytes int
	// JSONObject asks an OpenAI-compatible host for a JSON object. A host that
	// rejects the field is asked again without it. Ollama always gets its own
	// field for this.
	JSONObject bool
	// Private keeps the messages and the reply out of the debug log.
	Private bool
}

// ChatClient sends operator prompts to an LLM host. It shares the transport of
// LLMHoneypot (time limit, no redirects, redacted errors) but none of its decoy
// prompts, and it uses exactly the configured key: OPEN_AI_SECRET_KEY never
// replaces it.
type ChatClient struct {
	config ChatConfig
	client *resty.Client
	// formatRejected remembers that the host rejected response_format.
	formatRejected atomic.Bool
}

// NewChatClient returns a client for config.
func NewChatClient(config ChatConfig) *ChatClient {
	return &ChatClient{
		config: config,
		client: newLLMClient().SetResponseBodyLimit(config.MaxResponseBytes),
	}
}

// Complete sends messages and returns the reply without code fences. The errors
// never contain the host, model or key.
func (c *ChatClient) Complete(ctx context.Context, messages []Message) (string, error) {
	if c.config.Host == "" {
		// Never fall back to a default host: it would receive the prompt.
		return "", errors.New("no LLM host is configured")
	}
	reply, err := c.send(ctx, messages, c.config.JSONObject && !c.formatRejected.Load())
	if !errors.Is(err, ErrResponseFormatRejected) {
		return reply, err
	}
	c.formatRejected.Store(true)
	log.Warnf("%s: asking again without it", ErrResponseFormatRejected)
	if reply, err = c.send(ctx, messages, false); err != nil {
		return "", fmt.Errorf("%w, and the request without it failed: %w", ErrResponseFormatRejected, err)
	}
	return reply, nil
}

func (c *ChatClient) send(ctx context.Context, messages []Message, jsonObject bool) (string, error) {
	request := &LLMHoneypot{
		OpenAIKey:  c.config.APIKey,
		Provider:   c.config.Provider,
		Model:      c.config.Model,
		Host:       c.config.Host,
		client:     c.client,
		ctx:        ctx,
		maxTokens:  c.config.MaxTokens,
		jsonOutput: true,
		jsonObject: jsonObject,
		private:    c.config.Private,
	}
	return request.executeModel(messages)
}

// refusesResponseFormat reports whether an error of the host names the field.
func refusesResponseFormat(response *resty.Response) bool {
	switch response.StatusCode() {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity:
		return strings.Contains(response.String(), "response_format")
	}
	return false
}

// setLimits adds the optional fields that ChatClient uses. Decoy requests leave
// them out.
func (llmHoneypot *LLMHoneypot) setLimits(request *Request) {
	switch llmHoneypot.Provider {
	case Ollama:
		if llmHoneypot.maxTokens > 0 {
			request.Options = &RequestOptions{NumPredict: llmHoneypot.maxTokens}
		}
		if llmHoneypot.jsonOutput {
			request.Format = "json"
		}
	case OpenAI:
		// OpenAI renamed the field; compatible hosts mostly know the old name.
		if isDefaultOpenAIHost(llmHoneypot.Host) {
			request.MaxCompletionTokens = llmHoneypot.maxTokens
		} else {
			request.MaxTokens = llmHoneypot.maxTokens
		}
		if llmHoneypot.jsonObject {
			request.ResponseFormat = &ResponseFormat{Type: "json_object"}
		}
	}
}
