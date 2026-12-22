package plugins

import (
	"context"
	"errors"

	"github.com/go-resty/resty/v2"
)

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
}

// ChatClient sends operator prompts to an LLM host. It shares the transport of
// LLMHoneypot (time limit, no redirects, redacted errors) but none of its decoy
// prompts, and it uses exactly the configured key: OPEN_AI_SECRET_KEY never
// replaces it.
type ChatClient struct {
	config ChatConfig
	client *resty.Client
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
	request := &LLMHoneypot{
		OpenAIKey:  c.config.APIKey,
		Provider:   c.config.Provider,
		Model:      c.config.Model,
		Host:       c.config.Host,
		client:     c.client,
		ctx:        ctx,
		maxTokens:  c.config.MaxTokens,
		jsonOutput: true,
	}
	return request.executeModel(messages)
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
	}
}
