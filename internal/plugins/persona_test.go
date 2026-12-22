package plugins

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-resty/resty/v2"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadPersona(t *testing.T) *persona.Persona {
	t.Helper()
	p, err := persona.Load("healthcare", "", nil)
	require.NoError(t, err)
	return p
}

// promptsSent runs one command through the LLM plugin and returns the messages
// that a fake gateway received.
func promptsSent(t *testing.T, p *persona.Persona, prompt, command string) []Message {
	t.Helper()
	t.Setenv("OPEN_AI_SECRET_KEY", "")
	received := make(chan []Message, 1)
	srv := gatewayStub(t, func(w http.ResponseWriter, r *http.Request) {
		var body Request
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		received <- body.Messages
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{Choices: []Choice{{Message: Message{Content: "ok"}}}})
	})
	svc := parser.GideonServiceConfiguration{
		Protocol: "ssh",
		Address:  ":22",
		Plugin: parser.Plugin{
			LLMProvider: "openai", LLMModel: stubModel, OpenAISecretKey: stubKey,
			Host: srv.URL + "/v1/chat/completions", Prompt: prompt,
		},
	}
	require.NoError(t, svc.ApplyPersona(p))
	output, err := (&llmPlugin{}).Execute(context.Background(), plugin.CommandRequest{
		Command: command, ClientIP: "192.0.2.10", Protocol: "ssh", Config: ConfigFromServiceConf(svc),
	})
	require.NoError(t, err)
	assert.Equal(t, "ok", output)
	return <-received
}

func TestPersona_LLMPrompt(t *testing.T) {
	p := loadPersona(t)
	const input = "echo {{.Persona.Company}}"

	messages := promptsSent(t, p, "Act as {{.Persona.Hostname}} of {{.Persona.Company}}.", input)
	assert.Equal(t, "Act as erh-portal-01 of Elmsworth Regional Health.", messages[0].Content)
	assert.Equal(t, input, messages[len(messages)-1].Content, "client input is never rendered")

	// The built-in prompt gets the description of the persona.
	messages = promptsSent(t, p, "", input)
	assert.Equal(t, systemPromptVirtualizeLinuxTerminal+"\n\n"+p.PromptContext(), messages[0].Content)
	assert.Contains(t, messages[0].Content, p.Description)

	// Without a persona the prompt is the same as before.
	messages = promptsSent(t, nil, "", input)
	assert.Equal(t, systemPromptVirtualizeLinuxTerminal, messages[0].Content)
}

func TestPersona_BuiltinPrompts(t *testing.T) {
	for protocol, prompt := range map[tracer.Protocol]string{
		tracer.TELNET: systemPromptVirtualizeLinuxTerminal,
		tracer.HTTP:   systemPromptVirtualizeHTTPServer,
		tracer.FTP:    systemPromptVirtualizeFTPServer,
	} {
		messages, err := BuildHoneypot(nil, protocol, OpenAI, parser.GideonServiceConfiguration{}).buildPrompt("x")
		require.NoError(t, err)
		assert.Equal(t, prompt, messages[0].Content)

		p := loadPersona(t)
		messages, err = BuildHoneypot(nil, protocol, OpenAI, parser.GideonServiceConfiguration{Persona: p}).buildPrompt("x")
		require.NoError(t, err)
		assert.Equal(t, prompt+"\n\n"+p.PromptContext(), messages[0].Content)
	}
}

func TestPersona_CloudConfigurations(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()
	config := "apiVersion: \"v1\"\nprotocol: \"ssh\"\naddress: \":2222\"\ndescription: \"{{.Persona.Company}}\"\npasswordRegex: \"^root$\"\ncommands:\n  - regex: \"^.*$\"\n    handler: \"ok\"\n"
	responder, err := httpmock.NewJsonResponder(200, []HoneypotConfigResponseDTO{{ID: "1", Config: config}})
	require.NoError(t, err)
	httpmock.RegisterResponder("GET", "http://cloud.example/honeypots", responder)

	cloud := InitGideonCloud("http://cloud.example", "token", nil, 0, client)
	_, _, err = cloud.GetHoneypotsConfigurations()
	require.ErrorContains(t, err, "core.persona.name is not set")

	p := loadPersona(t)
	cloud.UsePersona(p)
	services, _, err := cloud.GetHoneypotsConfigurations()
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, p.Company, services[0].Description)
	assert.Equal(t, p.Versions.SSH, services[0].ServerVersion)
}
