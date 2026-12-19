package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExpandPluginEnv(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		model     string
		env       map[string]string
		wantHost  string
		wantModel string
		wantErr   string
	}{
		{
			name:      "literal values are unchanged",
			host:      "https://gateway.example/v1/chat/completions",
			model:     "some-model",
			wantHost:  "https://gateway.example/v1/chat/completions",
			wantModel: "some-model",
		},
		{
			name:      "empty values are unchanged",
			wantHost:  "",
			wantModel: "",
		},
		{
			name:      "references read their variables",
			host:      "${GIDEON_LLM_HOST}",
			model:     " ${GIDEON_LLM_MODEL} ",
			env:       map[string]string{"GIDEON_LLM_HOST": "http://stub:8080/v1/chat/completions", "GIDEON_LLM_MODEL": "stub-model"},
			wantHost:  "http://stub:8080/v1/chat/completions",
			wantModel: "stub-model",
		},
		{
			name:      "defaults apply when variables are unset",
			host:      "${GIDEON_LLM_HOST:-https://default.example/v1/chat/completions}",
			model:     "${GIDEON_LLM_MODEL:-default-model}",
			wantHost:  "https://default.example/v1/chat/completions",
			wantModel: "default-model",
		},
		{
			name:      "set variables win over defaults",
			host:      "${GIDEON_LLM_HOST:-https://default.example/v1/chat/completions}",
			model:     "${GIDEON_LLM_MODEL:-default-model}",
			env:       map[string]string{"GIDEON_LLM_HOST": "http://env/v1/chat/completions", "GIDEON_LLM_MODEL": "env-model"},
			wantHost:  "http://env/v1/chat/completions",
			wantModel: "env-model",
		},
		{
			name:      "empty variables fall back to defaults",
			host:      "${GIDEON_LLM_HOST:-https://default.example/v1/chat/completions}",
			model:     "${GIDEON_LLM_MODEL:-default-model}",
			env:       map[string]string{"GIDEON_LLM_HOST": "", "GIDEON_LLM_MODEL": " "},
			wantHost:  "https://default.example/v1/chat/completions",
			wantModel: "default-model",
		},
		{
			name:    "unset host without default is an error",
			host:    "${GIDEON_LLM_HOST}",
			model:   "m",
			wantErr: "plugin.host references GIDEON_LLM_HOST, which is unset and has no default",
		},
		{
			name:    "unset model with empty default is an error",
			host:    "h",
			model:   "${GIDEON_LLM_MODEL:-}",
			wantErr: "plugin.llmModel references GIDEON_LLM_MODEL, which is unset and has no default",
		},
		{
			name:      "fields cannot read other variables",
			host:      "${GIDEON_CLOUD_AUTH_TOKEN}",
			model:     "${GIDEON_LLM_HOST}",
			env:       map[string]string{"GIDEON_CLOUD_AUTH_TOKEN": "secret", "GIDEON_LLM_HOST": "http://h"},
			wantHost:  "${GIDEON_CLOUD_AUTH_TOKEN}",
			wantModel: "${GIDEON_LLM_HOST}",
		},
		{
			name:      "partial references are not expanded",
			host:      "https://${GIDEON_LLM_HOST}/v1",
			model:     "$GIDEON_LLM_MODEL",
			env:       map[string]string{"GIDEON_LLM_HOST": "h", "GIDEON_LLM_MODEL": "m"},
			wantHost:  "https://${GIDEON_LLM_HOST}/v1",
			wantModel: "$GIDEON_LLM_MODEL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(LLMHostEnvVar, "")
			t.Setenv(LLMModelEnvVar, "")
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			svc := GideonServiceConfiguration{Plugin: Plugin{Host: tt.host, LLMModel: tt.model}}
			err := svc.ExpandPluginEnv()
			if tt.wantErr != "" {
				assert.EqualError(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantHost, svc.Plugin.Host)
			assert.Equal(t, tt.wantModel, svc.Plugin.LLMModel)
		})
	}
}

func TestValidatePluginConfigRejectsUnexpandedReferences(t *testing.T) {
	svc := GideonServiceConfiguration{Protocol: "ssh", Plugin: Plugin{
		Host:     "${GIDEON_CLOUD_AUTH_TOKEN}",
		LLMModel: "${OTHER:-x}",
	}}
	var messages []string
	for _, issue := range validatePluginConfig(svc) {
		if issue.Level == LevelError {
			messages = append(messages, issue.Message)
		}
	}
	require.Len(t, messages, 2)
	assert.Contains(t, messages[0], `plugin.host "${GIDEON_CLOUD_AUTH_TOKEN}" is not expanded`)
	assert.Contains(t, messages[1], `plugin.llmModel "${OTHER:-x}" is not expanded`)

	svc.Plugin.Host = "https://gateway.example/v1/chat/completions"
	svc.Plugin.LLMModel = "m"
	for _, issue := range validatePluginConfig(svc) {
		assert.NotEqual(t, LevelError, issue.Level, issue.Message)
	}
}

const llmServiceYAML = `apiVersion: "v1"
protocol: "ssh"
address: ":2222"
commands:
  - regex: "^(.+)$"
    plugin: "LLMHoneypot"
deadlineTimeoutSeconds: 60
plugin:
  llmProvider: "openai"
  host: "${GIDEON_LLM_HOST}"
  llmModel: "${GIDEON_LLM_MODEL:-fallback-model}"
  openAISecretKey: "${EXAMPLE_API_KEY}"
`

func TestReadConfigurationsServicesExpandsPluginEnv(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ssh.yaml"), []byte(llmServiceYAML), 0o600))
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv(LLMHostEnvVar, "http://stub/v1/chat/completions")
	t.Setenv(LLMModelEnvVar, "")

	services, err := Init("", dir).ReadConfigurationsServices()
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, "http://stub/v1/chat/completions", services[0].Plugin.Host)
	assert.Equal(t, "fallback-model", services[0].Plugin.LLMModel)
	// The key reference is resolved by the plugin at request time, not here.
	assert.Equal(t, "${EXAMPLE_API_KEY}", services[0].Plugin.OpenAISecretKey)
}

func TestReadConfigurationsServicesUnsetPluginEnv(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ssh.yaml"), []byte(llmServiceYAML), 0o600))
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv(LLMHostEnvVar, "")

	_, err := Init("", dir).ReadConfigurationsServices()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "plugin.host references GIDEON_LLM_HOST, which is unset")

	services, issues, err := Init("", dir).ReadConfigurationsServicesForValidation()
	require.NoError(t, err)
	assert.Empty(t, services)
	require.Len(t, issues, 1)
	assert.Equal(t, LevelError, issues[0].Level)
	assert.Equal(t, "ssh.yaml", issues[0].Filename)
}

func TestServicesFromEnvExpandsPluginEnv(t *testing.T) {
	json := `[{"apiVersion":"v1","protocol":"tcp","address":":5432","deadlineTimeoutSeconds":10,
		"commands":[{"regex":"^(.+)$","plugin":"LLMHoneypot"}],
		"plugin":{"llmProvider":"openai","host":"${GIDEON_LLM_HOST}","llmModel":"${GIDEON_LLM_MODEL}","prompt":"p"}}]`
	t.Setenv("GIDEON_SERVICES_CONFIG", json)
	t.Setenv(LLMHostEnvVar, "http://stub/v1/chat/completions")
	t.Setenv(LLMModelEnvVar, "env-model")

	services, err := Init("", "unused").ReadConfigurationsServices()
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, "http://stub/v1/chat/completions", services[0].Plugin.Host)
	assert.Equal(t, "env-model", services[0].Plugin.LLMModel)

	t.Setenv(LLMModelEnvVar, "")
	_, err = Init("", "unused").ReadConfigurationsServices()
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "GIDEON_SERVICES_CONFIG[0]") && strings.Contains(err.Error(), "GIDEON_LLM_MODEL"), err.Error())
}

// Services that take the LLM host, model and key from the environment carry
// no inline key, load with only the environment set, and pass validation.
func TestEnvDrivenServicesConfig(t *testing.T) {
	dir := filepath.Join("testdata", "env-services")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "sk-", entry.Name())
	}

	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv(LLMHostEnvVar, "http://stub/v1/chat/completions")
	t.Setenv(LLMModelEnvVar, "stub-model")
	t.Setenv("GIDEON_LLM_API_KEY", "test-key")
	services, err := Init("", dir).ReadConfigurationsServices()
	require.NoError(t, err)
	llm := 0
	for _, svc := range services {
		if svc.Plugin.LLMProvider == "" {
			continue
		}
		llm++
		assert.Equal(t, "http://stub/v1/chat/completions", svc.Plugin.Host, svc.Filename)
		assert.Equal(t, "stub-model", svc.Plugin.LLMModel, svc.Filename)
		assert.Equal(t, "${GIDEON_LLM_API_KEY}", svc.Plugin.OpenAISecretKey, svc.Filename)
	}
	assert.Equal(t, 2, llm, "llm-ssh and llm-tcp are the LLM decoys")
	assert.Len(t, services, 3)
	result := Validate(services, nil)
	for _, r := range result.Results {
		for _, issue := range r.Issues {
			assert.NotEqual(t, LevelError, issue.Level, "%s: %s", r.Filename, issue.Message)
		}
	}
	assert.Zero(t, result.TotalErrors)
}

func TestRedactedForLog(t *testing.T) {
	svc := GideonServiceConfiguration{Protocol: "ssh", Plugin: Plugin{
		Host: "https://gateway.example/v1/chat/completions", OpenAISecretKey: "sk-inline-secret", LLMModel: "m",
	}}
	got := fmt.Sprint(svc.redactedForLog())
	assert.NotContains(t, got, "sk-inline-secret")
	assert.NotContains(t, got, "gateway.example")
	assert.Equal(t, "sk-inline-secret", svc.Plugin.OpenAISecretKey, "original is not modified")

	svc.Plugin.OpenAISecretKey = "${EXAMPLE_API_KEY}"
	assert.Contains(t, fmt.Sprint(svc.redactedForLog()), "${EXAMPLE_API_KEY}")
}
