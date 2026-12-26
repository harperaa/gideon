package parser

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func clearOperatorEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"GIDEON_ANALYST_ENABLED", "GIDEON_ANALYST_PROVIDER", "GIDEON_ANALYST_HOST", "GIDEON_ANALYST_MODEL",
		"GIDEON_ANALYST_API_KEY", "GIDEON_ANALYSIS_REPORTS_DIRECTORY", "GIDEON_ANALYST_MAX_ANALYSES_PER_MINUTE",
		"GIDEON_ANALYST_CHAT_ENABLED", "GIDEON_ANALYST_CHAT_LISTEN_ADDRESS", "GIDEON_ANALYST_TOKEN",
		"GIDEON_ANALYST_DETONATION_REPORTS_DIRECTORY",
		"GIDEON_ENRICHMENT_ENABLED", "GIDEON_ENRICHMENT_ASN_DATABASE", "GIDEON_ENRICHMENT_REVERSE_DNS",
		AbuseIPDBKeyEnvVar, GreyNoiseKeyEnvVar,
	} {
		t.Setenv(name, "")
	}
}

func TestAnalyst_ShippedConfigurationIsOff(t *testing.T) {
	clearOperatorEnv(t)
	shipped, err := os.ReadFile("../../configurations/gideon.yaml")
	require.NoError(t, err)
	core, err := readCoreYAML(t, string(shipped))
	require.NoError(t, err)
	assert.False(t, core.Core.Analyst.Enabled)
	assert.False(t, core.Core.Analyst.Chat.Enabled)
	assert.False(t, core.Core.Enrichment.Enabled)
	assert.Empty(t, core.Core.Analyst.Host, "an unset variable must not leave its reference")
	assert.Equal(t, core.Core.Analyst.WithDefaults(), core.Core.Analyst, "the file shows the defaults")
	assert.Equal(t, core.Core.Enrichment.WithDefaults(), core.Core.Enrichment)

	empty, err := readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.Equal(t, core.Core.Analyst, empty.Core.Analyst.WithDefaults())
	assert.Equal(t, core.Core.Enrichment, empty.Core.Enrichment.WithDefaults())
}

func TestAnalyst_Environment(t *testing.T) {
	clearOperatorEnv(t)
	const yamlDoc = `
core:
  analyst:
    host: "${GIDEON_ANALYST_HOST:-https://openrouter.ai/api/v1/chat/completions}"
    model: "${GIDEON_ANALYST_MODEL}"
    apiKey: "${OTHER_SECRET}"
`
	t.Setenv("OTHER_SECRET", "must-not-be-read")
	core, err := readCoreYAML(t, yamlDoc)
	require.NoError(t, err)
	assert.Equal(t, "https://openrouter.ai/api/v1/chat/completions", core.Core.Analyst.Host)
	assert.Empty(t, core.Core.Analyst.Model)
	assert.Equal(t, "${OTHER_SECRET}", core.Core.Analyst.APIKey)

	t.Setenv("GIDEON_ANALYST_ENABLED", "true")
	t.Setenv("GIDEON_ANALYST_PROVIDER", "openai")
	t.Setenv("GIDEON_ANALYST_HOST", "https://llm.example.com/v1/chat/completions")
	t.Setenv("GIDEON_ANALYST_MODEL", "example/model")
	t.Setenv("GIDEON_ANALYST_API_KEY", "synthetic-key")
	t.Setenv("GIDEON_ANALYSIS_REPORTS_DIRECTORY", "/reports")
	t.Setenv("GIDEON_ANALYST_DETONATION_REPORTS_DIRECTORY", "/detonations")
	t.Setenv("GIDEON_ANALYST_MAX_ANALYSES_PER_MINUTE", "3")
	t.Setenv("GIDEON_ANALYST_CHAT_ENABLED", "true")
	t.Setenv("GIDEON_ANALYST_CHAT_LISTEN_ADDRESS", "127.0.0.1:9001")
	t.Setenv("GIDEON_ANALYST_TOKEN", "synthetic-token")
	core, err = readCoreYAML(t, yamlDoc)
	require.NoError(t, err)
	assert.Equal(t, Analyst{
		Enabled: true, Provider: "openai", Host: "https://llm.example.com/v1/chat/completions", Model: "example/model",
		APIKey: "synthetic-key", ReportsDirectory: "/reports", DetonationReportsDirectory: "/detonations", MaxAnalysesPerMinute: 3,
		Chat: AnalystChat{Enabled: true, ListenAddress: "127.0.0.1:9001", BearerToken: "synthetic-token"},
	}, core.Core.Analyst)
	assert.Zero(t, ValidateCore(core, "gideon.yaml").TotalErrors)
}

func TestOperatorEnvironment_Invalid(t *testing.T) {
	for _, name := range []string{
		"GIDEON_ANALYST_ENABLED", "GIDEON_ANALYST_CHAT_ENABLED", "GIDEON_ANALYST_MAX_ANALYSES_PER_MINUTE",
		"GIDEON_ENRICHMENT_ENABLED", "GIDEON_ENRICHMENT_REVERSE_DNS",
	} {
		t.Run(name, func(t *testing.T) {
			clearOperatorEnv(t)
			t.Setenv(name, "maybe")
			_, err := readCoreYAML(t, "core: {}")
			assert.ErrorContains(t, err, name)
		})
	}
}

func issueText(issues []ValidationIssue, level string) string {
	var out []string
	for _, issue := range issues {
		if issue.Level == level {
			out = append(out, issue.Message)
		}
	}
	return strings.Join(out, "\n")
}

func TestValidateAnalyst(t *testing.T) {
	openAI := Analyst{Enabled: true, Provider: "openai", Host: "https://llm.example.com/v1", Model: "m", APIKey: "k"}
	chat := func(address, token string) Analyst {
		return Analyst{Enabled: true, Chat: AnalystChat{Enabled: true, ListenAddress: address, BearerToken: token}}
	}
	with := func(change func(*Analyst)) Analyst {
		config := openAI
		change(&config)
		return config
	}
	for name, tc := range map[string]struct {
		config           Analyst
		errors, warnings string
	}{
		"disabled is not checked": {config: Analyst{Provider: "bad", MaxPromptBytes: -1}},
		"local needs nothing":     {config: Analyst{Enabled: true}},
		"openai":                  {config: openAI},
		"no model":                {config: Analyst{Enabled: true, Provider: " None "}},
		"negative reanalyzes":     {config: Analyst{Enabled: true, Chat: AnalystChat{ReanalyzesPerMinute: -1}}, errors: "chat.reanalyzesPerMinute"},
		"unknown provider":        {config: Analyst{Enabled: true, Provider: "other"}, errors: "provider"},
		"openai without host":     {config: with(func(a *Analyst) { a.Host = "" }), errors: "GIDEON_ANALYST_HOST"},
		"openai without model":    {config: with(func(a *Analyst) { a.Model = "" }), errors: "GIDEON_ANALYST_MODEL"},
		"openai without key":      {config: with(func(a *Analyst) { a.APIKey = "" }), errors: "GIDEON_ANALYST_API_KEY"},
		"other variable":          {config: with(func(a *Analyst) { a.APIKey = "${OTHER}" }), errors: "not expanded"},
		"host is not a URL":       {config: with(func(a *Analyst) { a.Host = "llm.example.com" }), errors: "http or https URL"},
		"plain http":              {config: with(func(a *Analyst) { a.Host = "http://llm.example.com/v1" }), warnings: "plain http"},
		"loopback http":           {config: with(func(a *Analyst) { a.Host = "http://localhost:8000/v1" })},
		"prompt is too small":     {config: Analyst{Enabled: true, MaxPromptBytes: 10}, errors: "maxPromptBytes"},
		"negative limit":          {config: Analyst{Enabled: true, QueueSize: -1}, errors: "queueSize"},
		"chat":                    {config: chat("", "token")},
		"chat without token":      {config: chat("", " "), errors: "GIDEON_ANALYST_TOKEN"},
		"chat token reference":    {config: chat("", "${OTHER}"), errors: "not expanded"},
		"chat address":            {config: chat("2114", "token"), errors: "host:port"},
		"chat port":               {config: chat("127.0.0.1:0", "token"), errors: "port from"},
		"chat is public":          {config: chat("0.0.0.0:2114", "token"), warnings: "not a loopback address"},
	} {
		t.Run(name, func(t *testing.T) {
			issues := validateAnalyst(tc.config, "gideon.yaml")
			for level, want := range map[string]string{LevelError: tc.errors, LevelWarning: tc.warnings} {
				if want == "" {
					assert.Empty(t, issueText(issues, level))
				} else {
					assert.Contains(t, issueText(issues, level), want)
				}
			}
		})
	}
}

func TestEnrichment_EnvironmentAndValidation(t *testing.T) {
	clearOperatorEnv(t)
	t.Setenv("GIDEON_ENRICHMENT_ENABLED", "true")
	core, err := readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.Contains(t, issueText(validateEnrichment(core.Core.Enrichment, "f"), LevelError), "has no source")

	t.Setenv("GIDEON_ENRICHMENT_ASN_DATABASE", "/data/asn.mmdb")
	t.Setenv("GIDEON_ENRICHMENT_REVERSE_DNS", "true")
	t.Setenv(AbuseIPDBKeyEnvVar, "synthetic-a")
	t.Setenv(GreyNoiseKeyEnvVar, "synthetic-g")
	core, err = readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.Equal(t, Enrichment{
		Enabled: true, ASNDatabase: "/data/asn.mmdb", ReverseDNS: true, AbuseIPDBKey: "synthetic-a", GreyNoiseKey: "synthetic-g",
	}, core.Core.Enrichment)
	assert.Zero(t, ValidateCore(core, "f").TotalErrors)

	core.Core.Enrichment.QueueSize = -1
	assert.Contains(t, issueText(validateEnrichment(core.Core.Enrichment, "f"), LevelError), "queueSize")
}
