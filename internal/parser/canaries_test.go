package parser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var syntheticCanaryKey = strings.Repeat("synthetic-", 4)

func clearCanaryEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"GIDEON_CANARIES_ENABLED", "GIDEON_CANARIES_REGISTRY", "GIDEON_CANARIES_RATE_LIMIT_REQUESTS",
		"GIDEON_CANARIES_RATE_LIMIT_WINDOW_SECONDS", "GIDEON_CANARIES_QUEUE_SIZE", "GIDEON_CANARY_API_ENABLED",
		"GIDEON_CANARIES_HIT_LOG_MAX_BYTES", "GIDEON_CANARIES_PROMPT_BAIT",
		"GIDEON_CANARIES_CREDENTIAL_TRAIL", "GIDEON_CANARY_LISTEN_ADDRESS", CanaryTokenEnvVar, canary.KeyEnv,
	} {
		t.Setenv(name, "")
	}
}

func TestCanaries_ShippedConfigurationIsOff(t *testing.T) {
	clearCanaryEnv(t)
	shipped, err := os.ReadFile("../../configurations/gideon.yaml")
	require.NoError(t, err)
	core, err := readCoreYAML(t, string(shipped))
	require.NoError(t, err)
	canaries := core.Core.Canaries
	assert.False(t, canaries.Enabled)
	assert.False(t, canaries.API.Enabled)
	assert.False(t, canaries.PromptBait)
	assert.False(t, canaries.CredentialTrail)
	assert.Empty(t, canaries.API.BearerToken, "an unset variable must not leave its reference")
	assert.Empty(t, canaries.Tokens)
	assert.Equal(t, canaries.WithDefaults(), canaries, "the file shows the defaults")
}

func TestCanaries_YAMLAndEnvironment(t *testing.T) {
	clearCanaryEnv(t)
	core, err := readCoreYAML(t, `
core:
  canaries:
    enabled: true
    registry: /data/canaries/registry.json
    promptBait: true
    credentialTrail: true
    tokens:
      - type: credential
        label: app-database
        username: svc-app
        placements:
          - service: ftp
            location: /backup/.env
`)
	require.NoError(t, err)
	assert.Equal(t, []canary.Request{{
		Type: "credential", Label: "app-database", Username: "svc-app",
		Placements: []canary.Placement{{Service: "ftp", Location: "/backup/.env"}},
	}}, core.Core.Canaries.Tokens)
	assert.True(t, core.Core.Canaries.PromptBait)
	assert.True(t, core.Core.Canaries.CredentialTrail)

	for name, value := range map[string]string{
		"GIDEON_CANARIES_ENABLED": "true", "GIDEON_CANARIES_REGISTRY": "/data/registry.json",
		"GIDEON_CANARIES_RATE_LIMIT_REQUESTS": "5", "GIDEON_CANARIES_RATE_LIMIT_WINDOW_SECONDS": "6",
		"GIDEON_CANARIES_QUEUE_SIZE": "7", "GIDEON_CANARIES_HIT_LOG_MAX_BYTES": "70000", "GIDEON_CANARY_API_ENABLED": "true",
		"GIDEON_CANARIES_CREDENTIAL_TRAIL": "true", "GIDEON_CANARIES_PROMPT_BAIT": "true", "GIDEON_CANARY_LISTEN_ADDRESS": "127.0.0.1:9005", CanaryTokenEnvVar: "synthetic-token",
	} {
		t.Setenv(name, value)
	}
	core, err = readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.Equal(t, Canaries{
		Enabled: true, Registry: "/data/registry.json", RateLimitRequests: 5, RateLimitWindowSeconds: 6, QueueSize: 7, HitLogMaxBytes: 70000,
		PromptBait: true, CredentialTrail: true,
		API: CanaryAPI{Enabled: true, ListenAddress: "127.0.0.1:9005", BearerToken: "synthetic-token"},
	}, core.Core.Canaries)

	t.Setenv("GIDEON_CANARIES_PROMPT_BAIT", "maybe")
	_, err = readCoreYAML(t, "core: {}")
	require.ErrorContains(t, err, "GIDEON_CANARIES_PROMPT_BAIT")
	t.Setenv("GIDEON_CANARIES_PROMPT_BAIT", "")

	t.Setenv("GIDEON_CANARIES_QUEUE_SIZE", "many")
	_, err = readCoreYAML(t, "core: {}")
	require.ErrorContains(t, err, "GIDEON_CANARIES_QUEUE_SIZE")
	t.Setenv("GIDEON_CANARY_API_ENABLED", "maybe")
	_, err = readCoreYAML(t, "core: {}")
	assert.ErrorContains(t, err, "GIDEON_CANARY_API_ENABLED")
}

func TestValidateCore_Canaries(t *testing.T) {
	clearCanaryEnv(t)
	dir := t.TempDir()
	open := filepath.Join(dir, "open")
	require.NoError(t, os.Mkdir(open, 0o700))
	require.NoError(t, os.Chmod(open, 0o755))
	url := canary.Request{Type: canary.TypeURL, Label: "report"}

	for name, tc := range map[string]struct {
		change           func(*GideonCoreConfigurations)
		key              string
		errors, warnings string
	}{
		"valid": {change: func(*GideonCoreConfigurations) {}},
		"off is not checked": {key: "-", change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries = Canaries{QueueSize: -1}
		}},
		"prompt bait": {change: func(c *GideonCoreConfigurations) { c.Core.Canaries.PromptBait = true }},
		"prompt bait without canaries does nothing": {key: "-", change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries = Canaries{PromptBait: true}
		}},
		"credential trail": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.CredentialTrail, c.Core.Bait.AgentFiles = true, true
		}},
		"credential trail without agent files": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.CredentialTrail = true
		}, warnings: "credentialTrail does nothing"},
		"credential trail without canaries": {key: "-", change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries, c.Core.Bait.AgentFiles = Canaries{CredentialTrail: true}, true
		}, warnings: "credentialTrail does nothing"},
		"no key":    {key: "-", change: func(*GideonCoreConfigurations) {}, errors: canary.KeyEnv + " is not set"},
		"short key": {key: "synthetic-short", change: func(*GideonCoreConfigurations) {}, errors: "too short"},
		"registry in the quarantine": {change: func(c *GideonCoreConfigurations) {
			c.Core.Artifacts.Directory = filepath.Join(dir, "canaries")
		}, errors: "must not be inside"},
		"registry in the analysis reports": {change: func(c *GideonCoreConfigurations) {
			c.Core.Analyst.ReportsDirectory = dir
		}, errors: "must not be inside"},
		"registry in the detonation reports": {change: func(c *GideonCoreConfigurations) {
			c.Core.Detonation.ReportsDirectory = dir
		}, errors: "must not be inside"},
		"registry in the default reports": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.Registry = "./reports/registry.json"
		}, errors: "must not be inside"},
		"open directory": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.Registry = filepath.Join(open, "registry.json")
		}, errors: "remove group and other access"},
		"negative limit": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.RateLimitRequests = -1
		}, errors: "rateLimitRequests must be from"},
		"small hit log": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.HitLogMaxBytes = 1000
		}, errors: "hitLogMaxBytes must be from 65536"},
		"bad token": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.Tokens = []canary.Request{{Type: "beacon", Label: "a"}}
		}, errors: "tokens[0]"},
		"same label": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.Tokens = []canary.Request{url, url}
		}, errors: "more than once"},
		"no bearer token": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.API.BearerToken = " "
		}, errors: CanaryTokenEnvVar},
		"other variable": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.API.BearerToken = "${OTHER}"
		}, errors: "not expanded"},
		"no port": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.API.ListenAddress = "2117"
		}, errors: "host:port"},
		"port zero": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.API.ListenAddress = "127.0.0.1:0"
		}, errors: "port from"},
		"every interface": {change: func(c *GideonCoreConfigurations) {
			c.Core.Canaries.API.ListenAddress = ":2117"
		}, warnings: "not a loopback address"},
	} {
		t.Run(name, func(t *testing.T) {
			switch tc.key {
			case "":
				t.Setenv(canary.KeyEnv, syntheticCanaryKey)
			case "-":
			default:
				t.Setenv(canary.KeyEnv, tc.key)
			}
			core := &GideonCoreConfigurations{}
			core.Core.Canaries = Canaries{
				Enabled: true, Registry: filepath.Join(dir, "canaries", "registry.json"),
				Tokens: []canary.Request{url}, API: CanaryAPI{Enabled: true, BearerToken: "token"},
			}
			tc.change(core)
			issues := ValidateCore(core, "gideon.yaml").Results[0].Issues
			for level, want := range map[string]string{LevelError: tc.errors, LevelWarning: tc.warnings} {
				text := issueText(issues, level)
				if want == "" {
					assert.Empty(t, text)
				} else {
					assert.Contains(t, text, want)
				}
				assert.NotContains(t, text, "synthetic", "the key is never shown")
			}
		})
	}
}
