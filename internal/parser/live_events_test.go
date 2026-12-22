package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readLiveEvents(t *testing.T, yamlDoc string) (LiveEvents, error) {
	t.Helper()
	p := Init("gideon.yaml", "")
	p.readFileBytesByFilePathDependency = func(string) ([]byte, error) { return []byte(yamlDoc), nil }
	cfg, err := p.ReadConfigurationsCore()
	if err != nil {
		return LiveEvents{}, err
	}
	return cfg.Core.Tracings.LiveEvents, nil
}

func clearLiveEventsEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"GIDEON_LIVE_EVENTS_ENABLED", "GIDEON_LIVE_EVENTS_LISTEN_ADDRESS", LiveEventsTokenEnvVar} {
		t.Setenv(name, "")
	}
}

const liveEventsYAML = `
core:
  tracings:
    liveEvents:
      enabled: true
      bearerToken: "${GIDEON_LIVE_EVENTS_TOKEN}"
`

func TestLiveEvents_Defaults(t *testing.T) {
	clearLiveEventsEnv(t)
	got, err := readLiveEvents(t, "core: {}")
	require.NoError(t, err)
	assert.Equal(t, LiveEvents{ListenAddress: "127.0.0.1:2113"}, got)
}

func TestLiveEvents_TokenReference(t *testing.T) {
	clearLiveEventsEnv(t)
	got, err := readLiveEvents(t, liveEventsYAML)
	require.NoError(t, err)
	assert.True(t, got.Enabled)
	assert.Empty(t, got.BearerToken, "an unset variable must not leave the reference as the token")

	t.Setenv(LiveEventsTokenEnvVar, "from-env")
	got, err = readLiveEvents(t, liveEventsYAML)
	require.NoError(t, err)
	assert.Equal(t, "from-env", got.BearerToken)
}

func TestLiveEvents_EnvOverrides(t *testing.T) {
	clearLiveEventsEnv(t)
	t.Setenv("GIDEON_LIVE_EVENTS_ENABLED", "false")
	t.Setenv("GIDEON_LIVE_EVENTS_LISTEN_ADDRESS", "127.0.0.1:9000")
	got, err := readLiveEvents(t, liveEventsYAML)
	require.NoError(t, err)
	assert.False(t, got.Enabled)
	assert.Equal(t, "127.0.0.1:9000", got.ListenAddress)

	t.Setenv("GIDEON_LIVE_EVENTS_ENABLED", "maybe")
	_, err = readLiveEvents(t, liveEventsYAML)
	assert.ErrorContains(t, err, "GIDEON_LIVE_EVENTS_ENABLED")
}

func TestValidateCore_LiveEvents(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   LiveEvents
		errors   int
		warnings int
		message  string
	}{
		{name: "disabled is not checked", config: LiveEvents{ListenAddress: "bad"}},
		{name: "valid", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: "127.0.0.1:2113"}},
		{name: "valid ipv6 loopback", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: "[::1]:2113"}},
		{name: "valid localhost", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: "localhost:2113"}},
		{name: "default address", config: LiveEvents{Enabled: true, BearerToken: "t"}},
		{name: "no token", config: LiveEvents{Enabled: true, BearerToken: " "}, errors: 1, message: "bearerToken is empty"},
		{name: "other variable", config: LiveEvents{Enabled: true, BearerToken: "${OTHER}"}, errors: 1, message: "not expanded"},
		{name: "no port", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: "127.0.0.1"}, errors: 1, message: "host:port"},
		{name: "port out of range", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: "127.0.0.1:0"}, errors: 1, message: "port from 1 to 65535"},
		{name: "every interface", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: ":2113"}, warnings: 1, message: "not a loopback address"},
		{name: "public address", config: LiveEvents{Enabled: true, BearerToken: "t", ListenAddress: "192.0.2.1:2113"}, warnings: 1, message: "not a loopback address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := &GideonCoreConfigurations{}
			core.Core.Tracings.LiveEvents = tc.config
			result := ValidateCore(core, "gideon.yaml")
			assert.Equal(t, tc.errors, result.TotalErrors)
			assert.Equal(t, tc.warnings, result.TotalWarnings)
			if tc.message != "" {
				require.Len(t, result.Results[0].Issues, 1)
				assert.Contains(t, result.Results[0].Issues[0].Message, tc.message)
			}
		})
	}
}
