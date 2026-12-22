package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func readCoreYAML(t *testing.T, content string) (*GideonCoreConfigurations, error) {
	t.Helper()
	p := Init("", "")
	p.readFileBytesByFilePathDependency = func(string) ([]byte, error) { return []byte(content), nil }
	return p.ReadConfigurationsCore()
}

func TestArtifacts_OffByDefault(t *testing.T) {
	core, err := readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.False(t, core.Core.Artifacts.Enabled)
	assert.Equal(t, Artifacts{
		Directory: "./quarantine", MinBodyBytes: 256, MaxArtifactBytes: 5 << 20, MaxTotalBytes: 1 << 30,
		RateLimitRequests: 30, RateLimitWindowSeconds: 60, QueueSize: 64,
		Upload: ArtifactUpload{ListenAddress: "127.0.0.1:2116", RequestsPerMinute: 10},
	}, core.Core.Artifacts.WithDefaults())
}

func TestArtifacts_YAML(t *testing.T) {
	core, err := readCoreYAML(t, `
core:
  artifacts:
    enabled: true
    directory: "/quarantine/artifacts"
    minBodyBytes: 1
    maxArtifactBytes: 2
    maxTotalBytes: 3
    rateLimitRequests: 4
    rateLimitWindowSeconds: 5
    queueSize: 6
    upload:
      enabled: true
      listenAddress: "127.0.0.1:9003"
      bearerToken: "synthetic-token"
      requestsPerMinute: 7
`)
	require.NoError(t, err)
	want := Artifacts{
		Enabled: true, Directory: "/quarantine/artifacts", MinBodyBytes: 1, MaxArtifactBytes: 2, MaxTotalBytes: 3,
		RateLimitRequests: 4, RateLimitWindowSeconds: 5, QueueSize: 6,
		Upload: ArtifactUpload{Enabled: true, ListenAddress: "127.0.0.1:9003", BearerToken: "synthetic-token", RequestsPerMinute: 7},
	}
	assert.Equal(t, want, core.Core.Artifacts)
	assert.Equal(t, want, core.Core.Artifacts.WithDefaults())
}

func TestArtifacts_Environment(t *testing.T) {
	t.Setenv("GIDEON_ARTIFACTS_ENABLED", "true")
	t.Setenv("GIDEON_ARTIFACTS_DIRECTORY", "/data/artifacts")
	t.Setenv("GIDEON_ARTIFACTS_MIN_BODY_BYTES", "10")
	t.Setenv("GIDEON_ARTIFACTS_MAX_ARTIFACT_BYTES", "20")
	t.Setenv("GIDEON_ARTIFACTS_MAX_TOTAL_BYTES", "30")
	t.Setenv("GIDEON_ARTIFACTS_RATE_LIMIT_REQUESTS", "40")
	t.Setenv("GIDEON_ARTIFACTS_RATE_LIMIT_WINDOW_SECONDS", "50")
	t.Setenv("GIDEON_ARTIFACTS_QUEUE_SIZE", "60")
	core, err := readCoreYAML(t, "core:\n  artifacts:\n    enabled: false\n    directory: other\n")
	require.NoError(t, err)
	assert.Equal(t, Artifacts{
		Enabled: true, Directory: "/data/artifacts", MinBodyBytes: 10, MaxArtifactBytes: 20, MaxTotalBytes: 30,
		RateLimitRequests: 40, RateLimitWindowSeconds: 50, QueueSize: 60,
	}, core.Core.Artifacts)
}

func TestArtifacts_InvalidEnvironment(t *testing.T) {
	for _, name := range []string{
		"GIDEON_ARTIFACTS_ENABLED", "GIDEON_ARTIFACTS_MAX_TOTAL_BYTES", "GIDEON_ARTIFACTS_QUEUE_SIZE",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "many")
			_, err := readCoreYAML(t, "core: {}")
			assert.ErrorContains(t, err, name)
		})
	}
}

func TestValidateCore_Artifacts(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   []string
	}{
		{"defaults", "enabled: true", nil},
		{"disabled is not checked", "queueSize: -1", nil},
		{"negative", "{enabled: true, minBodyBytes: -1, queueSize: -1}", []string{
			"artifacts minBodyBytes must be greater than zero", "artifacts queueSize must be greater than zero",
		}},
		{"too large", "{enabled: true, maxArtifactBytes: 100000000, queueSize: 100000}", []string{
			"artifacts maxArtifactBytes must be at most 67108864", "artifacts queueSize must be at most 10000",
		}},
		{"total below one artifact", "{enabled: true, maxTotalBytes: 1000}", []string{
			"artifacts maxTotalBytes must not be smaller than maxArtifactBytes",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core := &GideonCoreConfigurations{}
			require.NoError(t, yaml.Unmarshal([]byte(tt.config), &core.Core.Artifacts))
			result := ValidateCore(core, "gideon.yaml")
			var messages []string
			for _, issue := range result.Results[0].Issues {
				messages = append(messages, issue.Message)
			}
			assert.Equal(t, tt.want, messages)
			assert.Equal(t, len(tt.want), result.TotalErrors)
		})
	}
}
