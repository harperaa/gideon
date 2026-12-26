package builder

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewDirector(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	assert.Same(t, b, d.builder)
}

func TestBuildGideon_Standard(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	result, err := d.BuildGideon(&parser.GideonCoreConfigurations{}, nil)

	require.NoError(t, err)
	require.NotNil(t, result)
	assert.NotNil(t, result.traceStrategy)
}

func TestBuildGideon_StoresServicesConfig(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	services := []parser.GideonServiceConfiguration{
		{Address: "0.0.0.0:2222", Protocol: "ssh"},
		{Address: "0.0.0.0:8080", Protocol: "http"},
	}

	result, err := d.BuildGideon(&parser.GideonCoreConfigurations{}, services)
	require.NoError(t, err)
	assert.Equal(t, services, result.gideonServicesConfiguration)
}

func TestBuildGideon_GideonCloud(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	coreConfig := &parser.GideonCoreConfigurations{}
	coreConfig.Core.GideonCloud.Enabled = true
	coreConfig.Core.GideonCloud.URI = "http://localhost:8080"
	coreConfig.Core.GideonCloud.AuthToken = "token"

	result, err := d.BuildGideon(coreConfig, nil)

	require.NoError(t, err)
	assert.NotNil(t, result.traceStrategy)
}

func TestGideonCloudStrategy_SendEventError(t *testing.T) {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{
		Core: struct {
			Logging     parser.Logging     `yaml:"logging"`
			Tracings    parser.Tracings    `yaml:"tracings"`
			Prometheus  parser.Prometheus  `yaml:"prometheus"`
			GideonCloud parser.GideonCloud `yaml:"gideon-cloud"`
			MCPDeploy   parser.MCPDeploy   `yaml:"mcp-deploy"`
			Artifacts   parser.Artifacts   `yaml:"artifacts"`
			Analyst     parser.Analyst     `yaml:"analyst"`
			Enrichment  parser.Enrichment  `yaml:"enrichment"`
			Detonation  parser.Detonation  `yaml:"detonation"`
			Canaries    parser.Canaries    `yaml:"canaries"`

			Identity parser.IdentityConfig `yaml:"identity"`
			Persona  parser.PersonaConfig  `yaml:"persona"`
			Bait     parser.BaitConfig     `yaml:"bait"`

			Banner string `yaml:"banner"`
		}{
			GideonCloud: parser.GideonCloud{
				Enabled:   true,
				URI:       "http://localhost:9999",
				AuthToken: "test-token",
			},
		},
	}
	d := NewDirector(b)

	// Should not panic — just log error
	d.gideonCloudStrategy(tracer.Event{
		Protocol: "SSH",
		Status:   "Stateless",
		ID:       "test-id",
		User:     "root",
		Password: "secret",
	})
}

func TestGideonCloudStrategy_SendEventSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{
		Core: struct {
			Logging     parser.Logging     `yaml:"logging"`
			Tracings    parser.Tracings    `yaml:"tracings"`
			Prometheus  parser.Prometheus  `yaml:"prometheus"`
			GideonCloud parser.GideonCloud `yaml:"gideon-cloud"`
			MCPDeploy   parser.MCPDeploy   `yaml:"mcp-deploy"`
			Artifacts   parser.Artifacts   `yaml:"artifacts"`
			Analyst     parser.Analyst     `yaml:"analyst"`
			Enrichment  parser.Enrichment  `yaml:"enrichment"`
			Detonation  parser.Detonation  `yaml:"detonation"`
			Canaries    parser.Canaries    `yaml:"canaries"`

			Identity parser.IdentityConfig `yaml:"identity"`
			Persona  parser.PersonaConfig  `yaml:"persona"`
			Bait     parser.BaitConfig     `yaml:"bait"`

			Banner string `yaml:"banner"`
		}{
			GideonCloud: parser.GideonCloud{
				Enabled:   true,
				URI:       ts.URL,
				AuthToken: "test-token",
			},
		},
	}
	d := NewDirector(b)

	d.gideonCloudStrategy(tracer.Event{
		Protocol: "SSH",
		Status:   "Stateless",
		ID:       "test-id",
		User:     "root",
		Password: "secret",
	})
}

func TestBuildGideon_InvalidLogPath(t *testing.T) {
	b := NewBuilder()
	d := NewDirector(b)

	coreConfig := &parser.GideonCoreConfigurations{}
	coreConfig.Core.Logging.LogsPath = "/nonexistent/path/that/does/not/exist.log"

	_, err := d.BuildGideon(coreConfig, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no such file or directory")
}

func TestStandardOutStrategy(t *testing.T) {
	d := NewDirector(NewBuilder())

	// Verify the strategy handles a complete event without panicking.
	d.standardOutStrategy(tracer.Event{
		Protocol: "SSH",
		Status:   "Stateless",
		ID:       "test-id",
		User:     "root",
		Password: "secret",
	})
}

// Cannot easily test RabbitMQ connection in unit tests without a mock
