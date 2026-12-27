package builder

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
)

// Whoever deploys a service must not learn which files exist.
func TestDeployService_RefusesReasoningPack(t *testing.T) {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	err := b.DeployService(parser.GideonServiceConfiguration{
		Protocol: "http",
		Address:  "127.0.0.1:18080",
		Commands: []parser.Command{{RegexStr: ".*", Plugin: "DevServerHoneypot"}},
		Plugin:   parser.Plugin{ReasoningPackPath: "/nonexistent/pack.yaml"},
	})
	assert.EqualError(t, err, "plugin.reasoningPackPath cannot be set on deployed services")
}
