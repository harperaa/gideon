package builder

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The decoy takes its names from the installation although its file has no
// variables, so it must not start while there are only placeholders.
func TestRun_RefusesGatedSiteWithPlaceholders(t *testing.T) {
	organization, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	require.True(t, organization.Placeholder)
	service := parser.GideonServiceConfiguration{
		Protocol: "http", Address: "127.0.0.1:0", Description: "plain",
		Commands: []parser.Command{{RegexStr: ".*", Plugin: "DevServerHoneypot"}},
	}
	require.NoError(t, service.ApplyPersona(organization))
	require.False(t, service.Placeholders, "the file has no variables")

	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{service}
	assert.ErrorContains(t, b.Run(), "placeholders instead of names")
	assert.Nil(t, b.serviceGroup, "nothing was started")

	service.Commands[0] = parser.Command{RegexStr: ".*", Handler: "x"}
	assert.NoError(t, refusePlaceholders([]parser.GideonServiceConfiguration{service}), "other services do not show the names")
}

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
