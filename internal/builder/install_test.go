package builder

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/protocols"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/HTTP"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/SSH"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/TCP"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Placeholders are for validation only: no listener starts with them.
func TestRun_RefusesPlaceholders(t *testing.T) {
	p, err := persona.Load("startup", "", nil)
	require.NoError(t, err)
	require.True(t, p.Placeholder)
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Persona.Resolved = p
	assert.ErrorContains(t, b.Run(), "placeholders instead of names")
	assert.Nil(t, b.serviceGroup, "nothing was started")

	// The same applies when no persona is selected and a service has variables.
	b.gideonCoreConfigurations.Core.Persona.Resolved = nil
	b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{{Address: "127.0.0.1:0", Placeholders: true}}
	assert.ErrorContains(t, b.Run(), "placeholders instead of names")
	assert.Nil(t, b.serviceGroup, "nothing was started")
}

// The strategies that have keys or generated pages can take the identity.
func TestUseInstall(t *testing.T) {
	for _, strategy := range []any{&SSH.SSHStrategy{}, &TCP.TCPStrategy{}, &HTTP.HTTPStrategy{}, &MCP.MCPStrategy{}} {
		assert.Implements(t, (*installUser)(nil), strategy)
	}

	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.serviceGroup = protocols.NewServiceGroup(func(tracer.Event) {})
	assert.NotPanics(t, b.useInstall)
	b.gideonCoreConfigurations.Core.Identity.Install = &identity.Install{}
	assert.NotPanics(t, b.useInstall)
}
