package builder

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The deploy tool receives its configuration over the network, so variables in
// it are refused even when a persona is configured.
func TestDeployService_RefusesPersonaVariables(t *testing.T) {
	p, err := persona.Load("startup", "", nil)
	require.NoError(t, err)
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Persona.Resolved = p

	err = b.DeployService(parser.GideonServiceConfiguration{
		Protocol:    "http",
		Address:     "127.0.0.1:18080",
		Description: "{{.Persona.Company}}",
	})
	assert.ErrorContains(t, err, "persona variables cannot be used in deployed services")
}
