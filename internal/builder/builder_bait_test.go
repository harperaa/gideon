package builder

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
)

// Like persona variables, bait templates are resolved only in configuration that
// is read at load time.
func TestDeployService_RefusesBait(t *testing.T) {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	err := b.DeployService(parser.GideonServiceConfiguration{
		Protocol: "http",
		Address:  "127.0.0.1:18080",
		Commands: []parser.Command{{RegexStr: ".*", Bait: "env"}},
	})
	assert.ErrorContains(t, err, "bait templates cannot be used in deployed services")
}
