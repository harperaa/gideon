package builder

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/HTTP"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/SSH"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuilder_AgentFiles(t *testing.T) {
	assert.Implements(t, (*agentFileUser)(nil), &HTTP.HTTPStrategy{})
	assert.Implements(t, (*agentFileUser)(nil), &SSH.SSHStrategy{})
	for _, enabled := range []bool{false, true} {
		engine, err := bait.New(bait.Options{Seed: "test"})
		require.NoError(t, err)
		b := NewBuilder()
		b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
		b.gideonCoreConfigurations.Core.Bait = parser.BaitConfig{Engine: engine, AgentFiles: enabled}
		b.traceStrategy = func(tracer.Event) {}
		decoy := httpServiceOn(freeLoopbackAddr(t))
		decoy.Commands = []parser.Command{{RegexStr: ".*", Handler: "home", StatusCode: 200}}
		require.NoError(t, decoy.CompileCommandRegex())
		b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{decoy}
		require.NoError(t, b.Run())
		page := fetch(t, "http://"+decoy.Address+"/llms.txt")
		if enabled {
			assert.Contains(t, page, "(/openapi.json)")
		} else {
			assert.Equal(t, "home", page)
		}
		require.NoError(t, b.Close())
	}
}
