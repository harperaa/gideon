package builder

import (
	"fmt"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/protocols"
)

// agentFileUser is implemented by the strategies that can serve agent files.
type agentFileUser interface {
	SetAgentFiles(bait.AgentFiles)
}

// useAgentFiles passes the agent files to the strategies. It does nothing unless
// core.bait.agentFiles is on.
func (b *Builder) useAgentFiles() error {
	config := b.gideonCoreConfigurations.Core.Bait
	if !config.AgentFiles || config.Engine == nil {
		return nil
	}
	files, err := config.Engine.AgentFiles()
	if err != nil {
		return fmt.Errorf("core.bait.agentFiles: %w", err)
	}
	config.Engine.WarnRandomSeed()
	for _, protocol := range protocols.RegisteredStrategies() {
		if user, ok := b.serviceGroup.StrategyForProtocol(protocol).(agentFileUser); ok {
			user.SetAgentFiles(files)
		}
	}
	return nil
}
