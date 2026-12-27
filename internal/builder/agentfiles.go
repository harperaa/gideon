package builder

import (
	"fmt"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/protocols"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"
	log "github.com/sirupsen/logrus"
)

// trailUser is implemented by the strategies that are part of the credential
// trail.
type trailUser interface {
	SetTrail(*trail.Trail)
}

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
	credentialTrail := b.startTrail(&files)
	for _, protocol := range protocols.RegisteredStrategies() {
		strategy := b.serviceGroup.StrategyForProtocol(protocol)
		if user, ok := strategy.(agentFileUser); ok {
			user.SetAgentFiles(files)
		}
		if user, ok := strategy.(trailUser); ok {
			user.SetTrail(credentialTrail)
		}
	}
	return nil
}

// startTrail returns the credential trail and adds its clues to files. It
// returns nil unless core.canaries.credentialTrail is on together with canaries,
// which recognize the derived values. The decoys work without the trail, so a
// failure does not stop them.
func (b *Builder) startTrail(files *bait.AgentFiles) *trail.Trail {
	if !b.gideonCoreConfigurations.Core.Canaries.CredentialTrail || b.canaryRegistry == nil {
		return nil
	}
	credentialTrail, web, err := trail.New(b.canaryRegistry, tracer.GetInstance(b.traceStrategy), files.Web)
	if err != nil {
		log.Warnf("core.canaries.credentialTrail stays off: %s", err.Error())
		return nil
	}
	files.Web = web
	log.Info("Credential trail enabled")
	return credentialTrail
}
