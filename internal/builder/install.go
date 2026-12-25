package builder

import (
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/protocols"
)

// installUser is implemented by the strategies whose keys or pages differ
// between installations.
type installUser interface {
	SetInstall(*identity.Install)
}

// useInstall passes the identity of the installation to the strategies.
func (b *Builder) useInstall() {
	install := b.gideonCoreConfigurations.Core.Identity.Install
	if install == nil {
		return
	}
	for _, protocol := range protocols.RegisteredStrategies() {
		if user, ok := b.serviceGroup.StrategyForProtocol(protocol).(installUser); ok {
			user.SetInstall(install)
		}
	}
}
