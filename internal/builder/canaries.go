package builder

import (
	"fmt"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/protocols"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

// canaryDrainDeadline bounds how long Close waits for queued client input.
const canaryDrainDeadline = time.Second

// canarySource is implemented by the strategies that can recognize canaries.
type canarySource interface {
	SetCanaries(*canary.Detector)
}

// startCanaries opens the registry, connects it to the protocol strategies and
// to bait, and starts the opt-in API. It does nothing unless core.canaries is
// enabled, and refuses to start without a key.
func (b *Builder) startCanaries() error {
	core := b.gideonCoreConfigurations
	if !core.Core.Canaries.Enabled || b.canaryRegistry != nil {
		return nil
	}
	config := core.Core.Canaries.WithDefaults()

	key, err := canary.KeyFromEnv()
	if err != nil {
		return fmt.Errorf("starting canaries: %w", err)
	}
	if config.API.Enabled {
		if strings.TrimSpace(config.API.BearerToken) == "" {
			return fmt.Errorf("core.canaries.api.enabled requires a bearer token: set %s", parser.CanaryTokenEnvVar)
		}
		if err := b.checkOperatorAddress(canaryAPIName, config.API.ListenAddress); err != nil {
			return err
		}
	}
	if err := core.CheckCanaryRegistry(); err != nil {
		return fmt.Errorf("core.canaries.registry %w", err)
	}

	registry, err := canary.Open(config.Registry, key)
	if err != nil {
		return fmt.Errorf("starting canaries: %w", err)
	}
	b.canaryRegistry = registry
	b.canaryRedactor.use(registry)
	if err := registry.KeepHits(int64(config.HitLogMaxBytes)); err != nil {
		return fmt.Errorf("starting canaries: %w", err)
	}
	if err := registry.Ensure(config.Tokens); err != nil {
		return fmt.Errorf("core.canaries.tokens: %w", err)
	}
	if config.PromptBait {
		registry.EnablePrompts()
	}
	if engine := core.Core.Bait.Engine; engine != nil {
		registry.SetBaseURL(engine.BaseURL())
		if err := engine.UseCanaries(registry); err != nil {
			return fmt.Errorf("placing canaries in bait: %w", err)
		}
		registry.OnChange(func() {
			if err := engine.RefreshCanaries(); err != nil {
				log.Errorf("bait still has the canaries from before the last change: %s", err.Error())
			}
		})
	}

	b.canaries, err = canary.NewDetector(canary.DetectorConfig{
		RateLimitRequests:      config.RateLimitRequests,
		RateLimitWindowSeconds: config.RateLimitWindowSeconds,
		QueueSize:              config.QueueSize,
	}, registry, tracer.GetInstance(b.traceStrategy))
	if err != nil {
		return fmt.Errorf("starting canaries: %w", err)
	}
	for _, protocol := range protocols.RegisteredStrategies() {
		if source, ok := b.serviceGroup.StrategyForProtocol(protocol).(canarySource); ok {
			source.SetCanaries(b.canaries)
		}
	}
	log.Infof("Canaries enabled, %d in the registry", len(registry.List()))

	if !config.API.Enabled {
		return nil
	}
	b.canaryAPI, err = canary.StartAPI(canary.APIConfig{
		ListenAddress:     config.API.ListenAddress,
		BearerToken:       config.API.BearerToken,
		RequestsPerMinute: config.API.RequestsPerMinute,
	}, registry)
	if err != nil {
		return err
	}
	log.Infof("Canary API listening on %s", b.canaryAPI.Addr())
	return nil
}

// closeCanaries runs after the protocol servers stopped, which feed the
// detector, and before the event outputs.
func (b *Builder) closeCanaries() {
	if b.canaryAPI != nil {
		if err := b.canaryAPI.Close(); err != nil {
			log.Errorf("error closing canary API: %s", err.Error())
		}
		b.canaryAPI = nil
	}
	b.canaries.Close(canaryDrainDeadline)
	b.canaries = nil
	if b.canaryRegistry != nil {
		if err := b.canaryRegistry.Close(); err != nil {
			log.Errorf("error closing canary registry: %s", err.Error())
		}
		b.canaryRegistry = nil
	}
}
