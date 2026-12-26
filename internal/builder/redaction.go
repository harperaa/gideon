package builder

import (
	"errors"
	"sync/atomic"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

// canaryRedactor keeps the values of canaries out of events and logs. The trace
// strategy is wrapped before the registry is open, so it gets the registry
// later. No decoy is running until then. Decoys do not use it: what a client
// sees never changes.
type canaryRedactor struct {
	registry atomic.Pointer[canary.Registry]
}

// startCanaryRedaction must run after everything else was added to the trace
// strategy, so that all outputs get only what it lets through, and before the
// first use of the tracer.
func (b *Builder) startCanaryRedaction() {
	if !b.gideonCoreConfigurations.Core.Canaries.Enabled || b.canaryRedactor != nil {
		return
	}
	b.canaryRedactor = &canaryRedactor{}
	b.traceStrategy = b.canaryRedactor.wrap(b.traceStrategy)
	log.AddHook(b.canaryRedactor)
}

// use sets the registry. It stays in use after the registry is closed, for the
// events that are still on their way.
func (c *canaryRedactor) use(registry *canary.Registry) {
	if c != nil {
		c.registry.Store(registry)
	}
}

func (c *canaryRedactor) wrap(next tracer.Strategy) tracer.Strategy {
	return func(event tracer.Event) {
		if registry := c.registry.Load(); registry != nil {
			event = registry.RedactEvent(event)
		}
		next(event)
	}
}

// Levels implements log.Hook.
func (c *canaryRedactor) Levels() []log.Level { return log.AllLevels }

// Fire implements log.Hook. Some messages quote what a client sent, such as the
// address of a request that failed. The entry is a copy that only this call
// uses.
func (c *canaryRedactor) Fire(entry *log.Entry) error {
	registry := c.registry.Load()
	if registry == nil {
		return nil
	}
	entry.Message = registry.Redact(entry.Message)
	for name, value := range entry.Data {
		switch value := value.(type) {
		case string:
			entry.Data[name] = registry.Redact(value)
		case error:
			text := value.Error()
			if clean := registry.Redact(text); clean != text {
				entry.Data[name] = errors.New(clean)
			}
		}
	}
	return nil
}
