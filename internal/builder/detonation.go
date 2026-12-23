package builder

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

const detonationAPIName = "detonation API"

// detonationAPIAddress returns the configured address of the detonation API, or
// "" when it is off.
func detonationAPIAddress(core *parser.GideonCoreConfigurations) string {
	if core == nil || !core.Core.Detonation.Enabled || !core.Core.Detonation.API.Enabled {
		return ""
	}
	return core.Core.Detonation.WithDefaults().API.ListenAddress
}

// CheckDetonationAPI refuses a detonation API without a token, or on an address
// that a honeypot service, Prometheus or another operator listener is configured
// to use. It is for the detonation process, which starts none of these.
func CheckDetonationAPI(core *parser.GideonCoreConfigurations, services []parser.GideonServiceConfiguration) error {
	address := detonationAPIAddress(core)
	if address == "" {
		return nil
	}
	if strings.TrimSpace(core.Core.Detonation.API.BearerToken) == "" {
		return fmt.Errorf("core.detonation.api.enabled requires a bearer token: set %s", parser.DetonationTokenEnvVar)
	}

	var used []operatorAddress
	if prometheus := core.Core.Prometheus; prometheus.Enabled {
		used = append(used, operatorAddress{"prometheus listener", strings.TrimSpace(prometheus.Port)})
	}
	if live := core.Core.Tracings.LiveEvents; live.Enabled {
		listen := live.ListenAddress
		if listen == "" {
			listen = parser.DefaultLiveEventsListenAddress
		}
		used = append(used, operatorAddress{liveEventsName, listen})
	}
	if analyst := core.Core.Analyst.WithDefaults(); analyst.Enabled {
		if analyst.Chat.Enabled {
			used = append(used, operatorAddress{analystChatName, analyst.Chat.ListenAddress})
		}
		if model := localModelAddress(analyst); model != "" {
			used = append(used, operatorAddress{analystModelName, model})
		}
	}
	if upload := core.Core.Artifacts.WithDefaults().Upload; upload.Enabled {
		used = append(used, operatorAddress{sampleUploadName, upload.ListenAddress})
	}
	if canaries := core.Core.Canaries.WithDefaults(); canaries.Enabled && canaries.API.Enabled {
		used = append(used, operatorAddress{canaryAPIName, canaries.API.ListenAddress})
	}
	for _, service := range services {
		used = append(used, operatorAddress{"honeypot service " + strings.ToLower(service.Protocol), strings.TrimSpace(service.Address)})
	}
	for _, other := range used {
		if addressesOverlap(address, other.address) {
			return fmt.Errorf("%s address %s conflicts with the %s on %s", detonationAPIName, address, other.name, other.address)
		}
	}
	return nil
}

// EventOutput sends events to the configured outputs for a process that runs no
// honeypot. Each call returns once the event was handed over, so nothing is lost
// when a one-shot command ends.
type EventOutput struct {
	mu      sync.Mutex
	builder *Builder
}

// NewEventOutput sets up logging and connects the outputs.
func NewEventOutput(core *parser.GideonCoreConfigurations) (*EventOutput, error) {
	b := NewBuilder()
	if _, err := NewDirector(b).BuildGideon(core, nil); err != nil {
		return nil, fmt.Errorf("starting event output: %w", err)
	}
	return &EventOutput{builder: b}, nil
}

// TraceEvent implements tracer.Tracer.
func (o *EventOutput) TraceEvent(event tracer.Event) {
	event.DateTime = time.Now().UTC().Format(time.RFC3339)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.builder.traceStrategy(event)
}

// Close disconnects the outputs.
func (o *EventOutput) Close() error {
	return o.builder.Close()
}
