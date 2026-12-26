package builder

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/harperaa/gideon/v3/internal/analyst"
	"github.com/harperaa/gideon/v3/internal/enrich"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/sampleupload"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

// operatorDrainDeadline bounds how long Close waits for a running analysis and
// a running lookup, each.
const operatorDrainDeadline = 2 * time.Second

// deferredTracer passes events to the tracer once there is one. The analyst and
// the enricher need a tracer to be created, and the tracer needs the strategy
// that they wrap.
type deferredTracer struct {
	ready atomic.Pointer[tracer.Tracer]
}

func (d *deferredTracer) set(target tracer.Tracer) {
	d.ready.Store(&target)
}

// TraceEvent drops events that come before set. There are none in practice:
// both producers react to events of services that start later.
func (d *deferredTracer) TraceEvent(event tracer.Event) {
	if target := d.ready.Load(); target != nil {
		(*target).TraceEvent(event)
	}
}

// startOperatorFeatures starts the opt-in enrichment and analyst and adds them
// in front of the trace strategy. They only observe events and trace new ones:
// neither is connected to a protocol strategy. With canaries, their values are
// removed from the events before that.
func (b *Builder) startOperatorFeatures() error {
	// The detonation API belongs to another process, but no decoy may answer in
	// its place.
	if address := detonationAPIAddress(b.gideonCoreConfigurations); address != "" {
		if err := b.checkServiceAddresses(detonationAPIName, address); err != nil {
			return err
		}
	}
	target := &deferredTracer{}
	if err := b.startEnrichment(target); err != nil {
		return err
	}
	if err := b.startAnalyst(target); err != nil {
		return err
	}
	b.startCanaryRedaction()
	if b.enricher != nil || b.analyst != nil {
		target.set(tracer.GetInstance(b.traceStrategy))
	}
	return nil
}

func (b *Builder) startEnrichment(trace tracer.Tracer) error {
	config := b.gideonCoreConfigurations.Core.Enrichment
	if !config.Enabled || b.enricher != nil {
		return nil
	}
	config = config.WithDefaults()

	enricher, err := enrich.New(enrich.Config{
		ASNDatabase:      config.ASNDatabase,
		ReverseDNS:       config.ReverseDNS,
		AbuseIPDBKey:     config.AbuseIPDBKey,
		GreyNoiseKey:     config.GreyNoiseKey,
		CacheTTL:         time.Duration(config.CacheTTLSeconds) * time.Second,
		LookupsPerMinute: config.LookupsPerMinute,
		QueueSize:        config.QueueSize,
	}, trace)
	if err != nil {
		return fmt.Errorf("starting enrichment: %w", err)
	}
	b.enricher = enricher
	b.traceStrategy = enricher.Wrap(b.traceStrategy)
	log.Info("Passive IP enrichment enabled")
	return nil
}

// startAnalyst refuses to start the chat without a token or on an address that
// something else uses, and a local model on the port of a decoy.
func (b *Builder) startAnalyst(trace tracer.Tracer) error {
	config := b.gideonCoreConfigurations.Core.Analyst
	if !config.Enabled || b.analyst != nil {
		return nil
	}
	config = config.WithDefaults()

	chat := analyst.ChatConfig{}
	if config.Chat.Enabled {
		if strings.TrimSpace(config.Chat.BearerToken) == "" {
			return fmt.Errorf("core.analyst.chat.enabled requires a bearer token: set %s", parser.AnalystTokenEnvVar)
		}
		chat = analyst.ChatConfig{
			ListenAddress:       config.Chat.ListenAddress,
			BearerToken:         config.Chat.BearerToken,
			RequestsPerMinute:   config.Chat.RequestsPerMinute,
			ReanalyzesPerMinute: config.Chat.ReanalyzesPerMinute,
		}
		if err := b.checkOperatorAddress(analystChatName, chat.ListenAddress); err != nil {
			return err
		}
	}
	b.analystModelAddress = localModelAddress(config)
	if b.analystModelAddress != "" {
		if err := b.checkServiceAddresses(analystModelName, b.analystModelAddress); err != nil {
			return err
		}
	}

	a, err := analyst.New(analyst.Config{
		Provider:         config.Provider,
		Host:             config.Host,
		Model:            config.Model,
		APIKey:           config.APIKey,
		ReportsDirectory: config.ReportsDirectory,

		DetonationReportsDirectory: config.DetonationReportsDirectory,
		QuarantineDirectory:        b.gideonCoreConfigurations.Core.Artifacts.WithDefaults().Directory,

		MaxInteractions:   config.MaxInteractions,
		IdleTimeout:       time.Duration(config.IdleTimeoutSeconds) * time.Second,
		MaxPerMinute:      config.MaxAnalysesPerMinute,
		SourceCooldown:    time.Duration(config.SourceCooldownSeconds) * time.Second,
		QueueSize:         config.QueueSize,
		MaxPromptBytes:    config.MaxPromptBytes,
		MaxResponseTokens: config.MaxResponseTokens,
		Chat:              chat,
	}, trace)
	if err != nil {
		return fmt.Errorf("starting analyst: %w", err)
	}
	b.analyst = a
	b.traceStrategy = a.Wrap(b.traceStrategy)
	log.Infof("Analyst enabled with provider %s", config.Provider)
	if address := a.ChatAddr(); address != "" {
		log.Infof("Analyst chat listening on %s", address)
	}
	return nil
}

// startSampleUpload starts the opt-in upload API in front of artifact capture.
// It refuses to start without capture, without a token, or on an address that
// something else uses.
func (b *Builder) startSampleUpload() error {
	config := b.gideonCoreConfigurations.Core.Artifacts.WithDefaults()
	if !config.Upload.Enabled || b.sampleUpload != nil {
		return nil
	}
	if b.artifactCapture == nil {
		return errors.New("core.artifacts.upload.enabled requires core.artifacts.enabled")
	}
	if strings.TrimSpace(config.Upload.BearerToken) == "" {
		return fmt.Errorf("core.artifacts.upload.enabled requires a bearer token: set %s", parser.UploadTokenEnvVar)
	}
	if err := b.checkOperatorAddress(sampleUploadName, config.Upload.ListenAddress); err != nil {
		return err
	}
	server, err := sampleupload.Start(sampleupload.Config{
		ListenAddress:     config.Upload.ListenAddress,
		BearerToken:       config.Upload.BearerToken,
		RequestsPerMinute: config.Upload.RequestsPerMinute,
		MaxBytes:          config.MaxArtifactBytes,
	}, b.artifactCapture)
	if err != nil {
		return err
	}
	b.sampleUpload = server
	log.Infof("Sample upload listening on %s", server.Addr())
	return nil
}

// localModelAddress returns the address of a model on this machine, or "". A
// decoy on that port would answer in place of the model.
func localModelAddress(config parser.Analyst) string {
	if config.Provider == parser.AnalystProviderNone {
		return ""
	}
	host := config.Host
	if host == "" && config.Provider == parser.AnalystProviderLocal {
		host = analyst.DefaultLocalHost
	}
	parsed, err := url.Parse(host)
	if err != nil {
		return ""
	}
	name := parsed.Hostname()
	if ip := net.ParseIP(name); name != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return ""
	}
	port := parsed.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[parsed.Scheme]
	}
	return net.JoinHostPort(name, port)
}

// Names of the operator listeners in messages.
const (
	liveEventsName   = "live event stream"
	analystChatName  = "analyst chat"
	analystModelName = "local analyst model"
	sampleUploadName = "sample upload"
	canaryAPIName    = "canary API"
)

type operatorAddress struct {
	name    string
	address string
}

// operatorAddresses lists the addresses that no decoy may use.
func (b *Builder) operatorAddresses() []operatorAddress {
	var used []operatorAddress
	if b.liveEvents != nil {
		used = append(used, operatorAddress{liveEventsName, b.liveEvents.Addr()})
	}
	if address := b.analyst.ChatAddr(); address != "" {
		used = append(used, operatorAddress{analystChatName, address})
	}
	if b.analyst != nil && b.analystModelAddress != "" {
		used = append(used, operatorAddress{analystModelName, b.analystModelAddress})
	}
	if b.sampleUpload != nil {
		used = append(used, operatorAddress{sampleUploadName, b.sampleUpload.Addr()})
	}
	if b.canaryAPI != nil {
		used = append(used, operatorAddress{canaryAPIName, b.canaryAPI.Addr()})
	}
	if address := detonationAPIAddress(b.gideonCoreConfigurations); address != "" {
		used = append(used, operatorAddress{detonationAPIName, address})
	}
	return used
}

// checkOperatorAddress refuses a listen address that Prometheus, another
// operator listener or a honeypot service uses.
func (b *Builder) checkOperatorAddress(name, address string) error {
	if prom := b.gideonCoreConfigurations.Core.Prometheus; prom.Enabled && addressesOverlap(address, strings.TrimSpace(prom.Port)) {
		return fmt.Errorf("%s address %s conflicts with the prometheus listener on %s", name, address, prom.Port)
	}
	for _, used := range b.operatorAddresses() {
		if addressesOverlap(address, used.address) {
			return fmt.Errorf("%s address %s conflicts with the %s on %s", name, address, used.name, used.address)
		}
	}
	return b.checkServiceAddresses(name, address)
}

func (b *Builder) checkServiceAddresses(name, address string) error {
	for _, svc := range b.gideonServicesConfiguration {
		if addressesOverlap(address, strings.TrimSpace(svc.Address)) {
			return fmt.Errorf("%s address %s conflicts with honeypot service %s:%s", name, address, strings.ToLower(svc.Protocol), svc.Address)
		}
	}
	return nil
}

// withoutOperatorConflicts removes the remotely supplied services whose address
// overlaps an operator listener, so a decoy never shares its port.
func (b *Builder) withoutOperatorConflicts(services []parser.GideonServiceConfiguration) []parser.GideonServiceConfiguration {
	used := b.operatorAddresses()
	if len(used) == 0 {
		return services
	}
	kept := make([]parser.GideonServiceConfiguration, 0, len(services))
	for _, svc := range services {
		if name := conflictingListener(used, svc.Address); name != "" {
			log.Errorf("skipping service %s:%s: its address conflicts with the %s", svc.Protocol, svc.Address, name)
			continue
		}
		kept = append(kept, svc)
	}
	return kept
}

func conflictingListener(used []operatorAddress, address string) string {
	for _, listener := range used {
		if addressesOverlap(listener.address, strings.TrimSpace(address)) {
			return listener.name
		}
	}
	return ""
}
