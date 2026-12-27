package builder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harperaa/gideon/v3/internal/analyst"
	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/enrich"
	"github.com/harperaa/gideon/v3/internal/liveevents"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/protocols"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
	"github.com/harperaa/gideon/v3/internal/sampleupload"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	amqp "github.com/rabbitmq/amqp091-go"
	log "github.com/sirupsen/logrus"
)

const RabbitmqQueueName = "event"

var (
	amqpDial            = amqp.Dial
	amqpCloseChannel    = func(ch *amqp.Channel) error { return ch.Close() }
	amqpCloseConnection = func(conn *amqp.Connection) error { return conn.Close() }
)

type Builder struct {
	gideonServicesConfiguration []parser.GideonServiceConfiguration
	gideonCoreConfigurations    *parser.GideonCoreConfigurations
	traceStrategy               tracer.Strategy
	rabbitMQChannel             *amqp.Channel
	rabbitMQConnection          *amqp.Connection
	logsFile                    *os.File
	startedServices             []plugin.ServicePlugin
	servicesCancel              context.CancelFunc

	serviceGroup     *protocols.ServiceGroup
	prometheusServer *http.Server
	gideonCloud      *plugins.GideonCloud
	liveEvents       *liveevents.Server
	artifactCapture  *artifacts.Capturer
	sampleUpload     *sampleupload.Server
	canaryRegistry   *canary.Registry
	canaries         *canary.Detector
	canaryAPI        *canary.API
	canaryRedactor   *canaryRedactor
	enricher        *enrich.Enricher
	analyst          *analyst.Analyst
	// analystModelAddress is set when the analyst uses a model on this machine.
	analystModelAddress string

	reloadMu sync.Mutex
	closing  atomic.Bool
}

func (b *Builder) setTraceStrategy(traceStrategy tracer.Strategy) {
	b.traceStrategy = traceStrategy
}

func (b *Builder) buildLogger(configurations parser.Logging) error {
	output := io.Writer(os.Stdout)

	if configurations.LogsPath != "" {
		logsFile, err := os.OpenFile(configurations.LogsPath, os.O_APPEND|os.O_CREATE|os.O_RDWR, 0666)
		if err != nil {
			return err
		}
		output = io.MultiWriter(os.Stdout, logsFile)
		b.logsFile = logsFile
	}

	log.SetOutput(output)

	log.SetFormatter(&log.JSONFormatter{
		DisableTimestamp: configurations.LogDisableTimestamp,
	})
	log.SetReportCaller(configurations.DebugReportCaller)
	if configurations.Debug {
		log.SetLevel(log.DebugLevel)
	} else {
		log.SetLevel(log.InfoLevel)
	}
	return nil
}

func (b *Builder) buildRabbitMQ(rabbitMQURI string) error {
	rabbitMQConnection, err := amqpDial(rabbitMQURI)
	if err != nil {
		return err
	}

	b.rabbitMQChannel, err = rabbitMQConnection.Channel()
	if err != nil {
		rabbitMQConnection.Close()
		return err
	}

	if _, err = b.rabbitMQChannel.QueueDeclare(RabbitmqQueueName, false, false, false, false, nil); err != nil {
		rabbitMQConnection.Close()
		return err
	}

	b.rabbitMQConnection = rabbitMQConnection
	return nil
}

// shutdownDeadline bounds how long Close waits for protocol servers to drain.
var shutdownDeadline = 5 * time.Second

// artifactDrainDeadline bounds how long Close waits for queued artifacts.
const artifactDrainDeadline = 2 * time.Second

func (b *Builder) Close() error {
	b.reloadMu.Lock()
	defer b.reloadMu.Unlock()

	if !b.closing.CompareAndSwap(false, true) {
		return nil
	}

	// Stop background service plugins first so their goroutines drain before
	// other teardown.
	if b.servicesCancel != nil {
		b.servicesCancel()
	}
	for _, svc := range b.startedServices {
		svc.Stop()
	}
	b.startedServices = nil
	b.servicesCancel = nil

	if b.serviceGroup != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
		if err := b.serviceGroup.StopAll(ctx); err != nil {
			log.Errorf("error stopping protocol servers: %s", err.Error())
		}
		cancel()
	}

	if b.sampleUpload != nil {
		if err := b.sampleUpload.Close(); err != nil {
			log.Errorf("error closing sample upload: %s", err.Error())
		}
		b.sampleUpload = nil
	}

	// After the servers above, which feed it, and before the event outputs.
	b.artifactCapture.Close(artifactDrainDeadline)
	b.artifactCapture = nil
	b.closeCanaries()

	b.analyst.Close(operatorDrainDeadline)
	b.analyst = nil
	b.enricher.Close(operatorDrainDeadline)
	b.enricher = nil

	if b.gideonCloud != nil {
		b.gideonCloud.Stop()
	}

	// After the protocol servers, so that subscribers still get their last events.
	if b.liveEvents != nil {
		if err := b.liveEvents.Close(); err != nil {
			log.Errorf("error closing live event stream: %s", err.Error())
		}
		b.liveEvents = nil
	}

	if b.prometheusServer != nil {
		// Close, not Shutdown, as on main: an in-flight /metrics request
		// must not hold up shutdown past the protocol deadline.
		if err := b.prometheusServer.Close(); err != nil {
			log.Errorf("error closing Prometheus server: %s", err.Error())
		}
		b.prometheusServer = nil
	}

	if b.logsFile != nil {
		if err := b.logsFile.Close(); err != nil {
			log.Errorf("error closing log file: %s", err.Error())
		}
	}

	var errs []error
	if b.rabbitMQChannel != nil {
		if err := amqpCloseChannel(b.rabbitMQChannel); err != nil {
			errs = append(errs, fmt.Errorf("error closing RabbitMQ channel: %w", err))
		} else {
			b.rabbitMQChannel = nil
		}
	}
	if b.rabbitMQConnection != nil {
		if err := amqpCloseConnection(b.rabbitMQConnection); err != nil {
			errs = append(errs, fmt.Errorf("error closing RabbitMQ connection: %w", err))
		} else {
			b.rabbitMQConnection = nil
		}
	}
	if len(errs) > 0 {
		b.closing.Store(false)
		return errors.Join(errs...)
	}
	return nil
}

// refusePlaceholders makes sure that no client sees the names that stand in
// while a configuration is only validated.
func refusePlaceholders(services []parser.GideonServiceConfiguration) error {
	for _, svc := range services {
		// The pages of a gated site have names although its file has no variables.
		gated := plugins.GatedPlugin(svc) != "" && svc.Organization != nil && svc.Organization.Placeholder
		if svc.Placeholders || gated {
			return fmt.Errorf("service %s has placeholders instead of names, because there is no install identity", svc.Address)
		}
	}
	return nil
}

func (b *Builder) Run() error {
	if p := b.gideonCoreConfigurations.Core.Persona.Resolved; p != nil && p.Placeholder {
		return fmt.Errorf("persona %q has placeholders instead of names, because there is no install identity", p.Name)
	}
	if err := refusePlaceholders(b.gideonServicesConfiguration); err != nil {
		return err
	}
	deployConf := b.gideonCoreConfigurations.Core.MCPDeploy
	if deployConf.Enabled && deployConf.AuthToken == "" {
		return errors.New("core.mcp-deploy.enabled requires a non-empty core.mcp-deploy.auth-token")
	}

	if err := b.startLiveEvents(); err != nil {
		return err
	}

	// After the live event stream, which then also gets their events, and
	// before the first use of the tracer.
	if err := b.startOperatorFeatures(); err != nil {
		return err
	}

	if err := b.startPrometheus(); err != nil {
		return err
	}

	// Start registered background service plugins.
	svcCtx, cancel := context.WithCancel(context.Background())
	b.servicesCancel = cancel
	for _, svc := range plugin.Services() {
		if err := svc.Start(svcCtx); err != nil {
			log.Errorf("Error starting service plugin %q, continuing without it: %s",
				svc.Metadata().Name, err.Error())
			continue
		}
		b.startedServices = append(b.startedServices, svc)
	}

	// Init Protocol strategies via ServiceGroup
	b.serviceGroup = protocols.NewServiceGroup(b.traceStrategy)
	b.useInstall()

	// The gideon:deploy MCP tool is an operator feature: wire it only
	// when explicitly enabled, and always behind the auth token.
	if deployConf.Enabled {
		if mcpStrategy, ok := b.serviceGroup.StrategyForProtocol("mcp").(*MCP.MCPStrategy); ok {
			mcpStrategy.EnableDeploy(b.DeployService, deployConf.AuthToken)
		}
	}

	if err := b.startArtifactCapture(); err != nil {
		return err
	}
	if err := b.startSampleUpload(); err != nil {
		return err
	}
	if err := b.startCanaries(); err != nil {
		return err
	}
	if err := b.useAgentFiles(); err != nil {
		return err
	}

	var cloud *plugins.GideonCloud
	var cloudHash string
	if b.gideonCoreConfigurations.Core.GideonCloud.Enabled {
		conf := b.gideonCoreConfigurations.Core.GideonCloud

		cloud = plugins.InitGideonCloud(conf.URI, conf.AuthToken, b.handleCloudConfigChange, time.Duration(conf.PollingIntervalSeconds)*time.Second, nil)

		cloud.UsePersona(b.gideonCoreConfigurations.Core.Persona.ForServices())
		cloud.UseBait(b.gideonCoreConfigurations.Core.Bait.Engine)
		b.gideonCloud = cloud

		if honeypotsConfiguration, hash, err := cloud.GetHoneypotsConfigurations(); err != nil {
			return err
		} else {
			b.gideonServicesConfiguration = b.withoutOperatorConflicts(honeypotsConfiguration)
			cloudHash = hash
			if err := refusePlaceholders(b.gideonServicesConfiguration); err != nil {
				return err
			}
		}
	}

	started, err := b.serviceGroup.InitServices(b.gideonServicesConfiguration)
	if err != nil {
		return err
	}

	log.Infof("Started %d of %d service(s)", started, len(b.gideonServicesConfiguration))

	// Poll only once the services are up, seeded with the hash they started from.
	if cloud != nil {
		cloud.StartPolling(cloudHash, b.retryPendingServices)
	}
	return nil
}

// retryPendingServices retries the services that failed to start. It runs on
// every Cloud poll and does nothing before Run or once Close has started.
func (b *Builder) retryPendingServices() {
	b.reloadMu.Lock()
	defer b.reloadMu.Unlock()

	if b.closing.Load() || b.serviceGroup == nil {
		return
	}
	b.serviceGroup.RetryPending()
}

func (b *Builder) handleCloudConfigChange(newConfigs []parser.GideonServiceConfiguration, _ string) error {
	return b.Reload(newConfigs)
}

func (b *Builder) Reload(newConfigs []parser.GideonServiceConfiguration) error {
	b.reloadMu.Lock()
	defer b.reloadMu.Unlock()

	if b.closing.Load() {
		log.Warn("reload skipped: builder is closing")
		return nil
	}

	if b.serviceGroup == nil {
		return errors.New("reload called before Run()")
	}

	newConfigs = b.withoutOperatorConflicts(newConfigs)

	// Failures are per service (fallback or pending) and logged by Reload;
	// newConfigs is always the desired state from now on.
	b.serviceGroup.Reload(b.gideonServicesConfiguration, newConfigs)
	b.gideonServicesConfiguration = newConfigs
	return nil
}

func (b *Builder) DeployService(cfg parser.GideonServiceConfiguration) error {
	b.reloadMu.Lock()
	defer b.reloadMu.Unlock()

	if b.closing.Load() {
		return errors.New("builder is closing")
	}

	cfg.Protocol = strings.ToLower(strings.TrimSpace(cfg.Protocol))
	cfg.Address = strings.TrimSpace(cfg.Address)

	// Never send operator credentials (e.g. OPEN_AI_SECRET_KEY) to a host
	// chosen by the deploy caller.
	if cfg.Plugin.Host != "" {
		return errors.New("plugin.host cannot be set on deployed services")
	}
	// The caller must not learn which files exist.
	if cfg.Plugin.ReasoningPackPath != "" {
		return errors.New("plugin.reasoningPackPath cannot be set on deployed services")
	}
	// Persona variables and bait templates are resolved only in configuration
	// read at load time, never in text received by a running service.
	if cfg.UsesPersona() {
		return errors.New("persona variables cannot be used in deployed services")
	}
	if cfg.UsesBait() {
		return errors.New("bait templates cannot be used in deployed services")
	}

	if err := validateDeployAddress(cfg.Address); err != nil {
		return err
	}

	key := cfg.Protocol + ":" + cfg.Address
	if prom := b.gideonCoreConfigurations.Core.Prometheus; prom.Enabled && addressesOverlap(strings.TrimSpace(prom.Port), cfg.Address) {
		return fmt.Errorf("service %s conflicts with the prometheus listener on %s", key, prom.Port)
	}
	if name := conflictingListener(b.operatorAddresses(), cfg.Address); name != "" {
		return fmt.Errorf("service %s conflicts with the %s", key, name)
	}
	for _, existing := range b.gideonServicesConfiguration {
		if addressesOverlap(strings.TrimSpace(existing.Address), cfg.Address) {
			return fmt.Errorf("service %s already exists (address %s in use by %s)", key, existing.Address, strings.ToLower(existing.Protocol))
		}
	}

	strategy := b.serviceGroup.StrategyForProtocol(cfg.Protocol)
	if strategy == nil {
		return fmt.Errorf("protocol %q not supported", cfg.Protocol)
	}

	if err := b.serviceGroup.InitService(cfg, strategy); err != nil {
		return fmt.Errorf("failed to deploy %s: %w", key, err)
	}

	b.gideonServicesConfiguration = append(b.gideonServicesConfiguration, cfg)
	log.Infof("Deployed %s %s", strings.ToUpper(cfg.Protocol), cfg.Address)
	return nil
}

// addressesOverlap reports whether two listen addresses would compete for the
// same traffic. A wildcard host ("", 0.0.0.0, ::) overlaps every host on the
// same port: BSD/macOS let a specific-IP bind succeed next to a wildcard one,
// so relying on the OS to refuse the second bind is not enough.
// Hostnames (e.g. "localhost") and named ports are treated conservatively:
// a hostname overlaps any host on the same port.
func addressesOverlap(a, b string) bool {
	if a == b {
		return true
	}
	hostA, portA, errA := net.SplitHostPort(a)
	hostB, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil {
		return false
	}
	numA, errA := net.LookupPort("tcp", portA)
	numB, errB := net.LookupPort("tcp", portB)
	if errA != nil || errB != nil || numA != numB {
		return false
	}
	if isWildcardHost(hostA) || isWildcardHost(hostB) {
		return true
	}
	ipA, ipB := net.ParseIP(hostA), net.ParseIP(hostB)
	if ipA == nil || ipB == nil {
		return true
	}
	return ipA.Equal(ipB)
}

// validateDeployAddress requires a deployed address to be an IP literal (or
// empty host) with a numeric port, so overlap checks are exact.
func validateDeployAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid address %q: %w", address, err)
	}
	if host != "" && net.ParseIP(host) == nil {
		return fmt.Errorf("invalid address %q: host must be an IP address", address)
	}
	// Port 0 is rejected: the stored address would not match the port the
	// OS picks, so later overlap checks could not see it.
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid address %q: port must be a number from 1 to 65535", address)
	}
	return nil
}

func isWildcardHost(host string) bool {
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

// startLiveEvents starts the opt-in live event stream and adds it in front of
// the configured trace strategy. It refuses to start without a token or on an
// address used by a honeypot service or the Prometheus listener.
func (b *Builder) startLiveEvents() error {
	config := b.gideonCoreConfigurations.Core.Tracings.LiveEvents
	if !config.Enabled || b.liveEvents != nil {
		return nil
	}
	if strings.TrimSpace(config.BearerToken) == "" {
		return fmt.Errorf("core.tracings.liveEvents.enabled requires a bearer token: set %s", parser.LiveEventsTokenEnvVar)
	}
	address := config.ListenAddress
	if address == "" {
		address = parser.DefaultLiveEventsListenAddress
	}

	if err := b.checkOperatorAddress(liveEventsName, address); err != nil {
		return err
	}

	server, err := liveevents.Start(liveevents.Config{ListenAddress: address, BearerToken: config.BearerToken})
	if err != nil {
		return err
	}
	b.liveEvents = server
	b.traceStrategy = server.Wrap(b.traceStrategy)
	log.Infof("Live event stream listening on %s", server.Addr())
	return nil
}

// artifactSource is implemented by the strategies that can capture artifacts.
type artifactSource interface {
	SetArtifactCapture(*artifacts.Capturer)
}

// startArtifactCapture opens the quarantine and connects it to the protocol
// strategies. It does nothing unless core.artifacts is enabled, and refuses to
// start when the quarantine directory is not private.
func (b *Builder) startArtifactCapture() error {
	config := b.gideonCoreConfigurations.Core.Artifacts
	if !config.Enabled || b.artifactCapture != nil {
		return nil
	}
	config = config.WithDefaults()

	capture, err := artifacts.New(artifacts.Config{
		Directory:              config.Directory,
		MinBodyBytes:           config.MinBodyBytes,
		MaxArtifactBytes:       config.MaxArtifactBytes,
		MaxTotalBytes:          config.MaxTotalBytes,
		RateLimitRequests:      config.RateLimitRequests,
		RateLimitWindowSeconds: config.RateLimitWindowSeconds,
		QueueSize:              config.QueueSize,
	}, tracer.GetInstance(b.traceStrategy))
	if err != nil {
		return fmt.Errorf("starting artifact capture: %w", err)
	}
	b.artifactCapture = capture
	for _, protocol := range protocols.RegisteredStrategies() {
		if source, ok := b.serviceGroup.StrategyForProtocol(protocol).(artifactSource); ok {
			source.SetArtifactCapture(capture)
		}
	}
	log.Info("Artifact capture enabled")
	return nil
}

func (b *Builder) startPrometheus() error {
	config := b.gideonCoreConfigurations.Core.Prometheus
	if !config.Enabled || b.prometheusServer != nil {
		return nil
	}

	mux := http.NewServeMux()
	mux.Handle(config.Path, promhttp.Handler())
	listener, err := net.Listen("tcp", config.Port)
	if err != nil {
		return fmt.Errorf("error init Prometheus: %w", err)
	}

	server := &http.Server{Addr: listener.Addr().String(), Handler: mux}
	b.prometheusServer = server
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving Prometheus: %s", err.Error())
		}
	}()
	return nil
}

// build returns a degraded Builder for the initial startup phase.
// Only the configuration and tracing fields survive; the caller should
// use the original Builder (not the build copy) for Reload / Close.
func (b *Builder) build() *Builder {
	return &Builder{
		gideonServicesConfiguration: b.gideonServicesConfiguration,
		traceStrategy:               b.traceStrategy,
		gideonCoreConfigurations:    b.gideonCoreConfigurations,
		prometheusServer:            b.prometheusServer,
	}
}

func NewBuilder() *Builder {
	return &Builder{}
}
