// Package analyst explains recorded sessions and static analysis reports to the
// operator with a language model.
//
// Its output goes to the event outputs and the operator chat only. Nothing in
// this package can answer a honeypot client, and the model has no tools.
package analyst

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/analysis"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/staticreport"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

// Msg of the events this package traces.
const (
	SessionEventMsg  = "Session analysis"
	ArtifactEventMsg = "Artifact analysis"
)

// Values of Config.Provider.
const (
	ProviderLocal  = "local"
	ProviderOpenAI = "openai"
	// ProviderNone uses no language model. Sessions then have only what needs
	// none, such as their timing, and artifacts only their static analysis.
	ProviderNone = "none"
)

// Defaults of the local provider.
const (
	DefaultLocalHost  = "http://127.0.0.1:11434"
	DefaultLocalModel = "llama3"

	localChatPath = "/api/chat"
)

// Unavailable is the summary of an analysis that failed.
const Unavailable = "analysis unavailable"

const (
	maxResponseBytes   = 256 << 10
	maxCachedArtifacts = 1000
	reportPollInterval = 10 * time.Second
	sweepInterval      = time.Second
)

// Values of the reason label of gideon_analyst_dropped_total.
const (
	dropQueueFull    = "queue_full"
	dropCooldown     = "cooldown"
	dropSessionsFull = "sessions_full"
	dropShutdown     = "shutdown"
)

var (
	analysesTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "analyst_analyses_total",
		Help:      "The total number of analyses, by kind and status",
	}, []string{"kind", "status"})
	droppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "analyst_dropped_total",
		Help:      "The total number of sessions that were not analyzed",
	}, []string{"reason"})
)

// Config configures an Analyst.
type Config struct {
	// Provider is ProviderLocal, ProviderOpenAI or ProviderNone.
	Provider string
	// Host is the full request URL. For the local provider, the address of the
	// server is enough.
	Host   string
	Model  string
	APIKey string

	// ReportsDirectory holds the reports of the static analyzer. Artifacts are
	// not explained when it is empty.
	ReportsDirectory string
	// QuarantineDirectory is only used to look up whether an artifact exists.
	// Artifacts cannot be analyzed again when it is empty.
	QuarantineDirectory string
	// DetonationReportsDirectory holds the reports of `gideon detonate`. They
	// are not explained when it is empty.
	DetonationReportsDirectory string

	MaxInteractions  int
	IdleTimeout       time.Duration
	MaxPerMinute      int
	SourceCooldown    time.Duration
	QueueSize         int
	MaxPromptBytes    int
	MaxResponseTokens int

	// Chat starts the operator chat when ListenAddress is set.
	Chat ChatConfig
}

// model is the part of plugins.ChatClient that the analyst uses.
type model interface {
	Complete(ctx context.Context, messages []plugins.Message) (string, error)
}

// job is a closed session or the SHA-256 of a new report.
type job struct {
	session *session
	sha256  string
	// detonation is set when the report comes from a sandbox.
	detonation bool
}

// Analyst analyzes sessions and reports in the background.
type Analyst struct {
	config Config
	trace  tracer.Tracer
	// model is nil when the provider is ProviderNone.
	model        model
	resultSchema *jsonschema.Schema
	// These are for parts of the reply about a session.
	automationSchema     *jsonschema.Schema
	sophisticationSchema *jsonschema.Schema
	limiter              *rate.Limiter
	now                  func() time.Time

	sessions *tracker
	// cooldown holds the sources whose session was analyzed recently.
	cooldown *ttlcache.Cache[string, struct{}]
	// echoes holds the sources whose session with an echo of prompt bait or with
	// strong proof at a reasoning gate was analyzed recently.
	echoes *ttlcache.Cache[string, struct{}]
	// results holds finished analyses by session ID and SHA-256.
	results *ttlcache.Cache[string, *tracer.Analysis]
	queue   chan job
	chat    *chatServer

	// reanalyses holds the requested analyses by SHA-256, until they are
	// explained.
	reanalysesLock sync.Mutex
	reanalyses     map[string]*reanalysis

	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

// New starts the background workers and, if configured, the operator chat.
func New(config Config, trace tracer.Tracer) (*Analyst, error) {
	a, err := newAnalyst(config, trace)
	if err != nil {
		return nil, err
	}
	if config.ReportsDirectory != "" {
		a.restoreReanalyses()
	}
	if config.Chat.ListenAddress != "" {
		if a.chat, err = startChat(config.Chat, a); err != nil {
			a.cancel()
			return nil, err
		}
	}
	a.workers.Go(a.run)
	a.workers.Go(a.sweepSessions)
	if config.ReportsDirectory != "" {
		a.workers.Go(func() { a.watchReports(config.ReportsDirectory, a.pollReports) })
	}
	if config.DetonationReportsDirectory != "" {
		a.workers.Go(func() {
			a.watchReports(config.DetonationReportsDirectory, func(w *reportWatcher) { w.poll(a.queueDetonation) })
		})
	}
	return a, nil
}

func newAnalyst(config Config, trace tracer.Tracer) (*Analyst, error) {
	// A nil *plugins.ChatClient in the interface would not be nil.
	var client model
	if config.Provider == ProviderNone {
		config.Host, config.Model, config.APIKey = "", "", ""
	} else {
		configured, err := newModel(&config)
		if err != nil {
			return nil, err
		}
		client = configured
	}
	if config.MaxInteractions <= 0 || config.IdleTimeout <= 0 || config.MaxPerMinute <= 0 || config.SourceCooldown <= 0 ||
		config.QueueSize <= 0 || config.MaxPromptBytes <= 0 || config.MaxResponseTokens <= 0 {
		return nil, errors.New("analyst limits must be greater than zero")
	}
	compiled, err := compileSchema("result", resultSchema)
	if err != nil {
		return nil, fmt.Errorf("compiling analyst schema: %w", err)
	}
	automation, err := compileSchema("automation", automationSchema)
	if err != nil {
		return nil, fmt.Errorf("compiling automation schema: %w", err)
	}
	sophistication, err := compileSchema("sophistication", sophisticationSchema)
	if err != nil {
		return nil, fmt.Errorf("compiling sophistication schema: %w", err)
	}
	a := &Analyst{
		config:   config,
		trace:    trace,
		model:    client,
		limiter:  rate.NewLimiter(rate.Limit(float64(config.MaxPerMinute)/60), 1),
		now:      time.Now,
		sessions: newTracker(config.MaxInteractions, config.MaxPromptBytes, config.IdleTimeout, time.Now),
		cooldown: ttlcache.New[string, struct{}](10_000, config.SourceCooldown, time.Now),
		echoes:   ttlcache.New[string, struct{}](10_000, config.SourceCooldown, time.Now),
		results:  ttlcache.New[string, *tracer.Analysis](maxCachedArtifacts, recentTTL, time.Now),
		queue:    make(chan job, config.QueueSize),

		resultSchema:         compiled,
		automationSchema:     automation,
		sophisticationSchema: sophistication,
		reanalyses:           make(map[string]*reanalysis),
	}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	return a, nil
}

// NewModel returns a client for the language model of the operator, for other
// operator features than the analyst.
func NewModel(config Config) (*plugins.ChatClient, error) {
	return newModel(&config)
}

// newModel returns a client that asks for a JSON object, and never logs the
// messages or the reply.
func newModel(config *Config) (*plugins.ChatClient, error) {
	settings, err := modelSettings(config)
	if err != nil {
		return nil, err
	}
	return plugins.NewChatClient(settings), nil
}

// modelSettings selects the provider and completes the settings that depend on
// it. The errors do not repeat the host or the key.
func modelSettings(config *Config) (plugins.ChatConfig, error) {
	var none plugins.ChatConfig
	provider := plugins.Ollama
	switch config.Provider {
	case ProviderLocal:
		if config.Host == "" {
			config.Host = DefaultLocalHost
		}
		if config.Model == "" {
			config.Model = DefaultLocalModel
		}
		config.APIKey = ""
	case ProviderOpenAI:
		provider = plugins.OpenAI
		if config.Host == "" || config.Model == "" || config.APIKey == "" {
			return none, errors.New("analyst provider openai requires a host, a model and an API key")
		}
	default:
		return none, fmt.Errorf("invalid analyst provider %q, valid: %s, %s, %s", config.Provider, ProviderLocal, ProviderOpenAI, ProviderNone)
	}
	parsed, err := url.Parse(config.Host)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return none, errors.New("analyst host must be an http or https URL")
	}
	if config.Provider == ProviderLocal && strings.Trim(parsed.Path, "/") == "" {
		parsed.Path = localChatPath
		config.Host = parsed.String()
	}
	return plugins.ChatConfig{
		Provider:         provider,
		Host:             config.Host,
		Model:            config.Model,
		APIKey:           config.APIKey,
		MaxTokens:        config.MaxResponseTokens,
		MaxResponseBytes: maxResponseBytes,
		JSONObject:       true,
		Private:          true,
	}, nil
}

// ChatAddr returns the address the operator chat is bound to, or "".
func (a *Analyst) ChatAddr() string {
	if a == nil || a.chat == nil {
		return ""
	}
	return a.chat.addr()
}

// Close stops the chat and the workers, and waits for at most the given time.
// Sessions that are still queued are not analyzed.
func (a *Analyst) Close(wait time.Duration) {
	if a == nil {
		return
	}
	a.cancel()
	if a.chat != nil {
		a.chat.close()
	}
	done := make(chan struct{})
	go func() {
		a.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(wait):
		log.Warn("analyst: an analysis was still running at shutdown")
	}
}

// Wrap returns a tracer strategy that observes each event and then runs next.
func (a *Analyst) Wrap(next tracer.Strategy) tracer.Strategy {
	return func(event tracer.Event) {
		a.Observe(event)
		next(event)
	}
}

// Observe adds event to its session. It never blocks.
func (a *Analyst) Observe(event tracer.Event) {
	// A step of the credential trail repeats a login, command or request that has
	// an event of its own.
	if event.Analysis != nil || event.Enrichment != nil || event.Detonation != nil || event.Trail != nil || a.ctx.Err() != nil {
		return
	}
	if a.model == nil && event.Canary == nil && event.Gate == nil && event.Protocol == tracer.HTTP.String() {
		return // see enqueue: it must not take the place of other sessions
	}
	closed, evicted := a.sessions.observe(event)
	if evicted {
		droppedTotal.WithLabelValues(dropSessionsFull).Inc()
	}
	if closed != nil {
		a.enqueue(closed)
	}
}

// enqueue queues a closed session, at most one per source and cooldown. The first
// one of a source that repeated prompt bait or gave strong proof at a reasoning
// gate does not have to wait for the cooldown, so there are never more than two. The other limits apply to it too.
func (a *Analyst) enqueue(s *session) {
	if len(s.entries) == 0 {
		return // connected, but did nothing
	}
	if a.model == nil && len(s.commands) == 0 && !s.promptBait && !s.promptFetch && s.gate == gateNone && !s.toolChain {
		return // nothing can be said about it without a model
	}
	first := a.cooldown.Add(s.sourceIP, struct{}{})
	firstEcho := (s.promptBait || s.provenAgent()) && a.echoes.Add(s.sourceIP, struct{}{})
	if !first && !firstEcho {
		droppedTotal.WithLabelValues(dropCooldown).Inc()
		return
	}
	select {
	case a.queue <- job{session: s}:
	default:
		if first {
			a.cooldown.Delete(s.sourceIP)
		}
		if firstEcho {
			a.echoes.Delete(s.sourceIP)
		}
		droppedTotal.WithLabelValues(dropQueueFull).Inc()
	}
}

func (a *Analyst) sweepSessions() {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			for _, s := range a.sessions.sweep() {
				a.enqueue(s)
			}
		}
	}
}

// watchReports queues the reports that appear after the start. Older ones are
// not explained again, unless the operator requests it; the operator chat can
// still use them.
func (a *Analyst) watchReports(directory string, poll func(*reportWatcher)) {
	watcher := reportWatcher{directory: directory}
	watcher.start()
	ticker := time.NewTicker(reportPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
			poll(&watcher)
		}
	}
}

// pollReports queues every new report once, also when it was requested.
func (a *Analyst) pollReports(w *reportWatcher) {
	for _, sha256 := range a.queueReanalyses() {
		w.known[sha256] = true
	}
	w.poll(func(sha256 string) bool {
		return a.reanalyzing(sha256) || a.queueReport(sha256)
	})
}

func (a *Analyst) queueReport(sha256 string) bool {
	return a.offer(job{sha256: sha256})
}

func (a *Analyst) queueDetonation(sha256 string) bool {
	return a.offer(job{sha256: sha256, detonation: true})
}

// offer leaves half of the queue to sessions. A report that is refused is
// offered again at the next poll.
func (a *Analyst) offer(report job) bool {
	if len(a.queue) >= max(cap(a.queue)/2, 1) {
		return false
	}
	select {
	case a.queue <- report:
		return true
	default:
		return false
	}
}

type reportWatcher struct {
	directory string
	known     map[string]bool
	lastError string
}

func (w *reportWatcher) list() []string {
	reports, err := analysis.OpenReports(w.directory)
	var names []string
	if err == nil {
		defer reports.Close()
		names, err = reports.List()
	}
	message := ""
	if err != nil {
		message = err.Error()
	}
	if message != w.lastError && message != "" {
		log.Warnf("analyst: reports are not available: %s", message)
	}
	w.lastError = message
	return names
}

func (w *reportWatcher) start() {
	w.known = make(map[string]bool)
	for _, name := range w.list() {
		w.known[name] = true
	}
}

func (w *reportWatcher) poll(accept func(sha256 string) bool) {
	for _, name := range w.list() {
		if w.known[name] {
			continue
		}
		if !accept(name) {
			return
		}
		w.known[name] = true
	}
}

func (a *Analyst) run() {
	for {
		select {
		case <-a.ctx.Done():
			droppedTotal.WithLabelValues(dropShutdown).Add(float64(len(a.queue)))
			return
		case next := <-a.queue:
			// Waiting here lets a burst queue up instead of losing it. The limit is
			// for the model, so nothing waits when there is none.
			if a.model != nil && a.limiter.Wait(a.ctx) != nil {
				continue // shutting down
			}
			event, err := a.process(next)
			if next.session == nil && !next.detonation {
				a.finishReanalysis(next.sha256)
			}
			if err != nil {
				log.Warnf("analyst: %s", err.Error())
				continue
			}
			if a.ctx.Err() == nil {
				a.trace.TraceEvent(event)
			}
		}
	}
}

func (a *Analyst) process(next job) (tracer.Event, error) {
	if next.session != nil {
		return a.analyzeSession(next.session), nil
	}
	if next.detonation {
		return a.analyzeDetonation(next.sha256)
	}
	return a.analyzeArtifact(next.sha256)
}

func (a *Analyst) newAnalysis() *tracer.Analysis {
	return &tracer.Analysis{
		Status:   tracer.AnalysisUnavailable,
		Summary:  Unavailable,
		Provider: a.config.Provider,
		Model:    a.config.Model,
	}
}

func (a *Analyst) analyzeSession(s *session) tracer.Event {
	result := a.newAnalysis()
	result.Trigger = s.trigger
	result.Interactions = s.interactions
	result.RelatedIDs = s.related
	result.Truncated = s.truncated
	result.Timing = timingOf(s.commands)
	result.Automation = ruleAutomation(result.Timing, s.commands, s.promptBait)
	notePromptBaitFetch(result.Automation, s)
	gateAutomation(result.Automation, s.gate)
	toolChainAutomation(result.Automation, s.toolChain)
	reply := a.explain("session", sessionPrompt, sessionMaterial(s, result.Timing), result)
	if !s.provenAgent() { // the model cannot change strong proof
		combineAutomation(result.Automation, parseAutomation(a.automationSchema, reply.Automation))
	}
	result.Sophistication = ruleSophistication(s, result, a.sessionReports(s))
	combineSophistication(result.Sophistication, parseSophistication(a.sophisticationSchema, reply.Sophistication))
	a.results.Set(s.id, result)
	return tracer.Event{
		Msg:         SessionEventMsg,
		Status:      tracer.Stateless.String(),
		ID:          s.id,
		Protocol:    s.protocol,
		SourceIp:    s.sourceIP,
		RemoteAddr:  s.remoteAddr,
		Description: s.description,
		Analysis:    result,
	}
}

func (a *Analyst) analyzeArtifact(sha256 string) (tracer.Event, error) {
	report, err := a.readReport(sha256)
	if err != nil {
		return tracer.Event{}, fmt.Errorf("reading report %s: %w", sha256, err)
	}
	evidence, err := artifactMaterial(report)
	if err != nil {
		return tracer.Event{}, fmt.Errorf("preparing report %s: %w", sha256, err)
	}
	result := a.newAnalysis()
	a.explain("artifact", artifactPrompt, evidence, result)
	a.results.Set(sha256, result)
	var static *staticreport.Report
	if report.Static != nil {
		clean := report.Static.Clean()
		static = &clean
	}
	return tracer.Event{
		Msg:    ArtifactEventMsg,
		Status: tracer.Stateless.String(),
		Artifact: &tracer.Artifact{
			SHA256:    report.SHA256,
			MD5:       report.MD5,
			Size:      report.Size,
			MimeType:  report.MimeType,
			Source:    report.Source,
			Truncated: report.Truncated,
			Stored:    true,
		},
		Analysis: result,
		Static:   static,
	}, nil
}

func (a *Analyst) readReport(sha256 string) (*analysis.Report, error) {
	reports, err := analysis.OpenReports(a.config.ReportsDirectory)
	if err != nil {
		return nil, err
	}
	defer reports.Close()
	return reports.Read(sha256)
}

// explain asks the model about evidence. When that fails in any way, result
// stays unavailable and keeps only what was found without the model. It returns
// the validated reply, which is empty then.
func (a *Analyst) explain(kind, system string, evidence material, result *tracer.Analysis) modelResult {
	result.IOCs = slices.Clone(evidence.iocs)
	result.Payloads = slices.Clone(evidence.payloads)
	if a.model == nil {
		return modelResult{}
	}

	content := evidence.content
	if len(content) > a.config.MaxPromptBytes {
		result.Truncated = true
	}
	var reply modelResult
	text, err := a.model.Complete(a.ctx, messages(system, dataBlock(content, a.config.MaxPromptBytes)))
	if err == nil {
		err = decodeReply(a.resultSchema, text, &reply)
	}
	if err != nil {
		reply = modelResult{}
		if a.ctx.Err() == nil {
			log.Warnf("analyst: %s analysis unavailable: %s", kind, err.Error())
		}
	} else {
		evidence.apply(reply, result)
		result.Status = tracer.AnalysisOK
	}
	analysesTotal.WithLabelValues(kind, result.Status).Inc()
	return reply
}
