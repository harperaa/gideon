package canary

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

const (
	// EventMsg is the Msg of the event for a used canary.
	EventMsg = "Canary triggered"
	// EventSeverity is the highest severity that a rule can set. Nobody has a
	// reason to use a canary, so there is no lesser one.
	EventSeverity = "high"
	// EventSeverityReused is for a canary that was used from more than one
	// session or address. No rule can set it.
	EventSeverityReused = "critical"
	// EventStage is the attack stage of the event, one of parser.Stages.
	EventStage = "canary"

	// maxPendingBytes bounds the memory of the queue, whatever its length.
	maxPendingBytes = 8 << 20
	flushInterval   = time.Second
	warnInterval    = time.Minute
)

// DetectorConfig holds the limits. Every field must be greater than zero.
type DetectorConfig struct {
	// RateLimitRequests is how many hits a source IP can cause per window.
	RateLimitRequests      int
	RateLimitWindowSeconds int
	// QueueSize is how many inputs can wait to be checked.
	QueueSize int
}

// observation is what a client sent in one login, command or request.
type observation struct {
	origin artifacts.Origin
	at     time.Time
	inputs []input
	size   int64
}

// Detector looks for canaries in what clients send. The work is done on its own
// goroutine, so a decoy never waits for it. A nil *Detector is valid and
// detects nothing.
type Detector struct {
	registry *Registry
	tracer   tracer.Tracer
	limiter  *artifacts.IPLimiter

	pendingBytes atomic.Int64
	aborted      atomic.Bool
	done         chan struct{}

	mu     sync.Mutex
	closed bool
	queue  chan observation

	dropWarning atomic.Int64
	saveWarning atomic.Int64
	hitWarning  atomic.Int64

	// What the last event about drops covered. Only the worker uses them.
	reported   Dropped
	reportedAt time.Time
}

// NewDetector starts the worker.
func NewDetector(config DetectorConfig, registry *Registry, tr tracer.Tracer) (*Detector, error) {
	if config.RateLimitRequests <= 0 || config.RateLimitWindowSeconds <= 0 || config.QueueSize <= 0 {
		return nil, errors.New("canary limits must be greater than zero")
	}
	d := &Detector{
		registry: registry,
		tracer:   tr,
		limiter:  artifacts.NewIPLimiter(config.RateLimitRequests, config.RateLimitWindowSeconds),
		done:     make(chan struct{}),
		queue:    make(chan observation, config.QueueSize),
	}
	go d.work()
	return d, nil
}

// Enabled reports whether anything is checked.
func (d *Detector) Enabled() bool { return d != nil }

// Login checks the name and password of a login attempt. where is one of the
// login values of tracer.Canary.Where.
func (d *Detector) Login(origin artifacts.Origin, where, user, password string) {
	d.observe(origin,
		input{where: where, text: password, scan: exact},
		input{where: where, text: user, scan: exact})
}

// Command checks a command line.
func (d *Detector) Command(origin artifacts.Origin, command string) {
	d.observe(origin, input{where: tracer.CanaryCommand, text: command, search: true})
}

// FTPCommand checks a command of an FTP client for the tokens of prompts. Other
// canaries count only in its login.
func (d *Detector) FTPCommand(origin artifacts.Origin, command string) {
	if d == nil || !d.registry.prompts {
		return
	}
	d.observe(origin, input{where: tracer.CanaryCommand, text: command, search: true, promptOnly: true})
}

// TCP checks one message of a TCP client, and the values that wire plugins
// decoded from it.
func (d *Detector) TCP(origin artifacts.Origin, payload string, decoded map[string]string) {
	if d == nil {
		return
	}
	inputs := []input{{where: tracer.CanaryTCPPayload, text: payload, search: true}}
	for _, name := range slices.Sorted(maps.Keys(decoded)) {
		inputs = append(inputs, input{where: tracer.CanaryTCPPayload, text: decoded[name], search: true})
	}
	d.observe(origin, inputs...)
}

// MCP checks a request to an MCP server.
func (d *Detector) MCP(origin artifacts.Origin, request MCPRequest) {
	if d == nil {
		return
	}
	d.observe(origin, request.inputs()...)
}

// HTTP checks a request. An agent can put the token of a prompt in any header.
func (d *Detector) HTTP(origin artifacts.Origin, request HTTPRequest) {
	if d == nil {
		return
	}
	inputs := request.inputs()
	if d.registry.prompts {
		inputs = append(inputs, input{where: tracer.CanaryHTTPHeader, text: headerText(request.Header), search: true, promptOnly: true})
	}
	d.observe(origin, inputs...)
}

// observe queues the inputs. It never waits: what does not fit is counted and
// dropped.
func (d *Detector) observe(origin artifacts.Origin, inputs ...input) {
	if d == nil {
		return
	}
	o := observation{origin: origin, at: time.Now()}
	for _, in := range inputs {
		if in.text == "" {
			continue
		}
		in.text = limited(in.text)
		o.inputs = append(o.inputs, in)
		o.size += int64(len(in.text))
	}
	if len(o.inputs) == 0 {
		return
	}
	reason := dropQueueFull
	if d.pendingBytes.Add(o.size) <= maxPendingBytes {
		reason = d.enqueue(o)
	}
	if reason != "" {
		d.pendingBytes.Add(-o.size)
		d.drop(reason)
	}
}

func (d *Detector) enqueue(o observation) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return dropShutdown
	}
	select {
	case d.queue <- o:
		return ""
	default:
		return dropQueueFull
	}
}

func (d *Detector) drop(reason string) {
	droppedTotal.WithLabelValues(reason).Inc()
	d.registry.drops.add(reason)
	if due(&d.dropWarning) {
		log.WithField("reason", reason).Warn("Canary detection skips input; see gideon_canary_dropped_total")
	}
}

// Close stops accepting input and waits up to timeout for what is queued. The
// registry stays open.
func (d *Detector) Close(timeout time.Duration) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	close(d.queue)
	d.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-d.done:
	case <-timer.C:
		d.aborted.Store(true)
		log.Warnf("Canary queue not empty %s after shutdown started, dropping the rest", timeout)
	}
}

func (d *Detector) work() {
	defer close(d.done)
	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()
	for {
		select {
		case o, open := <-d.queue:
			if !open {
				d.flush()
				d.reportDrops(time.Now(), true)
				return
			}
			if d.aborted.Load() {
				d.drop(dropShutdown)
			} else {
				d.process(o)
			}
			d.pendingBytes.Add(-o.size)
		case <-ticker.C:
			d.flush()
			d.reportDrops(time.Now(), false)
		}
	}
}

func (d *Detector) flush() {
	if err := d.registry.flush(); err != nil && due(&d.saveWarning) {
		log.Errorf("canary hit counts are not saved: %s", err.Error())
	}
	d.warnHitLog(d.registry.syncHits())
}

func (d *Detector) warnHitLog(err error) {
	if err != nil && due(&d.hitWarning) {
		log.Errorf("canary hits are not kept for the next start: %s", err.Error())
	}
}

// process traces every canary in an observation once.
func (d *Detector) process(o observation) {
	// The input is hostile: a bug here must not take the honeypot down. The
	// panic value could contain the input, so it is not logged.
	defer func() {
		if recover() != nil {
			log.Error("panic while looking for canaries")
		}
	}()
	seen := make(map[string]bool)
	for _, in := range o.inputs {
		for _, found := range d.canariesIn(in) {
			where, ok := place(found.Type, in.where)
			if !ok || seen[found.ID] || in.promptOnly && found.Type != tracer.CanaryTypePromptBait {
				continue
			}
			seen[found.ID] = true
			action := ""
			if found.Type == tracer.CanaryTypePromptBait {
				action = d.registry.promptAction(found.ID, where, in.text)
			}
			d.hit(o, found, where, action)
		}
	}
}

func (d *Detector) canariesIn(in input) []Metadata {
	var all []Metadata
	if in.scan != nil {
		for _, candidate := range in.scan(in.text) {
			if found, ok := d.registry.lookup(candidate); ok {
				all = append(all, found)
			}
		}
	}
	if in.search {
		all = append(all, d.registry.search(in.text)...)
	}
	return all
}

// hit traces a use. The first use of a canary is never lost to the rate limit,
// so a client cannot hide it behind uses of another canary.
func (d *Detector) hit(o observation, found Metadata, where, action string) {
	if !d.limiter.Allow(o.origin.SourceIP) && found.HitCount > 0 {
		d.drop(dropRateLimited)
		return
	}
	// Over HTTP and MCP, SessionID is the ID of the request only.
	session := cmp.Or(o.origin.ClientSession, o.origin.SessionID)
	hit := d.registry.record(found.ID, where, session, Hit{
		Msg:         EventMsg,
		Status:      tracer.Stateless.String(),
		ID:          o.origin.SessionID,
		Protocol:    o.origin.Protocol,
		SourceIp:    o.origin.SourceIP,
		SourcePort:  o.origin.SourcePort,
		RemoteAddr:  o.origin.RemoteAddr,
		Description: o.origin.Service,
		Stage:       EventStage,
		Canary:      tracer.Canary{Action: action},
	}, o.at)
	hitsTotal.Inc()
	canary := hit.Canary
	d.tracer.TraceEvent(tracer.Event{
		Msg:         hit.Msg,
		Status:      hit.Status,
		ID:          hit.ID,
		SessionID:   o.origin.ClientSession,
		Protocol:    hit.Protocol,
		SourceIp:    hit.SourceIp,
		SourcePort:  hit.SourcePort,
		RemoteAddr:  hit.RemoteAddr,
		Description: hit.Description,
		Severity:    hit.Severity,
		Stage:       hit.Stage,
		Canary:      &canary,
	})
	d.warnHitLog(d.registry.keep(hit))
}

// due reports whether warnInterval has passed since it last returned true.
func due(last *atomic.Int64) bool {
	now, before := time.Now().UnixNano(), last.Load()
	return (before == 0 || now-before >= int64(warnInterval)) && last.CompareAndSwap(before, now)
}
