// Package artifacts captures the files and payloads clients send to the
// honeypot, hashes them and stores them in a quarantine directory.
//
// It is capture-only: nothing is executed, unpacked or fetched, and the package
// opens no network connection. Download URLs found in commands are recorded as
// text.
package artifacts

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

// Source values tell how an artifact reached the honeypot.
const (
	SourceHTTPBody      = "http_body"
	SourceHTTPUpload    = "http_upload"
	SourceInlinePayload = "inline_payload"
	SourceSCPUpload     = "scp_upload"
	SourceFTPUpload     = "ftp_upload"
	// SourceDetonationDrop marks files a sample wrote in the sandbox. They come
	// from the detonation controller, not from a honeypot client.
	SourceDetonationDrop = "detonation_drop"
	// SourceOperatorUpload marks files the operator submitted through the upload
	// API. They do not come from a honeypot client either.
	SourceOperatorUpload = "operator_upload"
)

const (
	// defaultReadLimit bounds the bytes a caller keeps for one upload when all
	// large buffers are in use.
	defaultReadLimit = 1 << 20
	// largeBuffers is how many uploads may be read up to MaxArtifactBytes at the
	// same time, which bounds the memory slow clients can hold.
	largeBuffers = 4
	// minPendingBytes is the least the queue may hold, whatever its length.
	minPendingBytes = 32 << 20
	// maxPartsPerBody bounds the artifacts taken from one multipart body.
	maxPartsPerBody = 16
	// warnInterval limits repeated warnings about the same condition.
	warnInterval = time.Minute
)

// Config holds the capture settings. Every numeric field must be positive.
type Config struct {
	Directory              string
	MinBodyBytes           int64
	MaxArtifactBytes       int64
	MaxTotalBytes          int64
	RateLimitRequests      int
	RateLimitWindowSeconds int
	QueueSize              int
}

func (c Config) validate() error {
	if c.Directory == "" {
		return errors.New("artifact quarantine directory is empty")
	}
	if c.MinBodyBytes <= 0 || c.MaxArtifactBytes <= 0 || c.MaxTotalBytes <= 0 ||
		c.RateLimitRequests <= 0 || c.RateLimitWindowSeconds <= 0 || c.QueueSize <= 0 {
		return errors.New("artifact capture limits must be greater than zero")
	}
	return nil
}

// Origin identifies the session or request an artifact came from.
type Origin struct {
	Protocol       string
	Service        string
	ServiceAddress string
	// SessionID becomes the ID of the events about the artifact.
	SessionID string
	// ClientSession becomes their SessionID. It is only set for protocols whose
	// event ID is not that of a session, such as HTTP.
	ClientSession string
	RemoteAddr    string
	SourceIP      string
	SourcePort    string
}

// Sample is one captured payload. Name and ContentType are claims made by the
// client: they are stored as untrusted metadata and never used as a path or to
// decide what the content is.
type Sample struct {
	Origin
	Source      string
	Data        []byte
	Truncated   bool
	Name        string
	ContentType string
	URLs        []string

	// reply is set by Store, which waits for the outcome. It has room for it, so
	// that the worker never waits.
	reply chan<- storeReply
}

// Capturer hashes and stores samples on a background worker. A nil *Capturer is
// valid and captures nothing.
type Capturer struct {
	config       Config
	tracer       tracer.Tracer
	quarantine   *quarantine
	limiter      *ipLimiter
	buffers      chan struct{}
	maxPending   int64
	pendingBytes atomic.Int64
	aborted      atomic.Bool
	done         chan struct{}

	mu     sync.Mutex
	closed bool
	queue  chan Sample

	fullWarning  throttle
	errorWarning throttle
	dropWarning  throttle
}

// New opens the quarantine and starts the worker. It fails when the quarantine
// directory cannot be created or is not private.
func New(config Config, tr tracer.Tracer) (*Capturer, error) {
	c, err := newCapturer(config, tr)
	if err != nil {
		return nil, err
	}
	go c.work()
	return c, nil
}

func newCapturer(config Config, tr tracer.Tracer) (*Capturer, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	q, err := openQuarantine(config.Directory, config.MaxTotalBytes)
	if err != nil {
		return nil, err
	}
	return &Capturer{
		config:     config,
		tracer:     tr,
		quarantine: q,
		limiter:    newIPLimiter(config.RateLimitRequests, config.RateLimitWindowSeconds),
		buffers:    make(chan struct{}, largeBuffers),
		maxPending: max(minPendingBytes, config.MaxArtifactBytes),
		done:       make(chan struct{}),
		queue:      make(chan Sample, config.QueueSize),
	}, nil
}

// Enabled reports whether samples are captured.
func (c *Capturer) Enabled() bool {
	return c != nil
}

// ReadLimit returns how many bytes of one upload the caller may keep in memory.
// size is the announced size, or negative when it is unknown. The caller must
// call release once it has passed the data to Capture.
func (c *Capturer) ReadLimit(size int64) (limit int64, release func()) {
	if c == nil {
		return 0, func() {}
	}
	if c.config.MaxArtifactBytes <= defaultReadLimit {
		return c.config.MaxArtifactBytes, func() {}
	}
	if size >= 0 && size <= defaultReadLimit {
		return defaultReadLimit, func() {}
	}
	select {
	case c.buffers <- struct{}{}:
		return c.config.MaxArtifactBytes, func() { <-c.buffers }
	default:
		return defaultReadLimit, func() {}
	}
}

// Capture queues a sample and reports whether it was accepted. It never waits:
// a sample over the source's rate limit, or one that does not fit in the queue,
// is counted and dropped. The caller must not modify sample.Data afterwards.
func (c *Capturer) Capture(sample Sample) bool {
	if c == nil || len(sample.Data) == 0 {
		return false
	}
	if sample.Source == SourceHTTPBody && int64(len(sample.Data)) < c.config.MinBodyBytes &&
		multipartBoundary(sample.ContentType) == "" {
		return false
	}
	if int64(len(sample.Data)) > c.config.MaxArtifactBytes {
		sample.Data = sample.Data[:c.config.MaxArtifactBytes]
		sample.Truncated = true
	}
	return c.submit(sample) == ""
}

// submit applies the rate limit and the queue limits. It returns the reason the
// sample was dropped, or "" when it was queued.
func (c *Capturer) submit(sample Sample) string {
	if !c.limiter.allow(sample.SourceIP) {
		c.drop(dropRateLimited)
		return dropRateLimited
	}

	size := int64(len(sample.Data))
	if c.pendingBytes.Add(size) > c.maxPending {
		c.pendingBytes.Add(-size)
		c.drop(dropQueueFull)
		return dropQueueFull
	}
	reason := c.enqueue(sample)
	if reason != "" {
		c.pendingBytes.Add(-size)
		c.drop(reason)
	}
	return reason
}

// enqueue returns the reason the sample was dropped, or "" when it was queued.
func (c *Capturer) enqueue(sample Sample) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return dropShutdown
	}
	select {
	case c.queue <- sample:
		return ""
	default:
		return dropQueueFull
	}
}

func (c *Capturer) drop(reason string) {
	droppedTotal.WithLabelValues(reason).Inc()
	if c.dropWarning.allow() {
		log.WithField("reason", reason).Warn("Dropping captured artifacts; see gideon_artifacts_dropped_total")
	}
}

// Command records what a shell command would download. It returns the URLs and
// captures the payloads the command carries inline.
func (c *Capturer) Command(origin Origin, command string) (urls []string) {
	if c == nil || command == "" {
		return nil
	}
	// The command is hostile input parsed on the session's goroutine: a bug
	// here must not take the honeypot down.
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("panic while inspecting a command for artifacts: %v", r)
		}
	}()
	found := InspectCommand(command)
	urls = found.URLs
	for _, payload := range found.Payloads {
		c.Capture(Sample{Origin: origin, Source: SourceInlinePayload, Data: payload, URLs: found.URLs})
	}
	return urls
}

// Close stops accepting samples and waits up to timeout for the queued ones.
// Samples still queued then are dropped.
func (c *Capturer) Close(timeout time.Duration) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.queue)
	c.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-c.done:
	case <-timer.C:
		c.aborted.Store(true)
		log.Warnf("Artifact queue not empty %s after shutdown started, dropping the rest", timeout)
	}
}

func (c *Capturer) work() {
	defer close(c.done)
	defer c.quarantine.close()
	for sample := range c.queue {
		reply := storeReply{err: ErrClosed}
		if c.aborted.Load() {
			c.drop(dropShutdown)
		} else {
			reply = c.process(sample)
		}
		c.pendingBytes.Add(-int64(len(sample.Data)))
		if sample.reply != nil {
			sample.reply <- reply
		}
	}
}

// process returns the outcome of the last artifact in the sample. Only a
// multipart body has more than one.
func (c *Capturer) process(sample Sample) (reply storeReply) {
	reply.err = errNotProcessed
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("panic while processing an artifact: %v", r)
		}
	}()
	for i, part := range splitMultipart(sample, c.config.MinBodyBytes) {
		// Capture already charged the source for the first one.
		if i > 0 && !c.limiter.allow(part.SourceIP) {
			c.drop(dropRateLimited)
			continue
		}
		reply.result, reply.err = c.record(part)
	}
	return reply
}

// record hashes and stores one artifact, then traces it. The event is traced
// even when the artifact could not be stored. A full quarantine is not an error:
// the result then says that the artifact is not stored.
func (c *Capturer) record(sample Sample) (Result, error) {
	digest := computeDigest(sample.Data)
	capturedTotal.Inc()

	outcome, err := c.quarantine.put(digest, sample)
	switch {
	case errors.Is(err, errQuarantineFull):
		err = nil
		if c.fullWarning.allow() {
			log.Warnf("Artifact quarantine reached its limit of %d bytes: artifacts are hashed and logged, but not stored", c.config.MaxTotalBytes)
		}
	case err != nil:
		if c.errorWarning.allow() {
			log.Errorf("error storing artifact %s: %s", digest.SHA256, err.Error())
		}
	}
	if outcome == outcomeStored {
		storedTotal.Inc()
	}

	c.tracer.TraceEvent(tracer.Event{
		Msg:         "Artifact captured",
		Protocol:    sample.Protocol,
		Status:      tracer.Stateless.String(),
		ID:          sample.SessionID,
		SessionID:   sample.ClientSession,
		RemoteAddr:  sample.RemoteAddr,
		SourceIp:    sample.SourceIP,
		SourcePort:  sample.SourcePort,
		Description: sample.Service,
		Artifact: &tracer.Artifact{
			SHA256:    digest.SHA256,
			MD5:       digest.MD5,
			SSDeep:    digest.SSDeep,
			Size:      digest.Size,
			MimeType:  digest.MimeType,
			Source:    sample.Source,
			Truncated: sample.Truncated,
			Stored:    outcome != outcomeNotStored,
		},
	})
	return Result{
		SHA256:    digest.SHA256,
		MD5:       digest.MD5,
		SSDeep:    digest.SSDeep,
		Size:      digest.Size,
		MimeType:  digest.MimeType,
		Stored:    outcome != outcomeNotStored,
		Duplicate: outcome == outcomeDuplicate,
	}, err
}

// throttle allows one call per warnInterval.
type throttle struct {
	mu   sync.Mutex
	last time.Time
}

func (t *throttle) allow() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if !t.last.IsZero() && now.Sub(t.last) < warnInterval {
		return false
	}
	t.last = now
	return true
}

// String keeps the captured bytes out of logs when a sample is printed.
func (s Sample) String() string {
	return fmt.Sprintf("artifact sample (%s, %d bytes)", s.Source, len(s.Data))
}
