// Package detonation runs captured artifacts in a sandbox that the operator
// provides, and turns what the sandbox returns into reports.
//
// It belongs to a process of its own and is never part of a honeypot. The
// package contains no isolation: a Runner is responsible for that. It only
// reads the quarantine, hands out a copy of one artifact at a time, and treats
// everything that comes back as hostile.
package detonation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/safefile"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

const (
	directoryMode = 0o700
	jobDirPrefix  = "job-"
	inputDirName  = "input"
	outputDirName = "output"

	// queueSize is how many accepted requests may wait.
	queueSize = 32
	// maxOutputEntries limits the files and directories of one output.
	maxOutputEntries = 1000

	defaultGrace        = 30 * time.Second
	defaultAutoInterval = 10 * time.Second
	defaultOutputPoll   = 250 * time.Millisecond
)

// Errors returned by Submit.
var (
	ErrInvalidHash     = errors.New("sha256 must be 64 lowercase hex digits")
	ErrAlreadyReported = errors.New("artifact already has a detonation report")
	ErrHourlyLimit     = errors.New("hourly detonation limit reached")
	ErrQueueFull       = errors.New("too many detonations are waiting")
	ErrStorageFull     = errors.New("detonation report directory reached its size limit")
	ErrClosed          = errors.New("detonation controller is stopping")
)

var (
	errHardTimeout = errors.New("runner exceeded its time limit")
	errOutputQuota = errors.New("runner exceeded its output limit")
)

// Config configures a Controller. Every limit must be positive.
type Config struct {
	// Artifacts are the settings of artifact capture. Its directory is the
	// quarantine that artifacts are read from and dropped files are stored in.
	Artifacts artifacts.Config
	// Reports and Output are created when missing. They must not overlap the
	// quarantine or each other.
	Reports string
	Output  string

	Timeout         time.Duration
	MaxConcurrent   int
	MaxPerHour      int
	MaxOutputBytes  int64
	MaxReportsBytes int64
	// NetworkMode is copied to reports. Gideon does not enforce it.
	NetworkMode string
	Trace       TraceConfig
	Auto        AutoConfig

	// grace is what the runner gets on top of Timeout.
	grace        time.Duration
	autoInterval time.Duration
	outputPoll   time.Duration
}

// Values of TraceConfig.Mode.
const (
	TraceOff      = "off"
	TraceOptional = "optional"
	TraceRequired = "required"
)

// TraceConfig controls the use of the trace that a runner may leave next to the
// report of the agent. The zero value refuses one.
type TraceConfig struct {
	Mode string
	// MaxBytes and MaxEvents limit how much of a trace is read.
	MaxBytes  int64
	MaxEvents int
	// More than MassFileChanges changed files within MassFileWindow are an
	// alert.
	MassFileChanges int
	MassFileWindow  time.Duration
}

// AutoConfig detonates new artifacts of some types without a request.
type AutoConfig struct {
	Enabled    bool
	MimeTypes  []string
	MaxPerHour int
}

// JobState describes a request that has no report yet.
type JobState struct {
	ID          string    `json:"id,omitempty"`
	SHA256      string    `json:"sha256"`
	Status      string    `json:"status"`
	Trigger     string    `json:"trigger,omitempty"`
	RequestedAt time.Time `json:"requestedAt"`
}

// Values of JobState.Status.
const (
	JobQueued  = "queued"
	JobRunning = "running"
)

type job struct {
	id          string
	sha256      string
	trigger     string
	metadata    artifacts.Metadata
	requestedAt time.Time

	running bool // guarded by Controller.mu
	// rawTrace is used only by the worker of the job.
	rawTrace []byte

	// done is closed when the job ended. report is nil when it left none.
	done   chan struct{}
	report *Report
}

// Controller runs detonations. There is one per report directory.
type Controller struct {
	config     Config
	runner     Runner
	tracer     tracer.Tracer
	quarantine *artifacts.Reader
	store      *store
	output     *os.Root
	outputPath string

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	queue  chan *job
	now    func() time.Time

	mu     sync.Mutex
	jobs   map[string]*job // by SHA-256
	closed bool
	// residue holds job directories that could not be removed. Nothing runs
	// until they are gone.
	residue map[string]bool
}

// Start opens the directories and starts the workers.
func Start(config Config, runner Runner, tr tracer.Tracer) (*Controller, error) {
	if config.Timeout < time.Second || config.MaxConcurrent <= 0 || config.MaxPerHour <= 0 ||
		config.MaxOutputBytes <= 0 || config.MaxReportsBytes <= 0 {
		return nil, errors.New("detonation limits must be greater than zero")
	}
	if config.Auto.Enabled && (config.Auto.MaxPerHour <= 0 || len(config.Auto.MimeTypes) == 0) {
		return nil, errors.New("detonation auto mode requires MIME types and an hourly limit")
	}
	switch config.Trace.Mode {
	case "":
		config.Trace.Mode = TraceOff
	case TraceOff:
	case TraceOptional, TraceRequired:
		if config.Trace.MaxBytes <= 0 || config.Trace.MaxEvents <= 0 || config.Trace.MassFileChanges <= 0 || config.Trace.MassFileWindow <= 0 {
			return nil, errors.New("detonation trace limits must be greater than zero")
		}
	default:
		return nil, errors.New("detonation trace mode is not valid")
	}
	if config.grace <= 0 {
		config.grace = defaultGrace
	}
	if config.autoInterval <= 0 {
		config.autoInterval = defaultAutoInterval
	}
	if config.outputPoll <= 0 {
		config.outputPoll = defaultOutputPoll
	}
	c := &Controller{
		config:  config,
		runner:  runner,
		tracer:  tr,
		queue:   make(chan *job, queueSize),
		now:     time.Now,
		jobs:    make(map[string]*job),
		residue: make(map[string]bool),
	}
	if err := c.open(); err != nil {
		c.release()
		return nil, err
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	for range config.MaxConcurrent {
		c.wg.Go(c.work)
	}
	if config.Auto.Enabled {
		c.wg.Go(c.watchQuarantine)
	}
	return c, nil
}

func (c *Controller) open() error {
	quarantine := c.config.Artifacts.Directory
	reports, output := filepath.Clean(c.config.Reports), filepath.Clean(c.config.Output)
	// Checked before anything is created, so that nothing ever appears in the
	// quarantine.
	for _, pair := range []struct{ a, b, message string }{
		{quarantine, reports, "the report directory and the quarantine must not contain each other"},
		{quarantine, output, "the output directory and the quarantine must not contain each other"},
		{reports, output, "the report and output directories must not contain each other"},
	} {
		overlap, err := safefile.Overlap(pair.a, pair.b)
		if err != nil {
			return fmt.Errorf("checking detonation directories: %w", err)
		}
		if overlap {
			return errors.New(pair.message)
		}
	}
	var err error
	if c.quarantine, err = artifacts.OpenReader(quarantine); err != nil {
		return err
	}
	for _, dir := range []string{reports, output} {
		if err := os.MkdirAll(dir, directoryMode); err != nil {
			return fmt.Errorf("creating detonation directory: %w", err)
		}
		if err := safefile.CheckPrivateDir(dir); err != nil {
			return fmt.Errorf("detonation directory %w", err)
		}
	}
	if c.store, err = openStore(reports, c.config.MaxReportsBytes); err != nil {
		return err
	}
	if c.outputPath, err = filepath.Abs(output); err != nil {
		return fmt.Errorf("resolving detonation output directory: %w", err)
	}
	if c.output, err = os.OpenRoot(output); err != nil {
		return fmt.Errorf("opening detonation output directory: %w", err)
	}
	// The lock guarantees that no other controller uses what is left here.
	entries, err := fs.ReadDir(c.output.FS(), ".")
	if err != nil {
		return fmt.Errorf("reading detonation output directory: %w", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), jobDirPrefix) {
			if err := c.output.RemoveAll(entry.Name()); err != nil {
				return fmt.Errorf("removing the output of an interrupted detonation: %w", err)
			}
		}
	}
	return nil
}

func (c *Controller) release() {
	if c.output != nil {
		c.output.Close()
	}
	if c.store != nil {
		c.store.close()
	}
	if c.quarantine != nil {
		c.quarantine.Close()
	}
}

// Close stops the running detonations and waits for them. They leave no report
// and can be requested again.
func (c *Controller) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.mu.Unlock()

	c.cancel()
	c.wg.Wait()
	for {
		select {
		case waiting := <-c.queue:
			c.finish(waiting, nil)
		default:
			c.release()
			return
		}
	}
}

// LimitError is an ErrHourlyLimit with the time until the next detonation.
type LimitError struct {
	RetryAfter time.Duration
}

func (e *LimitError) Error() string { return ErrHourlyLimit.Error() }

// Unwrap makes errors.Is find ErrHourlyLimit.
func (e *LimitError) Unwrap() error { return ErrHourlyLimit }

// Submit queues an artifact. A request for one that is already waiting or
// running returns the state of that job. An artifact with a report is refused
// unless force is set.
func (c *Controller) Submit(sha256, trigger string, force bool) (JobState, error) {
	j, err := c.submit(sha256, trigger, force)
	if err != nil {
		return JobState{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return j.state(), nil
}

func (c *Controller) submit(sha256, trigger string, force bool) (*job, error) {
	if !safefile.IsSHA256(sha256) {
		return nil, ErrInvalidHash
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	if existing := c.jobs[sha256]; existing != nil {
		return existing, nil
	}
	if !force && c.store.has(sha256) {
		return nil, ErrAlreadyReported
	}
	metadata, err := c.quarantine.Metadata(sha256)
	if err != nil {
		return nil, err
	}
	// Only this function adds to the queue, under the lock.
	if len(c.queue) == cap(c.queue) {
		return nil, ErrQueueFull
	}
	if c.store.full() {
		return nil, ErrStorageFull
	}
	now := c.now()
	wait, err := c.store.take(now, trigger == TriggerAuto, c.config.MaxPerHour, c.config.Auto.MaxPerHour)
	if errors.Is(err, ErrHourlyLimit) {
		return nil, &LimitError{RetryAfter: wait}
	}
	if err != nil {
		return nil, err
	}
	j := &job{
		id:          uuid.NewString(),
		sha256:      sha256,
		trigger:     trigger,
		metadata:    metadata,
		requestedAt: now.UTC(),
		done:        make(chan struct{}),
	}
	c.jobs[sha256] = j
	c.queue <- j
	return j, nil
}

// state must be called with Controller.mu held.
func (j *job) state() JobState {
	state := JobState{ID: j.id, SHA256: j.sha256, Status: JobQueued, Trigger: j.trigger, RequestedAt: j.requestedAt}
	if j.running {
		state.Status = JobRunning
	}
	return state
}

// Lookup returns the state of a waiting or running job, or else the stored
// report. The error is ErrNoReport when there is neither.
func (c *Controller) Lookup(sha256 string) (*JobState, []byte, error) {
	c.mu.Lock()
	if existing := c.jobs[sha256]; existing != nil {
		state := existing.state()
		c.mu.Unlock()
		return &state, nil, nil
	}
	c.mu.Unlock()
	data, err := c.store.Raw(sha256)
	return nil, data, err
}

// RunOne submits an artifact and waits for its report.
func (c *Controller) RunOne(ctx context.Context, sha256 string, force bool) (*Report, error) {
	j, err := c.submit(sha256, TriggerCLI, force)
	if err != nil {
		return nil, err
	}
	select {
	case <-j.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if j.report == nil {
		return nil, errors.New("detonation left no report: see the log")
	}
	return j.report, nil
}

func (c *Controller) work() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case j := <-c.queue:
			c.process(j)
		}
	}
}

func (c *Controller) finish(j *job, report *Report) {
	c.mu.Lock()
	delete(c.jobs, j.sha256)
	c.mu.Unlock()
	j.report = report
	close(j.done)
}

func (c *Controller) process(j *job) {
	if c.ctx.Err() != nil {
		c.finish(j, nil)
		return
	}
	c.mu.Lock()
	j.running = true
	c.mu.Unlock()

	log.WithFields(log.Fields{"job": j.id, "sha256": j.sha256, "trigger": j.trigger}).Info("Detonation started")
	report := c.detonate(j)
	if c.ctx.Err() != nil {
		// It is incomplete only because of the shutdown.
		c.finish(j, nil)
		return
	}
	c.keepTrace(j, report)
	if err := c.store.write(report); err != nil {
		log.Errorf("detonation %s: %s", j.id, err.Error())
		c.finish(j, nil)
		return
	}
	c.tracer.TraceEvent(report.event(j.metadata))
	c.finish(j, report)
}

// keepTrace puts the raw trace next to the report that is about to be written,
// in place of the one of an earlier run.
func (c *Controller) keepTrace(j *job, report *Report) {
	raw := j.rawTrace
	j.rawTrace = nil
	if err := c.store.removeTrace(j.sha256); err != nil {
		report.addError(err.Error())
	}
	if raw == nil || report.Trace == nil {
		return
	}
	name, err := c.store.writeTrace(j.sha256, raw)
	if err != nil {
		report.addError(err.Error())
		return
	}
	report.Trace.RawFile = name
}

// detonate always returns a report, also after a panic.
func (c *Controller) detonate(j *job) (report *Report) {
	started := c.now()
	report = &Report{
		SchemaVersion:   ReportSchemaVersion,
		JobID:           j.id,
		SHA256:          j.sha256,
		MimeType:        safeText(j.metadata.MimeType, maxOwnErrorBytes),
		SampleTruncated: j.metadata.Truncated,
		Trigger:         j.trigger,
		Status:          StatusFailed,
		Runner:          c.runner.Name(),
		NetworkMode:     c.config.NetworkMode,
		StartedAt:       started.UTC(),
		TimeoutSeconds:  int(c.config.Timeout / time.Second),
	}
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("panic during detonation %s: %v\n%s", j.id, r, debug.Stack())
			report.Status = StatusFailed
			report.addError("internal error")
		}
		report.DurationSeconds = math.Round(c.now().Sub(started).Seconds()*1000) / 1000
		report.decide()
	}()

	if err := c.clearResidue(); err != nil {
		report.addError(err.Error())
		return report
	}
	dir := jobDirPrefix + j.id
	defer c.removeJobDir(dir)
	sample, err := c.prepareJobDir(dir, j.sha256)
	if err != nil {
		report.addError(err.Error())
		return report
	}

	result, cause, err := c.runJob(Job{
		ID:         j.id,
		SHA256:     j.sha256,
		SamplePath: sample,
		OutputDir:  filepath.Join(c.outputPath, dir, outputDirName),
		Timeout:    c.config.Timeout,
	})
	report.RunnerLog = safeText(result.Log, maxLogTextBytes)
	switch {
	case err == nil:
		report.Status = StatusCompleted
	case errors.Is(cause, errHardTimeout):
		report.Status = StatusTimedOut
		report.TimedOut = true
		report.addError(cause.Error())
	case errors.Is(cause, errOutputQuota):
		report.addError(cause.Error())
		return report
	default:
		report.addError(err.Error())
		return report
	}

	if err := c.ingest(dir, j, report); err != nil {
		report.addError(err.Error())
		// After a timeout, a missing or partial output is expected.
		if report.Status == StatusCompleted {
			report.Status = StatusInvalidOutput
		}
	}
	return report
}

// prepareJobDir creates the directory of a job with a verified, read-only copy
// of the sample, and returns the path of the copy.
func (c *Controller) prepareJobDir(dir, sha256 string) (string, error) {
	for _, name := range []string{dir, filepath.Join(dir, inputDirName), filepath.Join(dir, outputDirName)} {
		if err := c.output.Mkdir(name, directoryMode); err != nil {
			return "", errors.New("creating the job directory failed")
		}
	}
	name := filepath.Join(dir, inputDirName, sha256)
	file, err := c.output.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return "", errors.New("creating the sample copy failed")
	}
	if err := errors.Join(c.quarantine.CopyTo(file, sha256), file.Close()); err != nil {
		return "", err
	}
	return filepath.Join(c.outputPath, name), nil
}

// runJob calls the runner. cause tells why its context ended, if it did.
func (c *Controller) runJob(j Job) (result Result, cause, err error) {
	ctx, stop := context.WithCancelCause(c.ctx)
	defer stop(nil)
	timer := time.AfterFunc(j.Timeout+c.config.grace, func() { stop(errHardTimeout) })
	defer timer.Stop()

	var watcher sync.WaitGroup
	watcher.Go(func() {
		watchOutput(ctx, j.OutputDir, c.config.MaxOutputBytes, c.config.outputPoll, func() { stop(errOutputQuota) })
	})
	result, err = c.runner.Run(ctx, j)
	cause = context.Cause(ctx)
	stop(nil)
	watcher.Wait()
	if err == nil && result.OutputDir != j.OutputDir {
		err = errors.New("runner returned another output directory")
	}
	return result, cause, err
}

// watchOutput calls exceeded once when dir grows over its limits.
func watchOutput(ctx context.Context, dir string, maxBytes int64, interval time.Duration, exceeded func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if outputExceeds(dir, maxBytes) {
				exceeded()
				return
			}
		}
	}
}

func outputExceeds(dir string, maxBytes int64) bool {
	var bytes int64
	entries := 0
	// WalkDir does not follow links. What disappears in between is ignored.
	_ = filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		entries++
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
			bytes += info.Size()
		}
		if entries > maxOutputEntries || bytes > maxBytes {
			return fs.SkipAll
		}
		return nil
	})
	return entries > maxOutputEntries || bytes > maxBytes
}

// ingest adds the output of a runner to the report. It fails when anything in
// the output is not as it must be, and then uses none of it.
func (c *Controller) ingest(dir string, j *job, report *Report) error {
	root, err := c.output.OpenRoot(filepath.Join(dir, outputDirName))
	if err != nil {
		return errors.New("output cannot be read")
	}
	defer root.Close()
	observed, drops, err := readOutput(root, j.sha256, c.config.Trace.Mode)
	if err != nil {
		return err
	}
	traced, raw, err := readTrace(root, c.config.Trace, report)
	if err != nil {
		return err
	}
	report.addObservations(observed)
	if traced != nil {
		report.addTrace(observed, traced)
		j.rawTrace = raw
	}
	c.captureDrops(root, drops, j, report)
	return nil
}

func (c *Controller) removeJobDir(dir string) {
	if err := c.output.RemoveAll(dir); err != nil {
		log.Errorf("detonation: removing %s failed, no further artifact is detonated until it is gone: %s", dir, err.Error())
		c.mu.Lock()
		c.residue[dir] = true
		c.mu.Unlock()
	}
}

func (c *Controller) clearResidue() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for dir := range c.residue {
		if err := c.output.RemoveAll(dir); err != nil {
			return errors.New("the output of an earlier detonation could not be removed")
		}
		delete(c.residue, dir)
	}
	return nil
}

func (c *Controller) watchQuarantine() {
	seen := make(map[string]bool)
	ticker := time.NewTicker(c.config.autoInterval)
	defer ticker.Stop()
	for {
		if err := c.submitNew(seen); err != nil {
			log.Errorf("detonation: %s", err.Error())
		}
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// submitNew submits the artifacts of the configured types that have no report.
// Each one is tried once.
func (c *Controller) submitNew(seen map[string]bool) error {
	hashes, err := c.quarantine.List()
	if err != nil {
		return err
	}
	for _, sha256 := range hashes {
		if seen[sha256] {
			continue
		}
		if !c.store.has(sha256) && c.wantsAuto(sha256) {
			_, err := c.Submit(sha256, TriggerAuto, false)
			switch {
			case errors.Is(err, ErrHourlyLimit), errors.Is(err, ErrQueueFull), errors.Is(err, ErrStorageFull), errors.Is(err, ErrClosed):
				return nil // try again later
			case err != nil:
				log.Warnf("detonation: skipping artifact %s: %s", sha256, err.Error())
			}
		}
		seen[sha256] = true
	}
	return nil
}

// wantsAuto leaves out files that only a sandbox has produced, so that one
// sample cannot start a chain of detonations.
func (c *Controller) wantsAuto(sha256 string) bool {
	metadata, err := c.quarantine.Metadata(sha256)
	return err == nil && slices.Contains(c.config.Auto.MimeTypes, metadata.MimeType) &&
		slices.ContainsFunc(metadata.Observations, func(o artifacts.Observation) bool {
			return o.Source != artifacts.SourceDetonationDrop
		})
}
