package artifacts

import (
	"context"
	"errors"
)

// Errors of Store for a sample that was not processed.
var (
	ErrEmpty       = errors.New("artifact is empty")
	ErrTooLarge    = errors.New("artifact is too large")
	ErrRateLimited = errors.New("too many artifacts from this source")
	ErrQueueFull   = errors.New("artifact queue is full")
	ErrClosed      = errors.New("artifact capture is closed")

	errNotProcessed = errors.New("artifact could not be processed")
)

// Result describes a sample that Store handed to the quarantine.
type Result struct {
	SHA256   string
	MD5      string
	SSDeep   string // empty when none could be computed
	Size     int64
	MimeType string
	// Stored is set when the content is in the quarantine. It is not when the
	// quarantine is full.
	Stored bool
	// Duplicate is set when the content was there before.
	Duplicate bool
}

type storeReply struct {
	result Result
	err    error
}

// Store is Capture for a caller that needs the outcome: it waits until the
// worker has processed the sample. The same rate limit, queue and quarantine
// apply, but a sample that is too large is refused instead of truncated. When
// ctx ends first, the sample stays queued and is still processed. The caller must
// not modify sample.Data afterwards.
func (c *Capturer) Store(ctx context.Context, sample Sample) (Result, error) {
	switch {
	case c == nil:
		return Result{}, ErrClosed
	case len(sample.Data) == 0:
		return Result{}, ErrEmpty
	case int64(len(sample.Data)) > c.config.MaxArtifactBytes:
		return Result{}, ErrTooLarge
	}

	reply := make(chan storeReply, 1)
	sample.reply = reply
	switch c.submit(sample) {
	case "":
	case dropRateLimited:
		return Result{}, ErrRateLimited
	case dropShutdown:
		return Result{}, ErrClosed
	default:
		return Result{}, ErrQueueFull
	}

	select {
	case done := <-reply:
		return done.result, done.err
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
}
