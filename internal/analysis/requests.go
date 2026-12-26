package analysis

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

// Another process asks the worker to analyze an artifact again by leaving an
// empty file in the report directory. That way the code that parses hostile
// files stays in the worker, which needs no network.
const (
	requestPrefix = ".request-"
	// maxRequests is how many requests may wait for the worker.
	maxRequests = 32

	// aliveName is a file that a running worker writes to every aliveInterval.
	aliveName     = ".worker-alive"
	aliveInterval = 15 * time.Second
	aliveTimeout  = time.Minute
)

var (
	// ErrPending means that an analysis of the artifact is waiting or running.
	ErrPending = errors.New("an analysis of this artifact is already pending")
	// ErrQueueFull means that too many requests are waiting.
	ErrQueueFull = errors.New("too many analyses are waiting")
)

// Request asks the worker to analyze an artifact again, also when it has a
// report. The report is replaced when the analysis is finished. The caller has
// to check that the artifact exists.
func (r *Reports) Request(sha256 string) error {
	if !IsSHA256(sha256) {
		return errors.New("invalid SHA-256")
	}
	if r.Pending(sha256) {
		return ErrPending
	}
	waiting, err := r.Requested()
	if err != nil {
		return err
	}
	if len(waiting) >= maxRequests {
		return ErrQueueFull
	}
	return r.addRequest(sha256)
}

// addRequest returns ErrPending when there is a request already.
func (r *Reports) addRequest(sha256 string) error {
	file, err := r.root.OpenFile(requestPrefix+sha256, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return ErrPending
	}
	if err != nil {
		return fmt.Errorf("requesting analysis: %w", err)
	}
	return file.Close()
}

// Requested returns the artifacts whose request the worker has not taken yet.
func (r *Reports) Requested() ([]string, error) {
	entries, err := fs.ReadDir(r.root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("reading report directory: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if name, ok := strings.CutPrefix(entry.Name(), requestPrefix); ok && IsSHA256(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

// Pending reports whether an analysis of the artifact is waiting or running. Once
// it is not, a new report is complete.
func (r *Reports) Pending(sha256 string) bool {
	// In this order: the worker marks an analysis as running before it takes the
	// request away.
	for _, prefix := range []string{requestPrefix, runningPrefix} {
		if _, err := r.root.Lstat(prefix + sha256); err == nil {
			return true
		}
	}
	return false
}

// WorkerRunning reports whether a worker looks at this directory continuously.
func (r *Reports) WorkerRunning() bool {
	info, err := r.root.Lstat(aliveName)
	return err == nil && time.Since(info.ModTime()) < aliveTimeout
}

func (r *Reports) beat() error {
	file, err := r.root.OpenFile(aliveName, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.WriteString(time.Now().UTC().Format(time.RFC3339) + "\n")
	return errors.Join(err, file.Close())
}

// heartbeat shows other processes that the worker runs, until ctx is done.
func (r *Reports) heartbeat(ctx context.Context) {
	ticker := time.NewTicker(aliveInterval)
	defer ticker.Stop()
	for {
		if err := r.beat(); err != nil {
			log.Warnf("analysis: writing heartbeat: %s", err.Error())
		}
		select {
		case <-ctx.Done():
			if err := r.root.Remove(aliveName); err != nil && !errors.Is(err, fs.ErrNotExist) {
				log.Warnf("analysis: removing heartbeat: %s", err.Error())
			}
			return
		case <-ticker.C:
		}
	}
}
