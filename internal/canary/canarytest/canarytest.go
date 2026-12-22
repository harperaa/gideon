// Package canarytest helps to test the code that uses canaries.
package canarytest

import (
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// KeyText is a synthetic key.
var KeyText = strings.Repeat("synthetic-", 4)

// Tracer records events.
type Tracer struct {
	mu     sync.Mutex
	events []tracer.Event
}

// TraceEvent implements tracer.Tracer.
func (r *Tracer) TraceEvent(event tracer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

// Events returns the events about canaries, and all others.
func (r *Tracer) Events() (hits, others []tracer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, event := range r.events {
		if event.Canary != nil {
			hits = append(hits, event)
		} else {
			others = append(others, event)
		}
	}
	return hits, others
}

// Lab is a registry with a detector that traces to Tracer.
type Lab struct {
	Registry *canary.Registry
	Detector *canary.Detector
	Tracer   *Tracer
	// Path is the registry file.
	Path string

	t testing.TB
}

// New creates an empty registry in a directory of the test.
func New(t testing.TB) *Lab {
	t.Helper()
	key, err := canary.NewKey(KeyText)
	if err != nil {
		t.Fatal(err)
	}
	lab := &Lab{t: t, Tracer: &Tracer{}, Path: filepath.Join(t.TempDir(), "canaries", "registry.json")}
	if lab.Registry, err = canary.Open(lab.Path, key); err != nil {
		t.Fatal(err)
	}
	lab.Detector, err = canary.NewDetector(canary.DetectorConfig{
		RateLimitRequests: 1000, RateLimitWindowSeconds: 60, QueueSize: 1000,
	}, lab.Registry, lab.Tracer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		lab.Detector.Close(10 * time.Second)
		if err := lab.Registry.Close(); err != nil {
			t.Error(err)
		}
	})
	return lab
}

// Mint adds a canary with a placement.
func (l *Lab) Mint(canaryType, label string) canary.Minted {
	l.t.Helper()
	minted, err := l.Registry.Mint(canary.Request{
		Type: canaryType, Label: label, Placements: []canary.Placement{{Service: "ftp", Location: "/" + label}},
	})
	if err != nil {
		l.t.Fatal(err)
	}
	return minted
}

// Hits stops the detector once it has checked everything, and returns the
// events about canaries.
func (l *Lab) Hits() []tracer.Event {
	l.Detector.Close(10 * time.Second)
	hits, _ := l.Tracer.Events()
	return hits
}
