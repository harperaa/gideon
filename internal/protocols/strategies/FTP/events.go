package FTP

import (
	"context"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
)

const (
	// eventQueueSize is how many events may wait for the tracer.
	eventQueueSize = 1024
	// dropWarningInterval limits repeated warnings about dropped events.
	dropWarningInterval = time.Minute
)

var eventsDropped = promauto.NewCounter(prometheus.CounterOpts{
	Namespace: "gideon",
	Name:      "ftp_events_dropped_total",
	Help:      "The total number of FTP events dropped because the event output was too slow",
})

type queuedEvent struct {
	tracer tracer.Tracer
	event  tracer.Event
}

// eventQueue hands events to the tracer on its own goroutine. The tracer waits
// for its output, so without the queue a slow output would hold up sessions.
type eventQueue struct {
	events chan queuedEvent
	done   chan struct{}

	mu       sync.Mutex
	closed   bool
	lastWarn time.Time
}

func newEventQueue(size int) *eventQueue {
	q := &eventQueue{events: make(chan queuedEvent, size), done: make(chan struct{})}
	go func() {
		defer close(q.done)
		for queued := range q.events {
			trace(queued)
		}
	}()
	return q
}

func trace(queued queuedEvent) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("panic while tracing an FTP event: %v", r)
		}
	}()
	queued.tracer.TraceEvent(queued.event)
}

// add queues an event and never waits: an event that does not fit is counted
// and dropped.
func (q *eventQueue) add(tr tracer.Tracer, event tracer.Event) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		select {
		case q.events <- queuedEvent{tracer: tr, event: event}:
			return
		default:
		}
	}
	eventsDropped.Inc()
	if now := time.Now(); q.lastWarn.IsZero() || now.Sub(q.lastWarn) >= dropWarningInterval {
		q.lastWarn = now
		log.Warn("Dropping FTP events; see gideon_ftp_events_dropped_total")
	}
}

// close stops accepting events and waits for the queued ones until ctx is done,
// and then at most handlerGrace.
func (q *eventQueue) close(ctx context.Context) {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.events)
	}
	q.mu.Unlock()
	if !waitUntil(ctx, q.done) {
		log.Warn("FTP events still queued after the shutdown deadline, not waiting for them")
	}
}

// waitUntil waits for done until ctx is done, and then at most handlerGrace. It
// reports whether done was closed.
func waitUntil(ctx context.Context, done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	case <-ctx.Done():
	}
	timer := time.NewTimer(handlerGrace)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
