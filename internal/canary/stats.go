package canary

import (
	"sync/atomic"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
)

const (
	// DropEventMsg is the Msg of the event that counts what was dropped.
	DropEventMsg = "Canary hits dropped"
	// dropReportInterval is the shortest time between two of these events.
	dropReportInterval = time.Minute
	// statsID cannot be the ID of a new canary, because the API uses its path.
	statsID = "stats"
)

// Dropped counts what the limits kept from becoming a hit.
type Dropped struct {
	// QueueFull counts inputs that were not checked. Most of them have no
	// canary.
	QueueFull int64 `json:"queueFull"`
	// RateLimited counts uses of a canary that were not traced.
	RateLimited int64 `json:"rateLimited"`
}

// Stats tells how much was dropped since the start.
type Stats struct {
	Since   time.Time `json:"since"`
	Dropped Dropped   `json:"dropped"`
}

type dropCounts struct{ queueFull, rateLimited atomic.Int64 }

func (c *dropCounts) add(reason string) {
	switch reason {
	case dropQueueFull:
		c.queueFull.Add(1)
	case dropRateLimited:
		c.rateLimited.Add(1)
	}
}

func (c *dropCounts) load() Dropped {
	return Dropped{QueueFull: c.queueFull.Load(), RateLimited: c.rateLimited.Load()}
}

// Stats returns the counts since the registry was opened.
func (r *Registry) Stats() Stats { return Stats{Since: r.openedAt, Dropped: r.drops.load()} }

// reportDrops traces what was dropped since the last report. Only the worker
// calls it. The first drop after a quiet time is reported at once.
func (d *Detector) reportDrops(now time.Time, final bool) {
	total := d.registry.drops.load()
	if total == d.reported || !final && now.Sub(d.reportedAt) < dropReportInterval {
		return
	}
	drops := tracer.CanaryDrops{
		QueueFull:   total.QueueFull - d.reported.QueueFull,
		RateLimited: total.RateLimited - d.reported.RateLimited,
	}
	d.reported, d.reportedAt = total, now
	d.tracer.TraceEvent(tracer.Event{Msg: DropEventMsg, Status: tracer.Stateless.String(), CanaryDrops: &drops})
}
