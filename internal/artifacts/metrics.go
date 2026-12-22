package artifacts

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Values of the reason label of gideon_artifacts_dropped_total.
const (
	dropQueueFull   = "queue_full"
	dropRateLimited = "rate_limited"
	dropShutdown    = "shutdown"
)

var (
	capturedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "artifacts_captured_total",
		Help:      "The total number of artifacts captured and hashed",
	})
	storedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "artifacts_stored_total",
		Help:      "The total number of new artifacts written to the quarantine",
	})
	droppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "artifacts_dropped_total",
		Help:      "The total number of artifacts dropped before hashing",
	}, []string{"reason"})
)
