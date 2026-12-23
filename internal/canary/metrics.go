package canary

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Values of the reason label of gideon_canary_dropped_total.
const (
	dropQueueFull   = "queue_full"
	dropRateLimited = "rate_limited"
	dropShutdown    = "shutdown"
)

var (
	hitsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "canary_hits_total",
		Help:      "The total number of canary uses that were traced",
	})
	droppedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "gideon",
		Name:      "canary_dropped_total",
		Help:      "The total number of client inputs not checked for canaries (queue_full, shutdown) and of canary uses not traced (rate_limited)",
	}, []string{"reason"})
)
