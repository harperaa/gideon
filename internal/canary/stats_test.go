package canary

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReportDrops(t *testing.T) {
	r, _ := newRegistry(t)
	tr := &recorder{}
	// Without a worker, so that the test decides about the time.
	d := &Detector{registry: r, tracer: tr}
	start := time.Now()
	drop := func(reasons ...string) {
		for _, reason := range reasons {
			d.drop(reason)
		}
	}

	d.reportDrops(start, false)
	d.reportDrops(start, true)
	drop(dropShutdown)
	d.reportDrops(start, true)
	assert.Empty(t, tr.all(), "nothing to report")

	drop(dropQueueFull, dropQueueFull, dropRateLimited)
	d.reportDrops(start, false)
	drop(dropRateLimited)
	d.reportDrops(start.Add(dropReportInterval-time.Second), false)
	require.Len(t, tr.all(), 1, "not more often than the interval")
	d.reportDrops(start.Add(dropReportInterval), false)
	d.reportDrops(start.Add(3*dropReportInterval), false)
	drop(dropQueueFull)
	d.reportDrops(start.Add(dropReportInterval+time.Second), true)

	event := func(queueFull, rateLimited int64) tracer.Event {
		return tracer.Event{
			Msg: "Canary hits dropped", Status: "Stateless",
			CanaryDrops: &tracer.CanaryDrops{QueueFull: queueFull, RateLimited: rateLimited},
		}
	}
	assert.Equal(t, []tracer.Event{event(2, 1), event(0, 1), event(1, 0)}, tr.all())
	assert.Equal(t, Dropped{QueueFull: 3, RateLimited: 2}, r.Stats().Dropped)
}

func TestAPI_Stats(t *testing.T) {
	a, r, _ := newTestAPI(t, 100)
	r.drops.add(dropQueueFull)
	r.drops.add(dropRateLimited)
	r.drops.add(dropRateLimited)

	response := call(a, http.MethodGet, "/canaries/stats", "")
	require.Equal(t, http.StatusOK, response.Code)
	assert.JSONEq(t, `{"queueFull":1,"rateLimited":2}`, string(rawField(t, response, "dropped")))
	var stats Stats
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &stats))
	assert.WithinDuration(t, time.Now(), stats.Since, time.Minute)

	denied := call(a, http.MethodGet, "/canaries/stats", "", func(r *http.Request) { r.Header.Del("Authorization") })
	assert.Equal(t, http.StatusUnauthorized, denied.Code)
	assert.Empty(t, response.Header().Get("Access-Control-Allow-Origin"))

	// No canary can take the path.
	taken := call(a, http.MethodPost, "/canaries", `{"type":"url","label":"Stats"}`)
	assert.Equal(t, http.StatusBadRequest, taken.Code)
	assert.Contains(t, taken.Body.String(), "reserved")
	assert.Equal(t, http.StatusNotFound, call(a, http.MethodDelete, "/canaries/stats", "").Code)
	assert.Equal(t, http.StatusNotFound, call(a, http.MethodGet, "/canaries/stats/hits", "").Code)
}
