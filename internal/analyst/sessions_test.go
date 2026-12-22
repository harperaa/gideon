package analyst

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type clock struct{ time time.Time }

func (c *clock) now() time.Time            { return c.time }
func (c *clock) advance(d time.Duration)   { c.time = c.time.Add(d) }
func newClock() *clock                     { return &clock{time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }
func testTracker(c *clock, n int) *tracker { return newTracker(n, 16_384, time.Minute, c.now) }

func end(id string) tracer.Event {
	return tracer.Event{ID: id, Protocol: "SSH", Status: tracer.End.String()}
}

func httpRequest(id, ip string) tracer.Event {
	return tracer.Event{
		ID: id, Protocol: "HTTP", Status: tracer.Stateless.String(), SourceIp: ip, Description: "web",
		HTTPMethod: "POST", RequestURI: "/login?next=1", Body: "a=b",
		HeadersMap: map[string][]string{
			"User-Agent": {"synthetic"}, "Cookie": {"secret-cookie"}, "Authorization": {"secret-auth"}, "X-Api-Key": {"secret-key"},
		},
	}
}

func TestTracker_EndClosesAfterGrace(t *testing.T) {
	c := newClock()
	tr := testTracker(c, 50)
	tr.observe(tracer.Event{ID: "s1", Protocol: "SSH", Status: tracer.Start.String(), SourceIp: "192.0.2.1", Description: "decoy"})
	tr.observe(command("s1", "id"))
	tr.observe(end("s1"))
	assert.Empty(t, tr.sweep())
	tr.observe(command("s1", "late")) // handled by a slower worker
	c.advance(endGrace)

	closed := tr.sweep()
	require.Len(t, closed, 1)
	s := closed[0]
	assert.Equal(t, triggerEnd, s.trigger)
	assert.Equal(t, []string{"$ id", "$ late"}, s.entries)
	assert.Equal(t, "192.0.2.1", s.sourceIP)
	assert.Equal(t, "decoy", s.description)
	assert.Empty(t, tr.sweep())

	tr.observe(command("s1", "too late"))
	c.advance(time.Hour)
	assert.Empty(t, tr.sweep(), "a closed session is not opened again")
}

func TestTracker_IdleAndLimit(t *testing.T) {
	c := newClock()
	tr := testTracker(c, 2)
	tr.observe(command("idle", "id"))
	c.advance(59 * time.Second)
	assert.Empty(t, tr.sweep())
	c.advance(time.Second)
	closed := tr.sweep()
	require.Len(t, closed, 1)
	assert.Equal(t, triggerIdle, closed[0].trigger)

	s, _ := tr.observe(command("limit", "1"))
	assert.Nil(t, s)
	s, _ = tr.observe(command("limit", "2"))
	require.NotNil(t, s)
	assert.Equal(t, triggerLimit, s.trigger)
	assert.Equal(t, 2, s.interactions)
}

func TestTracker_SingleCommandHasNoEndEvent(t *testing.T) {
	c := newClock()
	tr := testTracker(c, 50)
	tr.observe(tracer.Event{ID: "raw", Protocol: "SSH", Status: tracer.Start.String(), Command: "uname -a"})
	c.advance(singleCommandIdle)
	assert.Len(t, tr.sweep(), 1)
}

func TestTracker_Ignores(t *testing.T) {
	c := newClock()
	tr := testTracker(c, 50)
	for _, event := range []tracer.Event{
		{Protocol: "SSH", Command: "no ID"},
		{ID: "login", Protocol: "SSH", Status: tracer.Stateless.String(), Password: "x"},
		{ID: "tcp", Protocol: "TCP", Command: "x"},
		end("unknown"),
	} {
		tr.observe(event)
	}
	assert.Empty(t, tr.active)
}

func TestTracker_GroupsHTTPRequests(t *testing.T) {
	c := newClock()
	tr := testTracker(c, 50)
	for i := range maxRelatedIDs + 5 {
		tr.observe(httpRequest(fmt.Sprintf("r%d", i), "192.0.2.1"))
	}
	tr.observe(httpRequest("other", "192.0.2.2"))
	upload := httpRequest("r1", "192.0.2.1")
	upload.Artifact = &tracer.Artifact{SHA256: testSHA256, MimeType: "text/plain", Size: 3}
	tr.observe(upload)

	running, ok := tr.find("r2")
	require.True(t, ok)
	assert.Equal(t, "r0", running.id)

	c.advance(time.Minute)
	closed := tr.sweep()
	require.Len(t, closed, 2)
	s, ok := tr.find("r2")
	require.True(t, ok, "every request ID finds the session")
	assert.Equal(t, "r0", s.id)
	assert.Equal(t, maxRelatedIDs+5, s.interactions)
	assert.Len(t, s.related, maxRelatedIDs)
	assert.Contains(t, s.evidence(), "POST /login?next=1")
	assert.Contains(t, s.evidence(), "User-Agent: synthetic")
	assert.Contains(t, s.evidence(), "captured file sha256="+testSHA256)
	assert.NotContains(t, s.evidence(), "secret-", "credentials in headers are left out")
	_, ok = tr.find("none")
	assert.False(t, ok)
}

func TestTracker_IsBounded(t *testing.T) {
	c := newClock()
	tr := testTracker(c, 50)
	for i := range maxActiveSessions {
		_, evicted := tr.observe(command(fmt.Sprintf("s%d", i), "id"))
		require.False(t, evicted)
		c.advance(time.Millisecond)
	}
	_, evicted := tr.observe(command("one more", "id"))
	assert.True(t, evicted)
	assert.Len(t, tr.active, maxActiveSessions)
	assert.NotContains(t, tr.active, "s0", "the oldest session makes room")
}

func TestSession_AddIsBounded(t *testing.T) {
	s := &session{}
	for range 10 {
		s.add(strings.Repeat("é", 10), 50)
	}
	assert.True(t, s.truncated)
	assert.LessOrEqual(t, len(s.evidence()), 60)
	assert.NotContains(t, s.evidence(), "\uFFFD")
}
