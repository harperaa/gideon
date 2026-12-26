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

func canaryUse(id, protocol, ip string) tracer.Event {
	return tracer.Event{
		ID: id, Protocol: protocol, Status: tracer.Stateless.String(), SourceIp: ip, Description: "web",
		Canary: &tracer.Canary{
			CanaryID: "app-database", Type: "credential", Where: "ssh_login",
			PlacedIn: []tracer.CanaryPlacement{{Service: "ftp", Location: "/secret/place"}},
		},
	}
}

func TestTracker_Canaries(t *testing.T) {
	const ip = "192.0.2.10"
	const entry = "[used a planted decoy secret id=app-database type=credential where=ssh_login protocol="
	for name, tc := range map[string]struct {
		events  []tracer.Event
		wait    time.Duration
		id      string
		entries int
	}{
		"in its session":           {[]tracer.Event{command("s1", "id"), canaryUse("s1", "SSH", ip), end("s1")}, endGrace, "s1", 2},
		"login before the session": {[]tracer.Event{canaryUse("login", "SSH", ip), command("s1", "id"), end("s1")}, endGrace, "s1", 2},
		"login after the start":    {[]tracer.Event{command("s1", "id"), canaryUse("login", "SSH", ip), end("s1")}, endGrace, "s1", 2},
		"HTTP request":             {[]tracer.Event{httpRequest("r1", ip), canaryUse("r1", "HTTP", ip)}, time.Minute, "r1", 2},
		"before its HTTP request":  {[]tracer.Event{canaryUse("r1", "HTTP", ip), httpRequest("r1", ip)}, time.Minute, "r1", 2},
		"on its own":               {[]tracer.Event{canaryUse("t1", "TCP", ip), canaryUse("t2", "MCP", ip)}, singleCommandIdle, "t1", 2},
	} {
		t.Run(name, func(t *testing.T) {
			c := newClock()
			tr := testTracker(c, 50)
			for _, event := range tc.events {
				tr.observe(event)
			}
			c.advance(tc.wait - time.Millisecond)
			require.Empty(t, tr.sweep())
			c.advance(time.Millisecond)
			closed := tr.sweep()
			require.Len(t, closed, 1)
			assert.Equal(t, tc.id, closed[0].id)
			assert.Equal(t, triggerCanary, closed[0].trigger)
			assert.Len(t, closed[0].entries, tc.entries)
			assert.Contains(t, closed[0].evidence(), entry)
			assert.NotContains(t, closed[0].evidence(), "/secret/place")

			tr.observe(tc.events[0])
			assert.Empty(t, tr.active, "a closed session is not opened again")
		})
	}

	// Sources do not mix, and a canary is no interaction.
	tr := testTracker(newClock(), 1)
	tr.observe(canaryUse("a", "SSH", "192.0.2.1"))
	closed, _ := tr.observe(canaryUse("b", "SSH", "192.0.2.2"))
	assert.Nil(t, closed)
	assert.Len(t, tr.active, 2)
}

func TestDescribeCanary_PromptBait(t *testing.T) {
	event := canaryUse("s1", "SSH", "192.0.2.10")
	event.Canary.CanaryID, event.Canary.Type = "prompt-bait-ssh-2222-0123456789", tracer.CanaryTypePromptBait
	event.Canary.Where, event.Canary.Action = tracer.CanaryCommand, tracer.CanaryEcho
	text := describeCanary(event)
	assert.Contains(t, text, "LLM agent action=echo where=command protocol=SSH")
	assert.NotContains(t, text, "2222", "the ID has the place in it")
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
