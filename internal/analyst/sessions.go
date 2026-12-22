package analyst

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
)

// Values of Analysis.Trigger.
const (
	triggerEnd   = "end"
	triggerIdle  = "idle"
	triggerLimit = "limit"
)

const (
	maxActiveSessions = 1000
	maxRecentSessions = 500
	recentTTL         = 24 * time.Hour
	maxEntryBytes     = 4096
	maxHeaderBytes    = 512
	maxHeaders        = 20
	maxRelatedIDs     = 20

	// endGrace is how long a session stays open after its end event. Several
	// workers handle events at once, so its last command can arrive later.
	endGrace = 2 * time.Second
	// singleCommandIdle closes sessions that consist of one SSH command, which
	// have no end event.
	singleCommandIdle = 15 * time.Second
)

// session is what one attacker session did. It does not change once it has been
// closed.
type session struct {
	id           string
	protocol     string
	description  string
	sourceIP     string
	remoteAddr   string
	entries      []string
	bytes        int
	interactions int
	related      []string
	truncated    bool
	trigger      string

	last    time.Time
	expires time.Time
}

// evidence returns everything recorded, as sent by the client.
func (s *session) evidence() string {
	return strings.Join(s.entries, "\n")
}

// tracker groups events into sessions. All methods are safe for concurrent use.
type tracker struct {
	maxInteractions int
	maxBytes        int
	idle            time.Duration
	now             func() time.Time

	mu     sync.Mutex
	active map[string]*session
	// recent holds closed sessions by every ID they have. It also keeps late
	// events from opening a session again.
	recent *ttlcache.Cache[string, *session]
}

func newTracker(maxInteractions, maxBytes int, idle time.Duration, now func() time.Time) *tracker {
	return &tracker{
		maxInteractions: maxInteractions,
		maxBytes:        maxBytes,
		idle:            idle,
		now:             now,
		active:          make(map[string]*session),
		recent:          ttlcache.New[string, *session](maxRecentSessions, recentTTL, now),
	}
}

// observe records event. It returns the session when event was the last one it
// may have, and whether another session was dropped to make room.
func (t *tracker) observe(event tracer.Event) (closed *session, evicted bool) {
	if event.ID == "" {
		return nil, false
	}
	key, entry := event.ID, ""
	switch event.Protocol {
	case tracer.SSH.String(), tracer.TELNET.String():
		if event.Artifact == nil && event.Status == tracer.Stateless.String() {
			return nil, false // a login attempt
		}
		if event.Command != "" {
			entry = "$ " + textscan.Clean(event.Command, maxEntryBytes)
		}
	case tracer.HTTP.String():
		// HTTP requests are independent, so those of one source to one service
		// form a session.
		key = "http|" + event.SourceIp + "|" + event.Description
		if event.Artifact == nil {
			entry = describeRequest(event)
		}
	default:
		return nil, false
	}
	if event.Artifact != nil {
		entry = fmt.Sprintf("[captured file sha256=%s type=%s size=%d]", event.Artifact.SHA256,
			textscan.Clean(event.Artifact.MimeType, maxHeaderBytes), event.Artifact.Size)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	s := t.active[key]
	if s == nil {
		if _, done := t.recent.Get(event.ID); done {
			return nil, false
		}
		if event.Status == tracer.End.String() {
			return nil, false
		}
		if len(t.active) >= maxActiveSessions {
			t.evict()
			evicted = true
		}
		s = &session{id: event.ID, protocol: event.Protocol, expires: now.Add(t.idle)}
		t.active[key] = s
	}
	s.last = now
	// The first event is not always the one that has these.
	if s.sourceIP == "" {
		s.sourceIP, s.remoteAddr = event.SourceIp, event.RemoteAddr
	}
	if s.description == "" {
		s.description = event.Description
	}
	if event.ID != s.id && len(s.related) < maxRelatedIDs && !slices.Contains(s.related, event.ID) {
		s.related = append(s.related, event.ID)
	}
	if entry != "" {
		s.add(entry, t.maxBytes)
		if event.Artifact == nil {
			s.interactions++
		}
	}

	switch {
	case event.Status == tracer.End.String():
		s.trigger = triggerEnd
		s.expires = now.Add(endGrace)
	case s.trigger == triggerEnd:
		// A late event does not prolong the session.
	case event.Status == tracer.Start.String() && event.Command != "":
		s.expires = now.Add(min(singleCommandIdle, t.idle))
	default:
		s.expires = now.Add(t.idle)
	}
	if s.interactions >= t.maxInteractions {
		s.trigger = triggerLimit
		t.close(key, s)
		return s, evicted
	}
	return nil, evicted
}

func (s *session) add(entry string, maxBytes int) {
	if s.bytes+len(entry) > maxBytes {
		entry = strings.ToValidUTF8(entry[:max(maxBytes-s.bytes, 0)], "")
		s.truncated = true
	}
	if entry != "" {
		s.entries = append(s.entries, entry)
		s.bytes += len(entry) + 1
	}
}

// close must be called with mu held.
func (t *tracker) close(key string, s *session) {
	delete(t.active, key)
	if s.trigger == "" {
		s.trigger = triggerIdle
	}
	t.recent.Set(s.id, s)
	for _, id := range s.related {
		t.recent.Set(id, s)
	}
}

// evict drops the session that has been quiet for longest. It must be called
// with mu held.
func (t *tracker) evict() {
	oldest := ""
	for key, s := range t.active {
		if oldest == "" || s.last.Before(t.active[oldest].last) {
			oldest = key
		}
	}
	delete(t.active, oldest)
}

// sweep closes the sessions that ended or went quiet.
func (t *tracker) sweep() []*session {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	var closed []*session
	for key, s := range t.active {
		if !now.Before(s.expires) {
			t.close(key, s)
			closed = append(closed, s)
		}
	}
	return closed
}

// find returns a copy of the session with the given ID, running or closed.
func (t *tracker) find(id string) (session, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, s := range t.active {
		if s.id == id || slices.Contains(s.related, id) {
			found := *s
			found.entries = slices.Clone(s.entries)
			found.related = slices.Clone(s.related)
			return found, true
		}
	}
	if s, ok := t.recent.Get(id); ok {
		return *s, true
	}
	return session{}, false
}

// secretHeaderWords mark headers whose values are left out.
var secretHeaderWords = []string{"auth", "cookie", "token", "key", "secret", "session"}

// describeRequest renders the parts of an HTTP request that show intent.
// Credentials in headers are left out.
func describeRequest(event tracer.Event) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s %s\n", event.HTTPMethod, event.RequestURI)
	names := make([]string, 0, len(event.HeadersMap))
	for name := range event.HeadersMap {
		names = append(names, name)
	}
	slices.Sort(names)
	written := 0
	for _, name := range names {
		lower := strings.ToLower(name)
		if slices.ContainsFunc(secretHeaderWords, func(word string) bool { return strings.Contains(lower, word) }) {
			continue
		}
		if written++; written > maxHeaders {
			break
		}
		fmt.Fprintf(&out, "%s: %s\n", name, textscan.Clean(strings.Join(event.HeadersMap[name], ", "), maxHeaderBytes))
	}
	if event.Body != "" {
		out.WriteString("\n")
		out.WriteString(event.Body[:min(len(event.Body), maxEntryBytes)])
	}
	return textscan.Clean(out.String(), maxEntryBytes)
}
