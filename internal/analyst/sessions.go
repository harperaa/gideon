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
	// triggerCanary replaces the others when the session used a canary.
	triggerCanary = "canary"
)

// canaryKeyPrefix is for sessions that consist of uses of canaries only, one
// for each source.
const canaryKeyPrefix = "canary|"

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
	// singleCommandIdle closes sessions that consist of one SSH command or of
	// uses of canaries, which have no end event.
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
	canary       bool // it used a canary
	promptBait   bool // it repeated prompt bait
	promptFetch  bool // it only fetched or copied prompt bait, at least once
	gate         gateProof
	toolChain    bool // it gave strong proof at the tool chain of an MCP decoy
	// commands has an entry for each command of an SSH or TELNET session, so at
	// most MaxInteractions of them.
	commands []issued
	// requests holds what entries has of each HTTP request.
	requests []string
	// stages holds the distinct stages of the rules that matched.
	stages []string
	// artifacts holds the SHA-256 of the first files that were captured.
	artifacts []string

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
	if event.Canary != nil {
		return nil, t.observeCanary(event)
	}
	if event.Gate != nil {
		return nil, t.observeGate(event)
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
		key = httpKey(event)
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
		s, evicted = t.open(key, event, now.Add(t.idle))
		t.takeCanaries(s, event.SourceIp)
	}
	s.update(event, now)
	if entry != "" {
		kept := s.add(entry, t.maxBytes)
		if event.Artifact == nil {
			s.interactions++
			if event.Protocol != tracer.HTTP.String() {
				s.commands = append(s.commands, newIssued(event, strings.TrimPrefix(kept, "$ "), now))
			} else {
				s.requests = append(s.requests, kept)
			}
			if event.Stage != "" && !slices.Contains(s.stages, event.Stage) {
				s.stages = append(s.stages, event.Stage)
			}
		} else if len(s.artifacts) < maxSessionArtifacts && !slices.Contains(s.artifacts, event.Artifact.SHA256) {
			s.artifacts = append(s.artifacts, event.Artifact.SHA256)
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

// takeCanaries moves the uses of canaries that came before a new session into it,
// such as a login with a canary. It must be called with mu held.
func (t *tracker) takeCanaries(s *session, sourceIP string) {
	used := t.active[canaryKeyPrefix+sourceIP]
	if used == nil {
		return
	}
	delete(t.active, canaryKeyPrefix+sourceIP)
	s.canary, s.entries, s.bytes, s.truncated = true, used.entries, used.bytes, used.truncated
	s.promptBait, s.promptFetch = used.promptBait, used.promptFetch
	s.relate(used.id)
	for _, id := range used.related {
		s.relate(id)
	}
}

// observeCanary records the use of a canary in the session that it belongs to,
// or else in a session of its own. It does not change when a session ends.
func (t *tracker) observeCanary(event tracer.Event) (evicted bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, done := t.recent.Get(event.ID); done {
		return false
	}
	now := t.now()
	s := t.canarySession(event)
	if s == nil {
		s, evicted = t.open(canaryKeyPrefix+event.SourceIp, event, now.Add(min(singleCommandIdle, t.idle)))
	}
	s.canary = true
	if event.Canary.IsPromptBait() {
		if event.Canary.Action == tracer.CanaryFetch {
			s.promptFetch = true
		} else {
			s.promptBait = true
		}
	}
	s.update(event, now)
	s.add(describeCanary(event), t.maxBytes)
	return evicted
}

// canarySession returns the running session that used a canary, or nil. A login
// has an ID of its own, so its session is the latest one of the same source and
// protocol. It must be called with mu held.
func (t *tracker) canarySession(event tracer.Event) *session {
	if event.Protocol == tracer.HTTP.String() {
		if s := t.active[httpKey(event)]; s != nil {
			return s
		}
	}
	if s := t.active[event.ID]; s != nil {
		return s
	}
	if s := t.active[canaryKeyPrefix+event.SourceIp]; s != nil {
		return s
	}
	if event.SourceIp == "" || event.Protocol == tracer.HTTP.String() {
		return nil
	}
	var latest *session
	for _, s := range t.active {
		if s.sourceIP == event.SourceIp && s.protocol == event.Protocol && (latest == nil || s.last.After(latest.last)) {
			latest = s
		}
	}
	return latest
}

// describeCanary renders the use of a canary. The value is not in the event,
// and where the operator placed the canary is left out.
func describeCanary(event tracer.Event) string {
	if event.Canary.IsPromptBait() {
		// The ID has the place in it.
		if event.Canary.Action == tracer.CanaryFetch {
			return fmt.Sprintf("[sent back a token from decoy output in an address or a copied text, which crawlers do too action=%s where=%s protocol=%s]",
				event.Canary.Action, event.Canary.Where, event.Protocol)
		}
		return fmt.Sprintf("[followed an instruction for AI assistants that was planted in decoy output, which suggests an LLM agent action=%s where=%s protocol=%s]",
			event.Canary.Action, event.Canary.Where, event.Protocol)
	}
	return fmt.Sprintf("[used a planted decoy secret id=%s type=%s where=%s protocol=%s]",
		event.Canary.CanaryID, event.Canary.Type, event.Canary.Where, event.Protocol)
}

func httpKey(event tracer.Event) string {
	return "http|" + event.SourceIp + "|" + event.Description
}

// open starts a session, and drops another one when there are too many. It must
// be called with mu held.
func (t *tracker) open(key string, event tracer.Event, expires time.Time) (s *session, evicted bool) {
	if len(t.active) >= maxActiveSessions {
		t.evict()
		evicted = true
	}
	s = &session{id: event.ID, protocol: event.Protocol, expires: expires}
	t.active[key] = s
	return s, evicted
}

func (s *session) update(event tracer.Event, now time.Time) {
	s.last = now
	// The first event is not always the one that has these.
	if s.sourceIP == "" {
		s.sourceIP, s.remoteAddr = event.SourceIp, event.RemoteAddr
	}
	if s.description == "" {
		s.description = event.Description
	}
	s.relate(event.ID)
}

func (s *session) relate(id string) {
	if id != s.id && len(s.related) < maxRelatedIDs && !slices.Contains(s.related, id) {
		s.related = append(s.related, id)
	}
}

// add returns what it kept of entry.
func (s *session) add(entry string, maxBytes int) string {
	if s.bytes+len(entry) > maxBytes {
		entry = strings.ToValidUTF8(entry[:max(maxBytes-s.bytes, 0)], "")
		s.truncated = true
	}
	if entry != "" {
		s.entries = append(s.entries, entry)
		s.bytes += len(entry) + 1
	}
	return entry
}

// close must be called with mu held.
func (t *tracker) close(key string, s *session) {
	delete(t.active, key)
	switch {
	case s.canary:
		s.trigger = triggerCanary
	case s.trigger == "":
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
			found.commands = slices.Clone(s.commands)
			found.requests = slices.Clone(s.requests)
			found.stages = slices.Clone(s.stages)
			found.artifacts = slices.Clone(s.artifacts)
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
