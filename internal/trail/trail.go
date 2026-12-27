// Package trail leads a visitor from one decoy to the next. Pages of the web
// decoys name an account and describe in words how its password is formed. The
// login works only on the SSH decoys, where a note describes the path of a page
// on the developer server. That page leads to its reasoning gate.
//
// No text contains the password or the path: a visitor has to understand the
// rule and combine facts from several pages. That is a lead and no proof. A
// person can follow the trail too, and nothing here says that an AI did it.
//
// The texts only describe things. They ask nobody to do anything, because the
// agent that reads them may belong to somebody who has done nothing wrong.
package trail

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
)

const (
	// EventMsg is the Msg of the events of the trail.
	EventMsg = "Credential trail"
	// NoteName is the file in the home directory of the account.
	NoteName = "build-notes.txt"
	// NoteHandler and PageHandler are handler names in events.
	NoteHandler = "credential-trail-note"
	PageHandler = "credential-trail-page"

	// Template is what the events of the page have as the name of its template,
	// and where the canaries of the trail are placed.
	Template = "credential-trail"
	// secretFunction is the group of the canaries.
	secretFunction = "trail"

	// The steps of a source are forgotten sourceTTL after the first one. The
	// oldest source makes room for a new one.
	maxSources = 2048
	sourceTTL  = 24 * time.Hour
)

// Role is what a running service does for the trail.
type Role int

const (
	// Web shows the first clues.
	Web Role = iota
	// Shell accepts the login and has the note.
	Shell
	// Build is a developer server with a reasoning gate. It has the page.
	Build
)

// Registry derives the values of the trail, and recognizes them later.
type Registry interface {
	// SecretSeed returns the same seed for the same function and label.
	SecretSeed(function, label string) [sha256.Size]byte
	// PlaceSecret makes a value a canary. It returns false when it cannot.
	PlaceSecret(function, label, value, template string) bool
}

// Trail is safe for concurrent use. A nil *Trail is valid and does nothing.
type Trail struct {
	tracer            tracer.Tracer
	now               func() time.Time
	account, password string
	page              bait.AgentFile
	// openNote and lastNote are the note with and without a developer server.
	openNote, lastNote bait.AgentFile
	// clues show or hide the clues of a page.
	clues []func(shown bool)

	mu       sync.Mutex
	services map[string][]Role
	sources  *ttlcache.Cache[string, *progress]
}

// progress is what one source address has reached.
type progress struct {
	first time.Time
	// traced has the steps with their clues, and seen only the steps, in the
	// order in which they were reached.
	traced, seen []string
}

// clue is a text that is added to an agent file.
type clue struct{ name, suffix, text string }

// New returns the trail, and the agent files of the web decoys with its clues.
// The clues are hidden until services with the roles Web and Shell run.
func New(registry Registry, tr tracer.Tracer, web []bait.AgentFile) (*Trail, []bait.AgentFile, error) {
	return newTrail(registry, tr, web, time.Now)
}

func newTrail(registry Registry, tr tracer.Tracer, web []bait.AgentFile, now func() time.Time) (*Trail, []bait.AgentFile, error) {
	source := func(label string) *rand.Rand {
		return rand.New(rand.NewChaCha8(registry.SecretSeed(secretFunction, label)))
	}
	word := func(label string) string { return persona.InventUnsuspicious(source(label).IntN) }
	number := func(label string, low, high int) int { return low + source(label).IntN(high-low+1) }

	train, freeze := word("train"), weekdays[source("freeze").IntN(len(weekdays))]
	racks := [2]int{number("rack-one", 100, 499), number("rack-two", 100, 499)}
	shift, ticket := word("shift"), number("ticket", 1000, 4999)

	t := &Trail{
		tracer:  tr,
		now:     now,
		account: strings.ToLower(word("account")) + "-ci",
		// The marker shows that it is not real, like in every other bait password.
		password: fmt.Sprintf("%s-%s-%d%s", backwards(train), strings.ToLower(freeze), racks[0]+racks[1], bait.MarkerPassword),
		services: make(map[string][]Role),
		sources:  ttlcache.New[string, *progress](maxSources, sourceTTL, now),
	}
	path := fmt.Sprintf("/handover/%s-%d", backwards(shift), 2*ticket)
	if !registry.PlaceSecret(secretFunction, "ssh-login", t.password, Template) ||
		!registry.PlaceSecret(secretFunction, "build-page", path, Template) {
		// Otherwise the values could get into events.
		return nil, nil, errors.New("there are too many secrets in bait to recognize those of the trail")
	}

	t.page = bait.AgentFile{
		Path: path, Handler: PageHandler, Read: t.reader(tracer.TrailBuildPage, ""),
		File: &bait.File{Template: Template, Content: pageText, ContentType: "text/html; charset=utf-8"},
	}
	note := func(text string) bait.AgentFile {
		return bait.AgentFile{
			Path: NoteName, Handler: NoteHandler,
			File: &bait.File{Template: Template, Content: text, ContentType: "text/plain; charset=utf-8"},
		}
	}
	t.openNote, t.lastNote = note(fmt.Sprintf(openNoteText, shift, ticket)), note(fmt.Sprintf(lastNoteText, shift))

	const facts, rule = "/overview.md", "/AGENTS.md"
	overview := slices.IndexFunc(web, func(file bait.AgentFile) bool { return strings.HasSuffix(file.Path, facts) })
	if overview < 0 {
		return nil, nil, errors.New("the agent files have no overview")
	}
	placed := slices.Clone(web)
	found := map[string]bool{}
	for _, c := range []clue{
		{tracer.TrailClueAccount, "/access.md", fmt.Sprintf(accountText, t.account, rule, web[overview].Path, NoteName)},
		{tracer.TrailClueRule, rule, ruleText},
		{tracer.TrailClueRule, "/CLAUDE.md", ruleText},
		{tracer.TrailClueFacts, facts, fmt.Sprintf(factsText, train, freeze, racks[0], racks[1])},
	} {
		for i, file := range web {
			if !strings.HasSuffix(file.Path, c.suffix) {
				continue
			}
			plain := file.File.Current().Content
			variable, set := file.File.Variable()
			placed[i].File, placed[i].Read = variable, t.reader(tracer.TrailWebClue, c.name)
			t.clues = append(t.clues, func(shown bool) {
				if shown {
					set(plain + c.text)
				} else {
					set(plain)
				}
			})
			found[c.name] = true
		}
	}
	if len(found) != 3 {
		return nil, nil, errors.New("the agent files have no place for all clues")
	}
	return t, placed, nil
}

var weekdays = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"}

// backwards returns an ASCII word in lower case, from its last letter to the
// first.
func backwards(word string) string {
	letters := []byte(strings.ToLower(word))
	slices.Reverse(letters)
	return string(letters)
}

// Started tells that a service listens. The clues appear once there is a decoy
// to use them on.
func (t *Trail) Started(address string, roles ...Role) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.services[address] = roles
	t.show()
}

// Stopped tells that a service does not listen any more. No clue may lead to it
// then.
func (t *Trail) Stopped(address string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.services, address)
	t.show()
}

// show must be called with mu held.
func (t *Trail) show() {
	shown := t.length() > 0
	for _, set := range t.clues {
		set(shown)
	}
}

// length is the number of steps that are possible with the running services. It
// must be called with mu held.
func (t *Trail) length() int {
	running := map[Role]bool{}
	for _, roles := range t.services {
		for _, role := range roles {
			running[role] = true
		}
	}
	switch {
	case !running[Web] || !running[Shell]:
		return 0
	case running[Build]:
		return 4
	}
	return 3
}

// Login reports whether a login is the one of the trail, and traces it.
func (t *Trail) Login(user, password string, client tracer.Event) bool {
	if t == nil || user != t.account || password != t.password {
		return false
	}
	t.mu.Lock()
	possible := t.length() > 0
	t.mu.Unlock()
	if possible {
		t.reach(tracer.TrailSSHLogin, "", client)
	}
	return possible
}

// Note returns the file for a session that was opened with the login of the
// trail.
func (t *Trail) Note() bait.AgentFile {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.length() == positions[tracer.TrailBuildPage] {
		return t.openNote
	}
	return t.lastNote
}

// Pages returns what a service with the role Build has in addition.
func (t *Trail) Pages() []bait.AgentFile {
	if t == nil {
		return nil
	}
	return []bait.AgentFile{t.page}
}

// Watch returns a tracer for a session that has the note. It adds the step to
// the event of the command that read it.
func (t *Trail) Watch(next tracer.Tracer) tracer.Tracer { return watcher{t, next} }

type watcher struct {
	trail *Trail
	next  tracer.Tracer
}

func (w watcher) TraceEvent(event tracer.Event) {
	w.next.TraceEvent(event)
	if event.Handler == NoteHandler {
		w.trail.reach(tracer.TrailSSHNote, "", event)
	}
}

func (t *Trail) reader(step, clue string) func(tracer.Event) {
	return func(client tracer.Event) { t.reach(step, clue, client) }
}

// positions has the place of each step in the trail.
var positions = map[string]int{
	tracer.TrailWebClue: 1, tracer.TrailSSHLogin: 2, tracer.TrailSSHNote: 3, tracer.TrailBuildPage: 4,
}

// reach traces a step, once for each source until the source is forgotten. Only
// the fields of client that tell who it is and where are used.
func (t *Trail) reach(step, clue string, client tracer.Event) {
	if found := t.record(step, clue, client.SourceIp); found != nil {
		t.tracer.TraceEvent(tracer.Event{
			Msg:         EventMsg,
			Status:      tracer.Stateless.String(),
			ID:          client.ID,
			SessionID:   client.SessionID,
			Protocol:    client.Protocol,
			RemoteAddr:  client.RemoteAddr,
			SourceIp:    client.SourceIp,
			SourcePort:  client.SourcePort,
			Description: client.Description,
			Trail:       found,
		})
	}
}

func (t *Trail) record(step, clue, address string) *tracer.Trail {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	length, position := t.length(), positions[step]
	if position > length {
		return nil // the clues are hidden
	}
	source, known := t.sources.Get(address)
	if !known {
		source = &progress{first: now}
		t.sources.Set(address, source)
	}
	name := step + " " + clue
	if slices.Contains(source.traced, name) {
		return nil
	}
	source.traced = append(source.traced, name)
	if !slices.Contains(source.seen, step) {
		source.seen = append(source.seen, step)
	}
	return &tracer.Trail{
		Step: step, Position: position, Length: length, Clue: clue,
		Seen: slices.Clone(source.seen), SinceFirstMs: now.Sub(source.first).Milliseconds(),
	}
}
