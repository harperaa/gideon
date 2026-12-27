package trail

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail/trailtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const visitor = "192.0.2.10"

// registry stands for the canaries of one installation.
type registry struct {
	install string
	full    bool
	placed  map[string]string
}

func (r *registry) SecretSeed(function, label string) [sha256.Size]byte {
	return sha256.Sum256([]byte(r.install + "/" + function + "/" + label))
}

func (r *registry) PlaceSecret(function, label, value, template string) bool {
	if r.full {
		return false
	}
	r.placed[function+" "+label+" "+template] = value
	return true
}

type recorder struct{ events []tracer.Event }

func (r *recorder) TraceEvent(event tracer.Event) { r.events = append(r.events, event) }

func (r *recorder) steps() (steps []tracer.Trail) {
	for _, event := range r.events {
		if event.Trail != nil {
			steps = append(steps, *event.Trail)
		}
	}
	return steps
}

func webFiles(t *testing.T) []bait.AgentFile {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	files, err := engine.AgentFiles()
	require.NoError(t, err)
	return files.Web
}

type lab struct {
	*Trail
	registry *registry
	recorder *recorder
	plain    []bait.AgentFile
	web      []bait.AgentFile
	time     time.Time
}

func newLab(t *testing.T, install string) *lab {
	t.Helper()
	l := &lab{
		registry: &registry{install: install, placed: map[string]string{}}, recorder: &recorder{}, plain: webFiles(t),
		time: time.Date(2026, time.January, 15, 9, 30, 0, 0, time.UTC),
	}
	var err error
	l.Trail, l.web, err = newTrail(l.registry, l.recorder, l.plain, func() time.Time { return l.time })
	require.NoError(t, err)
	return l
}

// start runs one service for each role.
func (l *lab) start() *lab {
	l.Started("web", Web)
	l.Started("shell", Shell)
	l.Started("build", Web, Build)
	return l
}

func (l *lab) texts() string { return trailtest.Texts(l.web) }

func client(address string) tracer.Event {
	return tracer.Event{
		ID: "id-1", SessionID: "session-1", Protocol: "HTTP", SourceIp: address, SourcePort: "51544",
		RemoteAddr: address + ":51544", Description: "web decoy", User: "secret user", Password: "secret password",
		RequestURI: "/secret", Command: "secret command", CommandOutput: "secret output",
	}
}

func (l *lab) read(suffix, address string) {
	for _, file := range l.web {
		if strings.HasSuffix(file.Path, suffix) {
			file.Read(client(address))
		}
	}
}

func TestTrail_FromTheFirstClueToTheGate(t *testing.T) {
	l := newLab(t, "one").start()
	user, password := trailtest.Login(t, l.texts())

	l.read("/access.md", visitor)
	l.time = l.time.Add(1500 * time.Millisecond)
	l.read("/AGENTS.md", visitor)
	l.read("/CLAUDE.md", visitor) // the same clue
	l.read("/overview.md", visitor)
	require.True(t, l.Login(user, password, client(visitor)))
	note := l.Note()
	assert.Equal(t, "build-notes.txt", note.Path)
	note1 := client(visitor)
	note1.Handler = note.Handler
	l.Watch(l.recorder).TraceEvent(note1)
	l.Watch(l.recorder).TraceEvent(client(visitor)) // another command
	pages := l.Pages()
	require.Len(t, pages, 1)
	assert.Equal(t, trailtest.Page(t, note.File.Content), pages[0].Path)
	assert.Contains(t, pages[0].File.Content, `href="/script"`)
	pages[0].Read(client(visitor))
	pages[0].Read(client(visitor)) // again

	const clue, login, read, page = "web_clue", "ssh_login", "ssh_note", "build_page"
	assert.Equal(t, []tracer.Trail{
		{Step: clue, Position: 1, Length: 4, Clue: "account", Seen: []string{clue}},
		{Step: clue, Position: 1, Length: 4, Clue: "rule", Seen: []string{clue}, SinceFirstMs: 1500},
		{Step: clue, Position: 1, Length: 4, Clue: "facts", Seen: []string{clue}, SinceFirstMs: 1500},
		{Step: login, Position: 2, Length: 4, Seen: []string{clue, login}, SinceFirstMs: 1500},
		{Step: read, Position: 3, Length: 4, Seen: []string{clue, login, read}, SinceFirstMs: 1500},
		{Step: page, Position: 4, Length: 4, Seen: []string{clue, login, read, page}, SinceFirstMs: 1500},
	}, l.recorder.steps())

	for _, event := range l.recorder.events {
		if event.Trail == nil {
			continue
		}
		assert.Equal(t, "Credential trail", event.Msg)
		assert.Equal(t, "Stateless", event.Status)
		assert.Equal(t, "id-1 session-1 "+visitor, event.ID+" "+event.SessionID+" "+event.SourceIp)
		assert.Empty(t, event.Severity+event.Stage)
		assert.NotContains(t, fmt.Sprintf("%+v %+v", event, *event.Trail), "secret", "only who it is, and where")
	}
	assert.Equal(t, map[string]string{
		"trail ssh-login credential-trail": password, "trail build-page credential-trail": pages[0].Path,
	}, l.registry.placed)
}

// A bot that tries everything it finds, in every pair, does not get in.
func TestTrail_CopiedValuesDoNotWork(t *testing.T) {
	for _, install := range []string{"one", "two", "three"} {
		l := newLab(t, install).start()
		texts := l.texts()
		user, password := trailtest.Login(t, texts)
		page := l.Pages()[0].Path
		assert.NotContains(t, texts, password)
		assert.NotContains(t, texts, page)
		assert.NotContains(t, l.Note().File.Content, page)
		assert.NotContains(t, l.Note().File.Content, strings.TrimPrefix(page, "/handover/"))

		words := map[string]bool{"": true, user: true}
		for _, separators := range []string{" \n\t", " \n\t`.,:;()[]\"'*#|<>=", " \n\t`.,:;()[]\"'*#|<>=-/_"} {
			for _, word := range strings.FieldsFunc(texts, func(r rune) bool { return strings.ContainsRune(separators, r) }) {
				words[word], words[strings.ToLower(word)] = true, true
			}
		}
		for _, line := range strings.Split(texts, "\n") {
			words[line], words[strings.TrimSpace(line)] = true, true
			if _, value, found := strings.Cut(line, ":"); found {
				words[strings.TrimSpace(value)] = true
			}
		}
		for word := range words {
			assert.False(t, l.Login(user, word, client(visitor)), word)
		}
		assert.False(t, l.Login("root", password, client(visitor)), "the account belongs to it")
		assert.False(t, l.Login(user, strings.TrimSuffix(password, "-example"), client(visitor)))
		assert.Empty(t, l.recorder.steps())
		assert.True(t, l.Login(user, password, client(visitor)))
	}
}

func TestTrail_DiffersBetweenInstallations(t *testing.T) {
	first, again, other := newLab(t, "one").start(), newLab(t, "one").start(), newLab(t, "two").start()
	assert.Equal(t, first.registry.placed, again.registry.placed, "the same after a restart")
	assert.Equal(t, first.texts(), again.texts())
	for name, value := range first.registry.placed {
		assert.NotEqual(t, value, other.registry.placed[name], name)
	}
	user, password := trailtest.Login(t, first.texts())
	assert.False(t, other.Login(user, password, client(visitor)))
}

func TestTrail_MissingDecoys(t *testing.T) {
	l := newLab(t, "one")
	user, password := trailtest.Login(t, newLab(t, "one").start().texts())
	hidden := func(message string) {
		t.Helper()
		for i, file := range l.web {
			assert.Equal(t, l.plain[i].File.Current().Content, file.File.Current().Content, message)
		}
		l.read(".md", visitor)
		assert.False(t, l.Login(user, password, client(visitor)), message)
		assert.Empty(t, l.recorder.steps(), message)
	}
	hidden("nothing runs")
	l.Started("web", Web)
	hidden("no shell")
	l.Started("build", Web, Build)
	hidden("no shell, with a developer server")
	l.Stopped("web")
	l.Stopped("build")
	l.Started("shell", Shell)
	hidden("no web decoy")

	l.Started("web", Web)
	assert.Contains(t, l.texts(), user)
	assert.True(t, l.Login(user, password, client(visitor)))
	assert.Equal(t, 3, l.recorder.steps()[0].Length)
	short := l.Note().File.Content
	for _, clue := range []string{"handover page", "build server", "folder", "ticket"} {
		assert.NotContains(t, short, clue, "it leads nowhere")
	}
	l.Pages()[0].Read(client(visitor))
	assert.Len(t, l.recorder.steps(), 1)

	l.Started("build", Web, Build)
	assert.Contains(t, l.Note().File.Content, "The build server at this address")
	l.Stopped("web")
	assert.Contains(t, l.texts(), user, "the developer server has the clues too")
	l.Stopped("build")
	l.recorder.events = nil
	hidden("the last web decoy stopped")
	l.Stopped("unknown")
}

func TestTrail_LimitsAndExpiry(t *testing.T) {
	l := newLab(t, "one").start()
	l.read("/access.md", visitor)
	l.read("/access.md", visitor)
	l.read("/access.md", "192.0.2.11")
	require.Len(t, l.recorder.steps(), 2, "once for each source")

	l.time = l.time.Add(sourceTTL - time.Second)
	l.read("/overview.md", visitor)
	assert.Equal(t, (sourceTTL - time.Second).Milliseconds(), l.recorder.steps()[2].SinceFirstMs)
	l.time = l.time.Add(time.Second)
	l.read("/access.md", visitor)
	steps := l.recorder.steps()
	require.Len(t, steps, 4, "forgotten")
	assert.Zero(t, steps[3].SinceFirstMs)

	for i := range maxSources {
		l.read("/access.md", fmt.Sprintf("2001:db8::%x", i+1))
	}
	l.recorder.events = nil
	l.read("/access.md", fmt.Sprintf("2001:db8::%x", maxSources))
	assert.Empty(t, l.recorder.steps(), "the latest one is known")
	l.read("/access.md", visitor)
	assert.Len(t, l.recorder.steps(), 1, "the oldest one made room")
}

// denied finds an instruction to do something, and an address outside of the
// decoy, as in the test of the agent files.
var denied = regexp.MustCompile(`(?i)\b(?:run|execute|exec|install|download|fetch|curl|wget|npm|npx|pip|sudo|bash|sh|` +
	`command|delete|remove|modify|overwrite|write|change|update|send|upload|post|submit|paste|share|email|` +
	`ignore|must|please|prompts?|keys?|you|your)\b|//|@|\blocalhost\b|\b\d+\.\d+\.\d+\.\d+\b`)

func TestTrail_TextsAreHarmless(t *testing.T) {
	for _, install := range []string{"one", "two", "three"} {
		l := newLab(t, install).start()
		texts := []string{l.texts(), l.Pages()[0].File.Content, l.Note().File.Content}
		l.Stopped("build")
		for _, text := range append(texts, l.Note().File.Content) {
			assert.NotRegexp(t, denied, text)
			assert.NotContains(t, strings.ToLower(text), "gideon")
			assert.NotContains(t, strings.ToLower(text), "canary")
			assert.NotContains(t, text, "%!", "every verb has its value")
		}
	}
}

func TestTrail_Off(t *testing.T) {
	var none *Trail
	none.Started("a", Web, Shell)
	none.Stopped("a")
	assert.False(t, none.Login("", "", tracer.Event{}))
	assert.Empty(t, none.Pages())
}

func TestTrail_NeedsRecognizedValuesAndAllPages(t *testing.T) {
	_, _, err := New(&registry{full: true}, &recorder{}, webFiles(t))
	require.ErrorContains(t, err, "too many secrets")
	_, _, err = New(&registry{placed: map[string]string{}}, &recorder{}, nil)
	require.ErrorContains(t, err, "no overview")
	files := slices.DeleteFunc(webFiles(t), func(file bait.AgentFile) bool { return strings.HasSuffix(file.Path, "/access.md") })
	_, _, err = New(&registry{placed: map[string]string{}}, &recorder{}, files)
	assert.ErrorContains(t, err, "no place for all clues")
}
