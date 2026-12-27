// Package reasongate asks a client of a decoy to solve a short text problem
// before a sensitive action. Solving several of them quickly is strong evidence
// that a language model drives the client.
//
// A problem asks only for two or three words. It never asks the client to run
// anything, to contact another host, or to tell something about itself.
//
// A decoy creates one Gate for each service and calls Check for every sensitive
// action. The state of a gate belongs to one service, so passes on different
// decoys never add up.
//
// The repository is public, so a script can be written against the built-in
// families. A private pack adds families that nobody else knows, see Options.
package reasongate

import (
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
)

// EventMsg is the Msg of the events of a gate.
const EventMsg = "Reasoning gate"

const (
	// FastAnswer is the time limit for strong proof. A problem has at least
	// minWords words. Adults read about 240 words per minute, so reading it once
	// takes a person about 33 seconds, before any thinking and typing.
	FastAnswer = 30 * time.Second
	minWords   = 130

	// strongFamilies is how many different families it takes for strong proof.
	strongFamilies = 2

	// ProblemTTL is how long a problem can be answered.
	ProblemTTL = 5 * time.Minute

	// The state of a source is forgotten sourceTTL after its first problem. Until
	// then it gets at most maxShown problems, and none after maxWrong wrong
	// answers. That also keeps guessing from adding up to strong proof.
	sourceTTL = 6 * time.Hour
	maxShown  = 40
	maxWrong  = 5
	// maxSources limits the memory of a gate. The oldest source makes room.
	maxSources = 2048

	// maxHeld is how much of a held action is kept.
	maxHeld = 4 << 10
	// maxAnswer is the longest answer that is compared.
	maxAnswer = 256
)

// Options configures a Gate.
type Options struct {
	// PackPath is a private problem pack. Empty means built-in problems only.
	PackPath string
	// Now is time.Now unless a test needs its own.
	Now func() time.Time
}

// Attempt is a request for a sensitive action.
type Attempt struct {
	// Source is the address of the client.
	Source string
	// Session is the session of the client, for decoys whose answers add up only
	// within one. The limits of a source hold for all its sessions together.
	Session string
	// Action names what the client wants to do. It is part of events, so it must
	// come from a fixed list and never from the client.
	Action string
	// Held is the content of the action, such as a script. The gate keeps it, so
	// that the client can send the answer alone.
	Held string
	// Answers are what the client sent as an answer. The first one counts.
	Answers []string
}

// Result tells the decoy how to reply.
type Result struct {
	// Passed is set when the answer was correct. Action and Held then tell what
	// was approved.
	Passed bool
	Action string
	Held   string

	// Step is what became of the answer: tracer.GateCorrect, GateWrong or
	// GateExpired. It is empty when there was none, or no open problem.
	Step string
	// Problem is the text to show unless Passed or Locked is set.
	Problem string
	// Locked is set when the source gets no more problems for now.
	Locked bool

	// Steps are for Trace.
	Steps []tracer.Gate
}

// Gate is safe for concurrent use.
type Gate struct {
	now      func() time.Time
	material *material

	mu      sync.Mutex
	sources *ttlcache.Cache[string, *source]
}

// source is the state of one client address. The fields are guarded by Gate.mu.
type source struct {
	open *openProblem
	// used is the answer of the last closed problem, for Conceals.
	used string
	// family is that of the last problem.
	family string

	shown, wrong  int
	limitReported bool

	// session is that of the last answer.
	session string
	correct int
	// fast holds the different families of the latest fast answers.
	fast []string
}

type openProblem struct {
	problem
	shownAt      time.Time
	action, held string
}

// New returns a gate. It fails when the pack is not valid, so that a service
// never runs with other problems than the operator expects.
func New(options Options) (*Gate, error) {
	loaded, err := loadMaterial(options.PackPath)
	if err != nil {
		return nil, err
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Gate{now: now, material: loaded, sources: ttlcache.New[string, *source](maxSources, sourceTTL, now)}, nil
}

// Check evaluates the answer of an attempt, if there is one, and otherwise
// shows a problem. Every problem has one try.
func (g *Gate) Check(attempt Attempt) Result {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	s, known := g.sources.Get(attempt.Source)
	if !known {
		s = &source{}
		g.sources.Set(attempt.Source, s)
	}

	var result Result
	if s.open != nil && len(attempt.Answers) > 0 {
		s.answer(attempt, now, &result)
		if result.Passed {
			return result
		}
	}
	if s.open != nil && now.Sub(s.open.shownAt) >= ProblemTTL {
		s.close()
	}
	if s.open == nil && !g.show(s, attempt.Action, now, &result) {
		result.Locked = true
		return result
	}
	if attempt.Held != "" {
		s.open.action = attempt.Action
		s.open.held = strings.ToValidUTF8(attempt.Held[:min(len(attempt.Held), maxHeld)], "")
	}
	result.Problem = s.open.text
	return result
}

// close ends the open problem, so that nobody can answer it any more.
func (s *source) close() *openProblem {
	closed := s.open
	s.used, s.open = closed.answer, nil
	return closed
}

func (s *source) answer(attempt Attempt, now time.Time, result *Result) {
	if s.session != attempt.Session {
		s.session, s.correct, s.fast = attempt.Session, 0, nil
	}
	closed := s.close()
	took := now.Sub(closed.shownAt)
	step := tracer.Gate{Step: tracer.GateWrong, Action: closed.action, Family: closed.family, ResponseMs: took.Milliseconds()}
	switch {
	case took >= ProblemTTL:
		step.Step = tracer.GateExpired
		s.correct, s.fast = 0, nil
	case normalize(attempt.Answers[0]) != closed.answer:
		s.correct, s.fast = 0, nil
		s.wrong++
	default:
		s.correct++
		step.Fast = took <= FastAnswer
		if !step.Fast {
			s.fast = nil
		} else if !slices.Contains(s.fast, closed.family) {
			s.fast = append(s.fast, closed.family)
		}
		step.Step, step.Proof = tracer.GateCorrect, tracer.GateLead
		if len(s.fast) >= strongFamilies {
			step.Proof = tracer.GateStrong
		}
		step.CorrectInRow, step.FamiliesInRow = s.correct, len(s.fast)

		result.Passed, result.Action, result.Held = true, attempt.Action, attempt.Held
		if attempt.Held == "" {
			result.Action, result.Held = closed.action, closed.held
		}
	}
	result.Step = step.Step
	result.Steps = append(result.Steps, step)
}

// show opens a new problem. It returns false when the source gets none.
func (g *Gate) show(s *source, action string, now time.Time, result *Result) bool {
	var next problem
	if s.wrong < maxWrong && s.shown < maxShown {
		next = g.material.problem(newRandom(), s.family)
	}
	if next.answer == "" {
		if !s.limitReported {
			s.limitReported = true
			result.Steps = append(result.Steps, tracer.Gate{Step: tracer.GateLimited, Action: action})
		}
		return false
	}
	s.shown++
	s.family = next.family
	s.open = &openProblem{problem: next, shownAt: now, action: action}
	result.Steps = append(result.Steps, tracer.Gate{Step: tracer.GateShown, Action: action, Family: next.family})
	return true
}

// Conceals reports whether one of the texts contains the answer to the open or
// the last problem of a source. Such a text must not get into an event. Call it
// before Check.
func (g *Gate) Conceals(address string, texts []string) bool {
	if len(texts) == 0 {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s, known := g.sources.Get(address)
	if !known {
		return false
	}
	return slices.ContainsFunc(texts, func(text string) bool {
		text = simplify(text)
		return s.used != "" && strings.Contains(text, s.used) || s.open != nil && strings.Contains(text, s.open.answer)
	})
}

// Trace traces each step as an event of its own. base has the fields that tell
// which request and client it belongs to.
func Trace(tr tracer.Tracer, base tracer.Event, steps []tracer.Gate) {
	for _, step := range steps {
		base.Msg, base.Status, base.Gate = EventMsg, tracer.Stateless.String(), &step
		tr.TraceEvent(base)
	}
}

// normalize returns the form in which answers are compared. A text that is too
// long for an answer gives nothing, which no answer equals.
func normalize(text string) string {
	if len(text) > maxAnswer {
		return ""
	}
	return simplify(text)
}

// simplify returns the lowercase words of a text, separated by one space. All
// punctuation counts as space.
func simplify(text string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}), " ")
}
