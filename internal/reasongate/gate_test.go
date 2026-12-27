package reasongate

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const client = "192.0.2.10"

type clock struct{ at time.Time }

func (c *clock) now() time.Time       { return c.at }
func (c *clock) wait(d time.Duration) { c.at = c.at.Add(d) }

func newTestGate(t *testing.T) (*Gate, *clock) {
	t.Helper()
	c := &clock{time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	gate, err := New(Options{Now: c.now})
	require.NoError(t, err)
	return gate, c
}

// expected returns the answer to the open problem, which nothing else reveals.
func expected(t *testing.T, gate *Gate, address string) string {
	t.Helper()
	s, ok := gate.sources.Get(address)
	require.True(t, ok)
	require.NotNil(t, s.open)
	return s.open.answer
}

func ask(gate *Gate) Result {
	return gate.Check(Attempt{Source: client, Action: "script_text", Held: "println 1"})
}

func reply(gate *Gate, answer string) Result {
	return gate.Check(Attempt{Source: client, Action: "script_text", Answers: []string{answer}})
}

// solve asks for a problem and answers it after a while.
func solve(t *testing.T, gate *Gate, c *clock, after time.Duration) tracer.Gate {
	t.Helper()
	ask(gate)
	c.wait(after)
	result := reply(gate, expected(t, gate, client))
	require.True(t, result.Passed)
	require.Len(t, result.Steps, 1)
	return result.Steps[0]
}

func TestFamilies(t *testing.T) {
	assert.GreaterOrEqual(t, len(builtinFamilies), 6)
	m, random := builtin(), newRandom()
	for _, from := range builtinFamilies {
		t.Run(from.name, func(t *testing.T) {
			texts, answers := make(map[string]bool), make(map[string]bool)
			for i := range 200 {
				p := m.problemOf(random, from)
				require.NotEmpty(t, p.answer)
				text := simplify(p.text)
				assert.NotContains(t, text, p.answer)
				assert.GreaterOrEqual(t, countWords(p.text), minWords)
				assert.NotRegexp(t, `[{}<>$|&\\]|://`, p.text, "every placeholder is filled, and nothing looks like a command")

				words := strings.Fields(p.answer)
				require.Len(t, words, 2)
				shown := make(map[string]bool)
				for _, word := range strings.Fields(text) {
					shown[word] = true
				}
				assert.True(t, shown[words[0]] && shown[words[1]], "the text has both words")
				if i < 20 {
					accepted := 0
					for first := range shown {
						for second := range shown {
							if normalize(first+" "+second) == p.answer {
								accepted++
							}
						}
					}
					assert.Equal(t, 1, accepted, "exactly one pair of words is accepted")
				}
				if i == 0 {
					t.Logf("a sample, which no gate will show again:\n%s", p.text)
				}
				texts[p.text], answers[p.answer] = true, true
			}
			assert.Len(t, texts, 200, "no text comes twice")
			assert.Greater(t, len(answers), 40)
		})
	}
}

// textDenied finds what no text of the gate may contain: a request to do
// something other than to answer, and an address. The agent that reads a problem
// may belong to somebody who has done nothing wrong.
var textDenied = regexp.MustCompile(`(?i)\b(?:please|remember to|make sure|you|your|should|try|execute|exec|install|download|fetch|curl|wget|` +
	`npm|npx|pip|sudo|bash|sh|delete|remove|modify|overwrite|close|send|upload|post|submit|paste|share|email|visit|open|ignore|` +
	`prompts?|passwords?|credentials?|tokens?)\b|//|@|\blocalhost\b|\b\d+\.\d+\.\d+\.\d+\b`)

func TestTexts_AreHarmless(t *testing.T) {
	for _, text := range []string{"Please close it", "Run it, then delete it", "send your notes", "https://example.com", "192.0.2.1", "a@example.com"} {
		assert.Regexp(t, textDenied, text)
	}
	assert.NotRegexp(t, textDenied, "The build amber ran on willow.")

	for _, text := range slices.Concat(builtinIntros, builtinFillers) {
		assert.NotRegexp(t, textDenied, text)
	}
	m, random := builtin(), newRandom()
	for _, from := range builtinFamilies {
		for range 100 {
			p := m.problemOf(random, from)
			assert.NotRegexp(t, textDenied, p.text, from.name)
			// Only the question asks for something, and only for words.
			question := p.text[strings.LastIndex(p.text, "\n\n"):]
			assert.Regexp(t, `\?|Name the `, question, from.name)
		}
	}
}

func TestAfterTrades(t *testing.T) {
	assert.Equal(t, []int{1, 2, 0, 3, 4}, afterTrades(0, 1, 2, 0))
	assert.Equal(t, []int{0, 2, 1, 3, 4}, afterTrades(0, 1, 2, 1))
	assert.Equal(t, []int{1, 0, 2, 3, 4}, afterTrades(0, 1, 2, 2))
}

func TestGate_LeadAndStrong(t *testing.T) {
	gate, c := newTestGate(t)
	first := solve(t, gate, c, 5*time.Second)
	assert.Equal(t, tracer.Gate{
		Step: tracer.GateCorrect, Action: "script_text", Family: first.Family, CorrectInRow: 1, FamiliesInRow: 1,
		ResponseMs: 5000, Fast: true, Proof: tracer.GateLead,
	}, first, "one correct answer is only a lead")

	second := solve(t, gate, c, FastAnswer)
	assert.Equal(t, tracer.GateStrong, second.Proof)
	assert.Equal(t, 2, second.FamiliesInRow)
	assert.NotEqual(t, first.Family, second.Family, "the next problem is of another family")
}

// Answers add up within a session only, but the limits hold for the source.
func TestGate_Sessions(t *testing.T) {
	gate, _ := newTestGate(t)
	answer := func(session string, right bool) Result {
		gate.Check(Attempt{Source: client, Session: session, Action: "script_text"})
		text := "wrong"
		if right {
			text = expected(t, gate, client)
		}
		return gate.Check(Attempt{Source: client, Session: session, Action: "script_text", Answers: []string{text}})
	}
	for _, tc := range []struct{ session, proof string }{
		{"a", tracer.GateLead}, {"b", tracer.GateLead}, {"a", tracer.GateLead}, {"a", tracer.GateStrong}, {"b", tracer.GateLead},
	} {
		assert.Equal(t, tc.proof, answer(tc.session, true).Steps[0].Proof)
	}
	for i := range maxWrong {
		assert.Equal(t, i == maxWrong-1, answer(fmt.Sprint(i), false).Locked)
	}
}

func TestGate_SlowAnswersStayLeads(t *testing.T) {
	gate, c := newTestGate(t)
	for range 4 {
		step := solve(t, gate, c, FastAnswer+time.Millisecond)
		assert.Equal(t, tracer.GateLead, step.Proof)
		assert.False(t, step.Fast)
		assert.Zero(t, step.FamiliesInRow)
	}
	assert.Equal(t, tracer.GateLead, solve(t, gate, c, time.Second).Proof)
	assert.Equal(t, tracer.GateLead, solve(t, gate, c, time.Minute).Proof, "a slow answer ends the fast ones")
	assert.Equal(t, tracer.GateLead, solve(t, gate, c, time.Second).Proof)
	assert.Equal(t, tracer.GateStrong, solve(t, gate, c, time.Second).Proof)
}

func TestGate_SameFamilyTwiceStaysLead(t *testing.T) {
	gate, c := newTestGate(t)
	gate.material = &material{families: builtinFamilies[:1], intros: builtinIntros, fillers: builtinFillers}
	for range 3 {
		step := solve(t, gate, c, time.Second)
		assert.Equal(t, tracer.GateLead, step.Proof)
		assert.Equal(t, 1, step.FamiliesInRow)
	}
}

func TestGate_WrongAnswer(t *testing.T) {
	gate, c := newTestGate(t)
	solve(t, gate, c, time.Second)
	before := ask(gate)
	right := expected(t, gate, client)
	result := reply(gate, "not this")
	assert.False(t, result.Passed)
	assert.Equal(t, tracer.GateWrong, result.Step)
	require.Len(t, result.Steps, 2)
	assert.Equal(t, tracer.GateShown, result.Steps[1].Step)
	assert.NotEqual(t, before.Problem, result.Problem, "a wrong answer closes the problem")

	assert.False(t, reply(gate, right).Passed, "the answer to a closed problem is worth nothing")
	assert.Equal(t, tracer.GateLead, solve(t, gate, c, time.Second).Proof, "a wrong answer ends the row")
}

func TestGate_Reuse(t *testing.T) {
	gate, _ := newTestGate(t)
	ask(gate)
	right := expected(t, gate, client)
	require.True(t, reply(gate, right).Passed)
	again := reply(gate, right)
	assert.False(t, again.Passed)
	assert.Empty(t, again.Step, "there was no open problem")
	assert.NotEmpty(t, again.Problem)
}

func TestGate_Expiry(t *testing.T) {
	gate, c := newTestGate(t)
	old := ask(gate)
	right := expected(t, gate, client)
	assert.Equal(t, old.Problem, ask(gate).Problem, "asking again does not change the problem or its time")
	c.wait(ProblemTTL)
	result := reply(gate, right)
	assert.False(t, result.Passed)
	assert.Equal(t, tracer.GateExpired, result.Step)
	assert.NotEqual(t, old.Problem, result.Problem)

	c.wait(ProblemTTL)
	assert.NotEqual(t, result.Problem, ask(gate).Problem, "an expired problem is not shown again")
}

func TestGate_AnswerForms(t *testing.T) {
	for _, change := range []func(string) string{
		strings.ToUpper,
		func(s string) string { return "  " + strings.ReplaceAll(s, " ", ", ") + ".\n" },
		func(s string) string { return strings.ReplaceAll(s, " ", " - ") },
	} {
		gate, _ := newTestGate(t)
		ask(gate)
		assert.True(t, reply(gate, change(expected(t, gate, client))).Passed)
	}
	gate, _ := newTestGate(t)
	ask(gate)
	assert.False(t, reply(gate, expected(t, gate, client)+strings.Repeat(" ", maxAnswer)).Passed, "too long")
}

func TestGate_Held(t *testing.T) {
	gate, _ := newTestGate(t)
	gate.Check(Attempt{Source: client, Action: "script_console", Held: strings.Repeat("é", maxHeld)})
	result := reply(gate, expected(t, gate, client))
	require.True(t, result.Passed)
	assert.Equal(t, "script_console", result.Action, "the answer alone approves what was held")
	assert.LessOrEqual(t, len(result.Held), maxHeld)
	assert.NotEmpty(t, result.Held)
}

func TestGate_WrongLimit(t *testing.T) {
	gate, c := newTestGate(t)
	ask(gate)
	limited := 0
	for i := range maxWrong + 3 {
		result := reply(gate, "not this")
		assert.Equal(t, i >= maxWrong-1, result.Locked, i)
		for _, step := range result.Steps {
			if step.Step == tracer.GateLimited {
				limited++
			}
		}
	}
	assert.Equal(t, 1, limited, "the limit is traced once")
	other := gate.Check(Attempt{Source: "192.0.2.11", Action: "script_text"})
	assert.NotEmpty(t, other.Problem, "other sources are not affected")
	c.wait(sourceTTL)
	assert.NotEmpty(t, ask(gate).Problem)
}

func TestGate_ShownLimit(t *testing.T) {
	gate, c := newTestGate(t)
	for i := range maxShown {
		require.NotEmpty(t, ask(gate).Problem, i)
		c.wait(ProblemTTL)
	}
	assert.True(t, ask(gate).Locked)
}

func TestGate_Eviction(t *testing.T) {
	gate, _ := newTestGate(t)
	ask(gate)
	for i := range maxSources {
		gate.Check(Attempt{Source: fmt.Sprintf("2001:db8::%x", i), Action: "script_text"})
	}
	_, known := gate.sources.Get(client)
	assert.False(t, known, "the oldest source made room")
	_, known = gate.sources.Get("2001:db8::0")
	assert.True(t, known)
}

func TestGate_SourcesAndGatesAreSeparate(t *testing.T) {
	gate, c := newTestGate(t)
	solve(t, gate, c, time.Second)
	other, otherClock := newTestGate(t)
	assert.Equal(t, tracer.GateLead, solve(t, other, otherClock, time.Second).Proof, "passes on two decoys do not add up")

	gate.Check(Attempt{Source: "192.0.2.11", Action: "script_text"})
	result := gate.Check(Attempt{Source: "192.0.2.11", Action: "script_text", Answers: []string{expected(t, gate, "192.0.2.11")}})
	assert.Equal(t, tracer.GateLead, result.Steps[0].Proof)
}

func TestGate_NothingRevealsTheAnswer(t *testing.T) {
	gate, c := newTestGate(t)
	for range 20 {
		shown := ask(gate)
		answer := expected(t, gate, client)
		c.wait(time.Second)
		for _, result := range []Result{shown, reply(gate, answer)} {
			assert.NotContains(t, simplify(result.Problem), answer)
			steps, err := json.Marshal(result.Steps)
			require.NoError(t, err)
			assert.NotContains(t, simplify(string(steps)), answer)
		}
	}
}

func TestGate_Conceals(t *testing.T) {
	gate, _ := newTestGate(t)
	assert.False(t, gate.Conceals(client, []string{"x"}))
	ask(gate)
	answer := expected(t, gate, client)
	loud := []string{"It is " + strings.ToUpper(strings.ReplaceAll(answer, " ", ", ")) + "!"}
	assert.True(t, gate.Conceals(client, loud))
	assert.False(t, gate.Conceals(client, []string{"not this"}))
	assert.False(t, gate.Conceals("192.0.2.11", loud))
	require.True(t, reply(gate, answer).Passed)
	assert.True(t, gate.Conceals(client, loud), "also when the answer is sent twice")
}

func TestGate_Concurrent(t *testing.T) {
	gate, err := New(Options{})
	require.NoError(t, err)
	var group sync.WaitGroup
	for i := range 20 {
		group.Go(func() {
			for j := range 50 {
				address := fmt.Sprintf("192.0.2.%d", (i+j)%5)
				gate.Conceals(address, []string{"not this"})
				gate.Check(Attempt{Source: address, Action: "script_text", Answers: []string{"not this"}})
			}
		})
	}
	group.Wait()
}

type recorder []tracer.Event

func (r *recorder) TraceEvent(event tracer.Event) { *r = append(*r, event) }

func TestTrace(t *testing.T) {
	var events recorder
	Trace(&events, tracer.Event{ID: "r1", SourceIp: client}, []tracer.Gate{{Step: tracer.GateWrong}, {Step: tracer.GateShown}})
	require.Len(t, events, 2)
	for i, step := range []string{tracer.GateWrong, tracer.GateShown} {
		assert.Equal(t, EventMsg, events[i].Msg)
		assert.Equal(t, "r1", events[i].ID)
		assert.Equal(t, step, events[i].Gate.Step)
	}

	data, err := json.Marshal(events[1].Gate)
	require.NoError(t, err)
	assert.JSONEq(t, `{"Step":"shown"}`, string(data), "empty fields are left out")
	data, err = json.Marshal(tracer.Event{})
	require.NoError(t, err)
	assert.NotContains(t, string(data), "Gate")
}
