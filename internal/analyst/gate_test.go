package analyst

import (
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const humanReply = `{"summary":"s","intent":"i","risk":"low","techniques":[],"iocs":[],"payloads":[],
	"automation":{"driver":"human","confidence":1,"reasons":["verbose_commands"]}}`

func gateEvent(id, ip, step, proof string) tracer.Event {
	return tracer.Event{
		ID: id, Protocol: "HTTP", Status: tracer.Stateless.String(), SourceIp: ip, Description: "web",
		Gate: &tracer.Gate{Step: step, Action: "script_text", Proof: proof},
	}
}

func TestGateAutomation(t *testing.T) {
	unknown := tracer.AnalysisAutomation{Driver: tracer.DriverUnknown, Heuristic: true}
	script := tracer.AnalysisAutomation{Driver: tracer.DriverScript, Confidence: 0.8, Reasons: []string{reasonRegularTiming}, Heuristic: true}
	bait := tracer.AnalysisAutomation{Driver: tracer.DriverLLMAgent, Confidence: promptBaitConfidence, Reasons: []string{reasonPromptBaitEcho}, Heuristic: true}
	for name, tc := range map[string]struct {
		before     tracer.AnalysisAutomation
		proof      gateProof
		driver     string
		confidence float64
		reasons    []string
	}{
		"none":        {script, gateNone, tracer.DriverScript, 0.8, []string{reasonRegularTiming}},
		"lead":        {unknown, gateLead, tracer.DriverUnknown, 0, []string{reasonGateLead}},
		"lead script": {script, gateLead, tracer.DriverScript, 0.8, []string{reasonRegularTiming, reasonGateLead}},
		"strong":      {unknown, gateStrong, tracer.DriverLLMAgent, gateConfidence, []string{reasonGatePassed}},
		"strong bait": {bait, gateStrong, tracer.DriverLLMAgent, promptBaitConfidence, []string{reasonPromptBaitEcho, reasonGatePassed}},
	} {
		t.Run(name, func(t *testing.T) {
			got := tc.before
			gateAutomation(&got, tc.proof)
			assert.Equal(t, tracer.AnalysisAutomation{Driver: tc.driver, Confidence: tc.confidence, Reasons: tc.reasons, Heuristic: true}, got)
		})
	}
	assert.NotContains(t, modelReasons, reasonGatePassed)
	assert.NotContains(t, modelReasons, reasonGateLead)
}

// analyzeGate closes a session with the given events and returns its analysis.
func analyzeGate(t *testing.T, withModel bool, events ...tracer.Event) *tracer.Analysis {
	t.Helper()
	config := testConfig()
	if !withModel {
		config.Provider = ProviderNone
	}
	a, _, _ := testAnalyst(t, config, humanReply)
	if !withModel {
		a.model = nil
	}
	c := newClock()
	a.sessions = testTracker(c, 50)
	for _, event := range events {
		a.Observe(event)
	}
	c.advance(2 * time.Minute)
	closed := a.sessions.sweep()
	require.Len(t, closed, 1)
	a.enqueue(closed[0])
	require.Len(t, a.queue, 1)
	return a.analyzeSession((<-a.queue).session).Analysis
}

func TestAnalyst_GateStrongProof(t *testing.T) {
	want := &tracer.AnalysisAutomation{Driver: tracer.DriverLLMAgent, Confidence: gateConfidence, Reasons: []string{reasonGatePassed}, Heuristic: true}
	events := []tracer.Event{
		gateEvent("r1", "192.0.2.10", tracer.GateShown, ""), httpRequest("r1", "192.0.2.10"),
		gateEvent("r2", "192.0.2.10", tracer.GateCorrect, tracer.GateLead), httpRequest("r2", "192.0.2.10"),
		gateEvent("r3", "192.0.2.10", tracer.GateCorrect, tracer.GateStrong), httpRequest("r3", "192.0.2.10"),
		gateEvent("r4", "192.0.2.10", tracer.GateCorrect, tracer.GateLead), httpRequest("r4", "192.0.2.10"),
	}
	got := analyzeGate(t, true, events...)
	assert.Equal(t, want, got.Automation, "the model said human, and cannot change it")
	assert.Equal(t, 4, got.Interactions, "a step is no request of its own")

	assert.Equal(t, want, analyzeGate(t, false, events...).Automation, "it needs no model")
}

func TestAnalyst_GateLead(t *testing.T) {
	event := gateEvent("r1", "192.0.2.10", tracer.GateCorrect, tracer.GateLead)
	got := analyzeGate(t, false, event)
	assert.Equal(t, tracer.DriverUnknown, got.Automation.Driver)
	assert.Equal(t, []string{reasonGateLead}, got.Automation.Reasons)

	got = analyzeGate(t, true, event, httpRequest("r1", "192.0.2.10"))
	assert.Equal(t, tracer.DriverHuman, got.Automation.Driver, "a lead decides nothing")
	assert.Contains(t, got.Automation.Reasons, reasonGateLead)
}

func TestTracker_GateSteps(t *testing.T) {
	tracker := testTracker(newClock(), 50)
	tracker.observe(gateEvent("r1", "192.0.2.10", tracer.GateShown, ""))
	tracker.observe(gateEvent("r2", "192.0.2.10", tracer.GateWrong, ""))
	assert.Empty(t, tracker.active, "only a correct answer says something about the client")

	tracker.observe(gateEvent("r3", "192.0.2.10", tracer.GateCorrect, tracer.GateStrong))
	tracker.observe(gateEvent("r4", "192.0.2.11", tracer.GateCorrect, tracer.GateLead))
	assert.Len(t, tracker.active, 2, "sources stay apart")
	s, found := tracker.find("r3")
	require.True(t, found)
	assert.Equal(t, gateStrong, s.gate)
	assert.Zero(t, s.interactions)
}
