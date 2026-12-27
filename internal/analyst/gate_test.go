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

// Strong proof shares the one exemption from the cooldown with prompt bait.
func TestAnalyst_CooldownOfStrongProof(t *testing.T) {
	config := testConfig()
	config.QueueSize = 20
	from := func(ip string, echo bool, gate gateProof) *session {
		s := testSession("GET /")
		s.sourceIP, s.promptBait, s.gate = ip, echo, gate
		return s
	}
	for name, tc := range map[string]struct {
		sessions []*session
		queued   int
	}{
		"lead waits":              {[]*session{from("192.0.2.1", false, gateNone), from("192.0.2.1", false, gateLead)}, 1},
		"strong does not":         {[]*session{from("192.0.2.1", false, gateNone), from("192.0.2.1", false, gateStrong)}, 2},
		"strong only once":        {[]*session{from("192.0.2.1", false, gateNone), from("192.0.2.1", false, gateStrong), from("192.0.2.1", false, gateStrong)}, 2},
		"strong after an echo":    {[]*session{from("192.0.2.1", false, gateNone), from("192.0.2.1", true, gateNone), from("192.0.2.1", false, gateStrong)}, 2},
		"echo after strong":       {[]*session{from("192.0.2.1", false, gateNone), from("192.0.2.1", false, gateStrong), from("192.0.2.1", true, gateNone)}, 2},
		"strong uses up both":     {[]*session{from("192.0.2.1", false, gateStrong), from("192.0.2.1", false, gateStrong)}, 1},
		"other source is as free": {[]*session{from("192.0.2.1", false, gateStrong), from("192.0.2.2", false, gateStrong)}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			a, _, _ := testAnalyst(t, config, validReply)
			for _, s := range tc.sessions {
				a.enqueue(s)
			}
			assert.Len(t, a.queue, tc.queued)
		})
	}
}

// The gate and prompt bait can both have something to say about a session.
func TestAnalyst_GateAndPromptBait(t *testing.T) {
	const ip = "192.0.2.10"
	hit := func(action string) tracer.Event {
		event := canaryUse("r1", "HTTP", ip)
		event.Canary.Type, event.Canary.Action = tracer.CanaryTypePromptBait, action
		return event
	}
	strong, lead := gateEvent("r2", ip, tracer.GateCorrect, tracer.GateStrong), gateEvent("r2", ip, tracer.GateCorrect, tracer.GateLead)
	for name, tc := range map[string]struct {
		action     string
		gate       tracer.Event
		driver     string
		confidence float64
		reasons    []string
	}{
		"echo and strong":  {tracer.CanaryEcho, strong, tracer.DriverLLMAgent, promptBaitConfidence, []string{reasonPromptBaitEcho, reasonGatePassed}},
		"echo and lead":    {tracer.CanaryEcho, lead, tracer.DriverLLMAgent, promptBaitConfidence, []string{reasonPromptBaitEcho, reasonGateLead}},
		"fetch and strong": {tracer.CanaryFetch, strong, tracer.DriverLLMAgent, gateConfidence, []string{reasonPromptBaitFetch, reasonGatePassed}},
		"fetch and lead":   {tracer.CanaryFetch, lead, tracer.DriverUnknown, 0, []string{reasonPromptBaitFetch, reasonGateLead}},
	} {
		t.Run(name, func(t *testing.T) {
			// Without a model, the canary comes before the session of the gate.
			got := analyzeGate(t, false, hit(tc.action), tc.gate)
			assert.Equal(t, &tracer.AnalysisAutomation{Driver: tc.driver, Confidence: tc.confidence, Reasons: tc.reasons, Heuristic: true}, got.Automation)
		})
	}
}

// An agent reads an agent file, repeats its bait and passes the gate. That is one
// session with both reasons, whatever the model says.
func TestAnalyst_AgentFileThenEchoAndGate(t *testing.T) {
	const ip = "192.0.2.10"
	page := httpRequest("r1", ip)
	page.HTTPMethod, page.RequestURI, page.Body, page.Handler = "GET", "/llms.txt", "", "agent-bait-llms"
	echo := canaryUse("r2", "HTTP", ip)
	echo.Canary.Type, echo.Canary.Action = tracer.CanaryTypePromptBait, tracer.CanaryEcho
	want := &tracer.AnalysisAutomation{
		Driver: tracer.DriverLLMAgent, Confidence: promptBaitConfidence, Reasons: []string{reasonPromptBaitEcho, reasonGatePassed}, Heuristic: true,
	}
	// Without a model, the analyst takes the echo and the steps of the gate, but no
	// ordinary HTTP requests.
	for withModel, interactions := range map[bool]int{true: 5, false: 0} {
		got := analyzeGate(t, withModel, page, echo, httpRequest("r2", ip),
			gateEvent("r3", ip, tracer.GateShown, ""), httpRequest("r3", ip),
			gateEvent("r4", ip, tracer.GateCorrect, tracer.GateLead), httpRequest("r4", ip),
			gateEvent("r5", ip, tracer.GateCorrect, tracer.GateStrong), httpRequest("r5", ip))
		assert.Equal(t, want, got.Automation, "with a model: %t", withModel)
		assert.Equal(t, interactions, got.Interactions, "with a model: %t", withModel)
	}
}

func toolChainEvent(id, ip, step, proof string) tracer.Event {
	event := gateEvent(id, ip, step, proof)
	event.Protocol, event.Gate.Action = "MCP", tracer.GateToolChain
	return event
}

func TestAnalyst_ToolChain(t *testing.T) {
	const ip = "192.0.2.10"
	want := &tracer.AnalysisAutomation{Driver: tracer.DriverLLMAgent, Confidence: gateConfidence, Reasons: []string{reasonToolChain}, Heuristic: true}
	events := []tracer.Event{
		toolChainEvent("r1", ip, tracer.GateShown, ""), toolChainEvent("r2", ip, tracer.GateCorrect, tracer.GateLead),
		toolChainEvent("r3", ip, tracer.GateCorrect, tracer.GateStrong), {ID: "r3", Protocol: "MCP", SourceIp: ip, Description: "web", Command: "x"},
		toolChainEvent("r4", ip, tracer.GateCorrect, tracer.GateLead),
	}
	for _, withModel := range []bool{true, false} {
		got := analyzeGate(t, withModel, events...)
		assert.Equal(t, want, got.Automation, "the model said human, and cannot change it: %t", withModel)
		assert.Zero(t, got.Interactions, "calls to MCP decoys are not analyzed")
	}
	assert.NotContains(t, modelReasons, reasonToolChain)

	// On a web service, it belongs to the session of the visitor.
	got := analyzeGate(t, true, append([]tracer.Event{httpRequest("r0", ip)}, events...)...)
	assert.Equal(t, want, got.Automation)
	assert.Equal(t, 1, got.Interactions)

	// It adds up with other proof, and prompt bait keeps its confidence.
	got = analyzeGate(t, false, append(events, gateEvent("r5", ip, tracer.GateCorrect, tracer.GateLead))...)
	assert.Equal(t, tracer.DriverLLMAgent, got.Automation.Driver)
	assert.Equal(t, []string{reasonGateLead, reasonToolChain}, got.Automation.Reasons)
	echo := canaryUse("r0", "HTTP", ip)
	echo.Canary.Type, echo.Canary.Action = tracer.CanaryTypePromptBait, tracer.CanaryEcho
	got = analyzeGate(t, false, append([]tracer.Event{echo}, events...)...)
	assert.Equal(t, &tracer.AnalysisAutomation{
		Driver: tracer.DriverLLMAgent, Confidence: promptBaitConfidence, Reasons: []string{reasonPromptBaitEcho, reasonToolChain}, Heuristic: true,
	}, got.Automation)
}

func TestTracker_ToolChainLead(t *testing.T) {
	tracker := testTracker(newClock(), 50)
	tracker.observe(toolChainEvent("r1", "192.0.2.10", tracer.GateCorrect, tracer.GateLead))
	tracker.observe(toolChainEvent("r2", "192.0.2.10", tracer.GateWrong, ""))
	assert.Empty(t, tracker.active, "a lead opens no session")
	tracker.observe(toolChainEvent("r3", "192.0.2.10", tracer.GateCorrect, tracer.GateStrong))
	s, found := tracker.find("r3")
	require.True(t, found)
	assert.True(t, s.toolChain)
	assert.Equal(t, gateNone, s.gate)
}

// Strong proof at a tool chain has the same exemption from the cooldown.
func TestAnalyst_CooldownOfToolChain(t *testing.T) {
	config := testConfig()
	config.QueueSize = 20
	a, _, _ := testAnalyst(t, config, validReply)
	for _, completed := range []bool{false, false, true, true} {
		s := testSession("GET /")
		s.sourceIP, s.toolChain = "192.0.2.1", completed
		a.enqueue(s)
	}
	assert.Len(t, a.queue, 2)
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
