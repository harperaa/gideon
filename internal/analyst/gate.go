package analyst

import (
	"fmt"
	"slices"

	"github.com/harperaa/gideon/v3/internal/tracer"
)

// Values of AnalysisAutomation.Reasons for the reasoning gate of a decoy. The
// model cannot claim them.
const (
	reasonGatePassed = "reasoning_gate_passed"
	reasonGateLead   = "reasoning_gate_lead"
)

// gateConfidence is below that of prompt bait: a gifted person or a script that
// was written for the gate could also pass it.
const gateConfidence = 0.9

// gateProof is what a session showed at a reasoning gate.
type gateProof int

const (
	gateNone gateProof = iota
	gateLead
	gateStrong
)

// gateAutomation adds the proof of a reasoning gate to the result of the rules.
// Strong proof means llm_agent. A lead only adds its reason.
func gateAutomation(result *tracer.AnalysisAutomation, proof gateProof) {
	switch proof {
	case gateLead:
		result.Reasons = append(result.Reasons, reasonGateLead)
	case gateStrong:
		if !slices.Contains(result.Reasons, reasonPromptBaitEcho) {
			result.Driver, result.Confidence = tracer.DriverLLMAgent, gateConfidence
		}
		result.Reasons = append(result.Reasons, reasonGatePassed)
	}
}

// observeGate records a correct answer in the session that it belongs to, or in
// a new one. It is no interaction, because its request is one already.
func (t *tracker) observeGate(event tracer.Event) (evicted bool) {
	proof := gateNone
	switch event.Gate.Proof {
	case tracer.GateLead:
		proof = gateLead
	case tracer.GateStrong:
		proof = gateStrong
	default:
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	key := httpKey(event)
	s := t.active[key]
	if s == nil {
		if _, done := t.recent.Get(event.ID); done {
			return false
		}
		s, evicted = t.open(key, event, now.Add(t.idle))
		t.takeCanaries(s, event.SourceIp)
	}
	s.gate = max(s.gate, proof)
	s.update(event, now)
	s.expires = now.Add(t.idle)
	s.add(fmt.Sprintf("[solved a reasoning problem of the decoy action=%s proof=%s]", event.Gate.Action, event.Gate.Proof), t.maxBytes)
	return evicted
}
