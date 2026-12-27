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
	// reasonToolChain is for strong proof at the tool chain of an MCP decoy. One
	// completed chain is only an event.
	reasonToolChain = "tool_chain_completed"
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

// toolChainAutomation adds strong proof at a tool chain to the result of the
// rules, which means llm_agent.
func toolChainAutomation(result *tracer.AnalysisAutomation, completed bool) {
	if !completed {
		return
	}
	if !slices.Contains(result.Reasons, reasonPromptBaitEcho) {
		result.Driver, result.Confidence = tracer.DriverLLMAgent, gateConfidence
	}
	result.Reasons = append(result.Reasons, reasonToolChain)
}

// provenAgent reports whether the session has strong proof of a language model,
// which the model of the analyst cannot change.
func (s *session) provenAgent() bool { return s.gate == gateStrong || s.toolChain }

// observeGate records a correct answer in the session that it belongs to, or in
// a new one. It is no interaction, because its request is one already.
//
// Calls to MCP decoys belong to no session, so only strong proof at a tool chain
// gets here. Such a session is one of the web decoy with the same description, if
// there is one.
func (t *tracker) observeGate(event tracer.Event) (evicted bool) {
	toolChain := event.Gate.Action == tracer.GateToolChain
	proof := gateNone
	switch event.Gate.Proof {
	case tracer.GateLead:
		if toolChain {
			return false
		}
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
	if toolChain {
		s.toolChain = true
	} else {
		s.gate = max(s.gate, proof)
	}
	s.update(event, now)
	s.expires = now.Add(t.idle)
	s.add(fmt.Sprintf("[solved a reasoning problem of the decoy action=%s proof=%s]", event.Gate.Action, event.Gate.Proof), t.maxBytes)
	return evicted
}
