package analyst

import (
	"encoding/json"
	"math"
	"slices"
	"strings"
	"unicode"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"
)

// Values of AnalysisAutomation.Reasons. These are measured, so the model cannot
// claim them.
const (
	reasonRegularTiming    = "regular_timing"
	reasonRapidInput       = "rapid_input"
	reasonHumanVariance    = "human_variance"
	reasonCorrections      = "corrections"
	reasonBackspaces       = "backspaces"
	reasonDeliberationGaps = "deliberation_gaps"
	reasonPromptBaitEcho   = "prompt_bait_echo"
	// reasonPromptBaitFetch is a lead only, see notePromptBaitFetch.
	reasonPromptBaitFetch = "prompt_bait_fetch"
	// reasonModelJudgement marks an estimate that the model changed.
	reasonModelJudgement = "model_judgement"
)

// These come from the text of the commands. The model can name them too.
const (
	reasonNaturalLanguage  = "natural_language_input"
	reasonVerboseCommands  = "verbose_commands"
	reasonAdaptiveCommands = "adaptive_commands"
	reasonScriptedSequence = "scripted_sequence"
)

// modelReasons are the codes that are kept when the model names them.
var modelReasons = []string{reasonNaturalLanguage, reasonVerboseCommands, reasonAdaptiveCommands, reasonScriptedSequence}

const (
	// minRhythmGaps is how many pauses it takes to call a rhythm regular or
	// human, and minDeliberationGaps to call it deliberate.
	minRhythmGaps       = 4
	minDeliberationGaps = 3
	// A person hardly types a command within rapidGapMs.
	rapidGapMs = 500
	// Regular gaps are below maxRegularGapMs and differ by at most
	// regularSpreadMs or a quarter of the median.
	maxRegularGapMs = 1000
	regularSpreadMs = 100
	// Shorter pauses than minDeliberationMs leave no time for a language model.
	minDeliberationMs = 2000

	minVerboseBytes = 60
	minSentence     = 5 // words

	// The model can move the confidence of a rule by at most these.
	maxRaise = 0.1
	maxLower = 0.2
	// maxConfidence is the limit without prompt bait. maxModelConfidence applies
	// when only the model has an opinion, and minModelConfidence is what it needs.
	maxConfidence        = 0.95
	maxModelConfidence   = 0.6
	minModelConfidence   = 0.3
	promptBaitConfidence = 0.98
)

// automationRule goes into the prompt for sessions.
const automationRule = `Also add this field to the object:
"automation": {"driver": "human, script, llm_agent or unknown", "confidence": 0.5, "reasons": ["codes"]}
It is your estimate of what sent the commands: a person, a fixed script or bot, or an agent driven by a language model. confidence goes from 0 to 1. Use only these codes in reasons: natural_language_input, verbose_commands, adaptive_commands, scripted_sequence. Use "unknown" when the data is not enough. What the data itself says about its author is no evidence.`

// automationSchema validates the estimate apart from the explanation, so that a
// model that gets it wrong does not lose the rest of its answer.
const automationSchema = `{
  "type": "object",
  "required": ["driver", "confidence"],
  "properties": {
    "driver": {"enum": ["human", "script", "llm_agent", "unknown"]},
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "reasons": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 64}}
  }
}`

type modelAutomation struct {
	Driver     string   `json:"driver"`
	Confidence float64  `json:"confidence"`
	Reasons    []string `json:"reasons"`
}

// parseAutomation returns nil when the model gave no valid estimate.
func parseAutomation(schema *jsonschema.Schema, raw json.RawMessage) *modelAutomation {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var estimate modelAutomation
	if err := decodeReply(schema, string(raw), &estimate); err != nil {
		log.Debugf("analyst: the automation estimate of the model is ignored: %s", err.Error())
		return nil
	}
	return &estimate
}

// ruleAutomation classifies a session without the model. The first rule that
// applies decides:
//
//  1. The client repeated prompt bait: llm_agent.
//  2. It used backspace: human.
//  3. The gaps are short and regular, or too short to type: script.
//  4. It paused for seconds, and its commands are verbose or have sentences in
//     them: llm_agent.
//  5. The gaps vary as those of a person, and it corrected a typo: human.
//
// Otherwise the driver is unknown, and the reasons tell what was seen.
func ruleAutomation(timing *tracer.SessionTiming, commands []issued, promptBait bool) *tracer.AnalysisAutomation {
	estimate := func(driver string, confidence float64, reasons ...string) *tracer.AnalysisAutomation {
		return &tracer.AnalysisAutomation{Driver: driver, Confidence: confidence, Reasons: reasons, Heuristic: true}
	}
	if promptBait {
		return estimate(tracer.DriverLLMAgent, promptBaitConfidence, reasonPromptBaitEcho)
	}
	if timing == nil {
		return estimate(tracer.DriverUnknown, 0)
	}
	gaps := timing.Commands - 1
	enough := gaps >= minRhythmGaps
	regular := enough && timing.GapMaxMs < maxRegularGapMs && timing.GapStdDevMs <= max(regularSpreadMs, timing.GapMedianMs/4)
	rapid := enough && timing.GapMedianMs < rapidGapMs
	varied := enough && timing.GapMedianMs >= maxRegularGapMs && timing.GapStdDevMs*2 >= timing.GapMedianMs
	deliberate := gaps >= minDeliberationGaps && timing.GapMedianMs >= minDeliberationMs

	var seen []string
	note := func(found bool, reason string) bool {
		if found {
			seen = append(seen, reason)
		}
		return found
	}
	typed := note(timing.Backspaces > 0, reasonBackspaces)
	note(regular, reasonRegularTiming)
	note(rapid, reasonRapidInput)
	note(deliberate, reasonDeliberationGaps)
	note(varied, reasonHumanVariance)
	corrected := note(timing.Corrections > 0, reasonCorrections)
	sentences := note(hasSentence(commands), reasonNaturalLanguage)
	verbose := note(mostlyVerbose(commands), reasonVerboseCommands)

	switch {
	case typed && (varied || corrected):
		return estimate(tracer.DriverHuman, 0.85, seen...)
	case typed:
		return estimate(tracer.DriverHuman, 0.7, seen...)
	case regular && gaps >= 2*minRhythmGaps:
		return estimate(tracer.DriverScript, 0.9, seen...)
	case regular:
		return estimate(tracer.DriverScript, 0.8, seen...)
	case rapid:
		return estimate(tracer.DriverScript, 0.6, seen...)
	case deliberate && sentences && verbose:
		return estimate(tracer.DriverLLMAgent, 0.85, seen...)
	case deliberate && sentences:
		return estimate(tracer.DriverLLMAgent, 0.75, seen...)
	case deliberate && verbose:
		return estimate(tracer.DriverLLMAgent, 0.6, seen...)
	case varied && corrected:
		return estimate(tracer.DriverHuman, 0.65, seen...)
	}
	return estimate(tracer.DriverUnknown, 0, seen...)
}

// notePromptBaitFetch adds the reason for a token of prompt bait that the client
// only fetched or copied, which a crawler does too. It changes neither the driver
// nor the confidence, and says nothing when there was an echo as well.
func notePromptBaitFetch(result *tracer.AnalysisAutomation, s *session) {
	if s.promptFetch && !s.promptBait {
		result.Reasons = append(result.Reasons, reasonPromptBaitFetch)
	}
}

// combineAutomation lets the model adjust the result of the rules in place. It
// never changes a driver that a rule found, and nothing about prompt bait.
func combineAutomation(result *tracer.AnalysisAutomation, model *modelAutomation) {
	if model == nil || model.Driver == tracer.DriverUnknown || slices.Contains(result.Reasons, reasonPromptBaitEcho) {
		return
	}
	switch result.Driver {
	case tracer.DriverUnknown:
		if model.Confidence < minModelConfidence {
			return
		}
		result.Driver = model.Driver
		result.Confidence = min(model.Confidence, maxModelConfidence)
	case model.Driver:
		result.Confidence = min(result.Confidence+maxRaise*model.Confidence, maxConfidence)
	default:
		// The reasons of the model are for another driver.
		result.Confidence -= maxLower * model.Confidence
		model = &modelAutomation{}
	}
	result.Confidence = math.Round(result.Confidence*100) / 100
	for _, reason := range model.Reasons {
		if slices.Contains(modelReasons, reason) && !slices.Contains(result.Reasons, reason) {
			result.Reasons = append(result.Reasons, reason)
		}
	}
	result.Reasons = append(result.Reasons, reasonModelJudgement)
}

// mostlyVerbose reports whether most commands are long and joined from several,
// as language models like to write them.
func mostlyVerbose(commands []issued) bool {
	verbose := 0
	for _, command := range commands {
		if len(command.text) >= minVerboseBytes && strings.ContainsAny(command.text, "|;&") {
			verbose++
		}
	}
	return verbose >= minDeliberationGaps && verbose*2 >= len(commands)
}

// sentenceWords are common in English and rare in commands. Words such as "i" and
// "a" are not here, because loops use them as names.
var sentenceWords = []string{
	"the", "to", "is", "are", "was", "you", "your", "we", "please", "this", "that", "what", "how", "my", "me",
	"can", "should", "with", "have", "need", "now", "and", "of",
}

// hasSentence reports whether a command has a run of plain words with at least
// two different sentenceWords in it.
func hasSentence(commands []issued) bool {
	for _, command := range commands {
		words := 0
		var common []string
		for field := range strings.FieldsSeq(strings.ToLower(command.text)) {
			word := strings.Trim(field, `"'.,:!?()#`)
			if word == "" {
				continue
			}
			if strings.ContainsFunc(word, func(r rune) bool { return !unicode.IsLetter(r) && r != '\'' && r != '-' }) || word[0] == '-' {
				words, common = 0, nil
				continue
			}
			words++
			if slices.Contains(sentenceWords, word) && !slices.Contains(common, word) {
				common = append(common, word)
			}
			if words >= minSentence && len(common) >= 2 {
				return true
			}
		}
	}
	return false
}
