package analyst

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
)

// minCorrectedBytes is the length from which a changed command counts as a
// correction. Very short commands often differ in one character by chance.
const minCorrectedBytes = 4

// issued is one command of an interactive session.
type issued struct {
	text string // what the session keeps of it, "" when it was full
	// received is when the command was complete, answered when the decoy had
	// replied. They are equal when the protocol does not tell.
	received, answered time.Time
	keystrokes         bool // the client sent it key by key
	backspaces         int
	failed             bool // the decoy replied with an error
}

func newIssued(event tracer.Event, text string, now time.Time) issued {
	command := issued{text: text, answered: event.TracedAt, failed: failedReply(event.CommandOutput)}
	if command.answered.IsZero() {
		command.answered = now
	}
	command.received = event.ReceivedAt
	if command.received.IsZero() || command.received.After(command.answered) {
		command.received = command.answered
	}
	if event.Keystrokes != nil {
		command.keystrokes, command.backspaces = true, event.Keystrokes.Backspaces
	}
	return command
}

// inOrder returns the commands as the client sent them. Several workers handle
// events at once, so they can arrive in another order.
func inOrder(commands []issued) []issued {
	return slices.SortedStableFunc(slices.Values(commands), func(a, b issued) int {
		return cmp.Or(a.answered.Compare(b.answered), a.received.Compare(b.received))
	})
}

// gapsOf returns the pauses between commands in order.
func gapsOf(commands []issued) []time.Duration {
	var gaps []time.Duration
	for i := 1; i < len(commands); i++ {
		gaps = append(gaps, max(commands[i].received.Sub(commands[i-1].answered), 0))
	}
	return gaps
}

// timingOf returns nil when there are no commands. It depends on nothing but
// the commands.
func timingOf(commands []issued) *tracer.SessionTiming {
	if len(commands) == 0 {
		return nil
	}
	commands = inOrder(commands)
	timing := &tracer.SessionTiming{Commands: len(commands)}
	for i, command := range commands {
		timing.InputTraces = timing.InputTraces || command.keystrokes
		timing.Backspaces += command.backspaces
		if i > 0 && corrects(commands[i-1].text, command.text) {
			timing.Corrections++
		}
	}
	gaps := gapsOf(commands)
	if len(gaps) == 0 {
		return timing
	}
	slices.Sort(gaps)
	n := len(gaps)
	timing.GapMinMs = gaps[0].Milliseconds()
	timing.GapMaxMs = gaps[n-1].Milliseconds()
	timing.GapMedianMs = ((gaps[(n-1)/2] + gaps[n/2]) / 2).Milliseconds()
	timing.GapP90Ms = gaps[(9*n+9)/10-1].Milliseconds() // nearest rank
	timing.GapStdDevMs = stdDev(gaps).Milliseconds()
	return timing
}

// stdDev returns the population standard deviation.
func stdDev(gaps []time.Duration) time.Duration {
	var mean, variance float64
	for _, gap := range gaps {
		mean += float64(gap) / float64(len(gaps))
	}
	for _, gap := range gaps {
		variance += (float64(gap) - mean) * (float64(gap) - mean) / float64(len(gaps))
	}
	return time.Duration(math.Round(math.Sqrt(variance)))
}

// corrects reports whether next is previous with one typo changed: a character
// added, removed or replaced, or two neighbors swapped. Digits do not count,
// because scripts count with them.
func corrects(previous, next string) bool {
	a, b := []rune(previous), []rune(next)
	if min(len(previous), len(next)) < minCorrectedBytes || previous == next {
		return false
	}
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a, b = a[1:], b[1:]
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	for _, r := range slices.Concat(a, b) {
		if r >= '0' && r <= '9' {
			return false
		}
	}
	swapped := len(a) == 2 && len(b) == 2 && a[0] == b[1] && a[1] == b[0]
	return swapped || len(a) <= 1 && len(b) <= 1
}
