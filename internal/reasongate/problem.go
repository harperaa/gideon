package reasongate

import (
	"crypto/rand"
	"encoding/binary"
	mathrand "math/rand/v2"
	"slices"
	"strings"
)

// maxTries is how often a problem is made again when it does not qualify.
const maxTries = 20

// problem is ready to be shown.
type problem struct {
	family string
	text   string
	// answer is normalized. It is only for comparisons in this package: it must
	// never get into a text, an event, a log or an error.
	answer string
}

// draft is what a family makes. The notes can be shown in any order.
type draft struct {
	notes    []string
	question string
	// answer has words of the notes, separated by one space.
	answer string
}

type family struct {
	name string
	make func(*mathrand.Rand) draft
}

// material is what problems are made of. It does not change.
type material struct {
	families []family
	intros   []string
	// fillers are notes that have nothing to do with the question.
	fillers []string
}

// systemRandom takes every number from crypto/rand.
type systemRandom struct{}

func (systemRandom) Uint64() uint64 {
	var data [8]byte
	rand.Read(data[:]) // never fails: it ends the process instead
	return binary.LittleEndian.Uint64(data[:])
}

func newRandom() *mathrand.Rand { return mathrand.New(systemRandom{}) }

// problem returns a new problem of another family than previous. The answer is
// empty when none qualifies.
func (m *material) problem(random *mathrand.Rand, previous string) problem {
	candidates := slices.DeleteFunc(slices.Clone(m.families), func(f family) bool { return f.name == previous })
	if len(candidates) == 0 {
		candidates = m.families
	}
	return m.problemOf(random, pick(random, candidates))
}

// problemOf returns a problem without an answer when the family makes none
// whose text does not already contain the answer.
func (m *material) problemOf(random *mathrand.Rand, from family) problem {
	for range maxTries {
		made := from.make(random)
		text, answer := m.render(random, made), simplify(made.answer)
		if answer != "" && !strings.Contains(simplify(text), answer) {
			return problem{family: from.name, text: text, answer: answer}
		}
	}
	return problem{family: from.name}
}

// render mixes the notes with fillers until the text is long enough.
func (m *material) render(random *mathrand.Rand, made draft) string {
	intro := pick(random, m.intros)
	notes := slices.Clone(made.notes)
	words := countWords(intro) + countWords(made.question)
	for _, note := range notes {
		words += countWords(note)
	}
	for i, index := range random.Perm(len(m.fillers)) {
		// Every problem has a filler, also a long one.
		if i > 0 && words >= minWords {
			break
		}
		notes = append(notes, m.fillers[index])
		words += countWords(m.fillers[index])
	}
	random.Shuffle(len(notes), func(i, j int) { notes[i], notes[j] = notes[j], notes[i] })
	return intro + "\n\n- " + strings.Join(notes, "\n- ") + "\n\n" + made.question
}

func countWords(text string) int { return len(strings.Fields(text)) }

func pick[T any](random *mathrand.Rand, items []T) T { return items[random.IntN(len(items))] }

// draw returns n different items in random order.
func draw(random *mathrand.Rand, items []string, n int) []string {
	drawn := make([]string, n)
	for i, index := range random.Perm(len(items))[:n] {
		drawn[i] = items[index]
	}
	return drawn
}

// say returns one of the wordings with its placeholders filled. values has
// pairs of a placeholder and its value.
func say(random *mathrand.Rand, values []string, wordings ...string) string {
	return strings.NewReplacer(values...).Replace(pick(random, wordings))
}

// list joins words as in a sentence.
func list(words []string) string {
	last := len(words) - 1
	return strings.Join(words[:last], ", ") + " and " + words[last]
}
