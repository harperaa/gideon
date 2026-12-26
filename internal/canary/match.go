package canary

import (
	"cmp"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
)

const (
	// minPieceBytes is the length of the shortest text that is searched for.
	minPieceBytes = 16
	// windowBytes is how much of a text the index compares at first.
	windowBytes = 12
	// minEncodedBytes is the length of minPieceBytes in base64.
	minEncodedBytes = 22
)

// secretPattern matches the form of our own passwords and keys, see bait.Shape.
// Go matches it in a time that grows only linearly with the input.
const secretPattern = `AKIA[A-Z2-7]{8}0EXAMPLE|ghp_[0-9A-Za-z]{29}EXAMPLE|sk_prod_[0-9A-Za-z]{24}EXAMPLE|[A-Z][a-z]{2,15}-[0-9A-Za-z]{16}-example`

// mintedPattern matches the form of every value that can be minted. A revoked
// canary has no value to search for, only a fingerprint, so its uses are found
// by their form.
var mintedPattern = regexp.MustCompile(secretPattern + `|/share/[0-9a-z]{24}`)

// span is the place of a canary in a text.
type span struct {
	start, end int
	id         string
}

// piece is a text that belongs to one canary only. offset is where the window
// starts that the index knows it by.
type piece struct {
	text   string
	offset int
	id     string
}

// index finds canaries anywhere in a text, in one pass whatever their number.
// It does not change once it is in use.
type index struct {
	windows map[string][]piece
	// revoked holds the IDs of the revoked canaries by fingerprint.
	revoked     map[string]string
	fingerprint func(value string) string
}

func newIndex(fingerprint func(string) string) *index {
	return &index{windows: make(map[string][]piece), revoked: make(map[string]string), fingerprint: fingerprint}
}

func (x *index) empty() bool { return len(x.windows) == 0 && len(x.revoked) == 0 }

func (x *index) add(id, value string) {
	for _, text := range pieces(value) {
		// The middle differs most between values: all of them have a marker at
		// the end, and many a prefix.
		offset := (len(text) - windowBytes) / 2
		window := text[offset : offset+windowBytes]
		x.windows[window] = append(x.windows[window], piece{text: text, offset: offset, id: id})
	}
}

// pieces returns the texts that give a value away. The lines of a PEM file
// count on their own, because the breaks between them are often escaped,
// changed or lost.
func pieces(value string) []string {
	var found []string
	if len(value) >= minPieceBytes {
		found = append(found, value)
	}
	if !strings.Contains(value, "\n") {
		return found
	}
	for line := range strings.Lines(value) {
		line = strings.TrimSpace(line)
		if len(line) >= minPieceBytes && !strings.HasPrefix(line, "-----") {
			found = append(found, line)
		}
	}
	return found
}

// find returns the canaries in a text, also those in percent encoding or
// base64. They are in the order of their start, the longest first, and can
// overlap.
func (x *index) find(text string) []span {
	if x.empty() || len(text) < minPieceBytes {
		return nil
	}
	spans := x.scan(text)
	if decoded, at := unescape(text); decoded != "" {
		for _, s := range x.scan(decoded) {
			spans = append(spans, span{at[s.start], at[s.end], s.id})
		}
	}
	for _, run := range encodedRuns(text) {
		for _, s := range x.scan(decodeRun(text[run.start:run.end])) {
			spans = append(spans, span{run.start, run.end, s.id})
		}
	}
	slices.SortStableFunc(spans, func(a, b span) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end))
	})
	return spans
}

// scan finds canaries that are in a text as they are.
func (x *index) scan(text string) []span {
	var spans []span
	for i := 0; i+windowBytes <= len(text); i++ {
		for _, p := range x.windows[text[i:i+windowBytes]] {
			if start := i - p.offset; start >= 0 && strings.HasPrefix(text[start:], p.text) {
				spans = append(spans, span{start, start + len(p.text), p.id})
			}
		}
	}
	if len(x.revoked) > 0 {
		for _, at := range mintedPattern.FindAllStringIndex(text, -1) {
			if id, ok := x.revoked[x.fingerprint(text[at[0]:at[1]])]; ok {
				spans = append(spans, span{at[0], at[1], id})
			}
		}
	}
	return spans
}

// redact replaces every canary in a text with a reference to it.
func (x *index) redact(text string) string {
	spans := x.find(text)
	if len(spans) == 0 {
		return text
	}
	var out strings.Builder
	end := 0
	for _, s := range spans {
		if s.end <= end {
			continue // inside the one before
		}
		// One that overlaps the one before is replaced from there on, so that no
		// part of it stays.
		out.WriteString(text[end:max(s.start, end)])
		out.WriteString("[canary:" + s.id + "]")
		end = s.end
	}
	out.WriteString(text[end:])
	return out.String()
}

// unescape decodes percent encoding, and leaves everything that is none as it
// is. at has the place in text of every byte of decoded, and of its end. The
// result is empty when nothing is encoded.
func unescape(text string) (decoded string, at []int) {
	if !strings.Contains(text, "%") {
		return "", nil
	}
	out := make([]byte, 0, len(text))
	at = make([]int, 0, len(text)+1)
	changed := false
	for i := 0; i < len(text); {
		at = append(at, i)
		if text[i] == '%' && i+2 < len(text) {
			high, low := unhex(text[i+1]), unhex(text[i+2])
			if high >= 0 && low >= 0 {
				out = append(out, byte(high<<4|low))
				i += 3
				changed = true
				continue
			}
		}
		out = append(out, text[i])
		i++
	}
	if !changed {
		return "", nil
	}
	return string(out), append(at, len(text))
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// encodedRuns returns the parts of a text that can be base64 of a canary.
func encodedRuns(text string) []span {
	var runs []span
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && isEncoded(text[i]) {
			continue
		}
		if i-start >= minEncodedBytes {
			runs = append(runs, span{start: start, end: i})
		}
		start = i + 1
	}
	return runs
}

// isEncoded reports whether c is in the standard or the URL alphabet.
func isEncoded(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '-' || c == '_'
}

var standardAlphabet = strings.NewReplacer("-", "+", "_", "/")

func decodeRun(run string) string {
	if len(run)%4 == 1 {
		run = run[:len(run)-1] // no encoding has this length
	}
	decoded, err := base64.RawStdEncoding.DecodeString(standardAlphabet.Replace(run))
	if err != nil {
		return ""
	}
	return string(decoded)
}
