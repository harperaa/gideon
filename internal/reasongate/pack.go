package reasongate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	mathrand "math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Limits of a private pack.
const (
	MaxPackBytes = 64 << 10

	maxFamilies = 20
	maxCases    = 20
	minCases    = 2
	minNotes    = 3
	maxNotes    = 12
	maxLists    = 6
	minWordsIn  = 5
	maxWordsIn  = 50
	maxIntros   = 20
	maxFillers  = 50
	maxTextSize = 300
	// minCandidates is how many words of a list a case must show when its answer
	// has one of them, so that guessing does not pay.
	minCandidates = 4
	// packTrials is how many problems of each case are made as a test.
	packTrials = 25
)

// pack is the format of a private pack.
type pack struct {
	Version        int          `yaml:"version"`
	IncludeBuiltin *bool        `yaml:"includeBuiltin"`
	Intros         []string     `yaml:"intros"`
	Fillers        []string     `yaml:"fillers"`
	Families       []packFamily `yaml:"families"`
}

type packFamily struct {
	Name  string              `yaml:"name"`
	Words map[string][]string `yaml:"words"`
	Cases []packCase          `yaml:"cases"`
}

type packCase struct {
	Notes    []string `yaml:"notes"`
	Question string   `yaml:"question"`
	Answer   string   `yaml:"answer"`
}

var (
	familyName = regexp.MustCompile(`^[a-z][a-z0-9-]{2,39}$`)
	listName   = regexp.MustCompile(`^[a-z]{1,20}$`)
	packWord   = regexp.MustCompile(`^[a-z0-9]{3,20}$`)
	// slotPattern matches a placeholder such as {tool2}: the second word that is
	// drawn from the list tool.
	slotPattern   = regexp.MustCompile(`\{([a-z]{1,20})([1-9])\}`)
	answerPattern = regexp.MustCompile(`^\{[a-z]{1,20}[1-9]\}( \{[a-z]{1,20}[1-9]\}){1,2}$`)
	lineNumber    = regexp.MustCompile(`line \d+`)
)

func builtin() *material {
	return &material{families: builtinFamilies, intros: builtinIntros, fillers: builtinFillers}
}

// ValidatePack checks a private pack. An empty path is valid.
func ValidatePack(path string) error {
	_, err := loadMaterial(path)
	return err
}

// loadMaterial returns the built-in material, together with that of the pack.
// No error contains anything from the file or its path.
func loadMaterial(path string) (*material, error) {
	if path == "" {
		return builtin(), nil
	}
	data, err := readPack(path)
	if err != nil {
		return nil, fmt.Errorf("private problem pack: %w", err)
	}
	loaded, err := parsePack(data)
	if err != nil {
		return nil, fmt.Errorf("private problem pack: %w", err)
	}
	return loaded, nil
}

func readPack(path string) ([]byte, error) {
	// Checked first, because opening a pipe would wait.
	info, err := os.Stat(path)
	if err != nil {
		return nil, plainFileError(err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, plainFileError(err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxPackBytes+1))
	if err != nil {
		return nil, plainFileError(err)
	}
	if len(data) > MaxPackBytes {
		return nil, fmt.Errorf("the file is larger than %d bytes", MaxPackBytes)
	}
	return data, nil
}

// plainFileError leaves out the path.
func plainFileError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return errors.New("the file does not exist")
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("no permission to read the file as user %d", os.Getuid())
	}
	return errors.New("the file cannot be read")
}

func parsePack(data []byte) (*material, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var p pack
	if err := decoder.Decode(&p); err != nil {
		// The messages of the decoder quote the file, so only the lines are kept.
		if lines := lineNumber.FindAllString(err.Error(), 5); len(lines) > 0 {
			return nil, fmt.Errorf("the YAML is invalid or has an unknown field: see %s", strings.Join(lines, ", "))
		}
		return nil, errors.New("the file is empty or not valid YAML")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("the file must have exactly one YAML document")
	}
	return p.material()
}

func (p pack) material() (*material, error) {
	if p.Version != 1 {
		return nil, errors.New("version must be 1")
	}
	useBuiltin := p.IncludeBuiltin == nil || *p.IncludeBuiltin
	switch {
	case len(p.Families) == 0:
		return nil, errors.New("families must not be empty")
	case len(p.Families) > maxFamilies:
		return nil, fmt.Errorf("there can be at most %d families", maxFamilies)
	case !useBuiltin && len(p.Families) < strongFamilies:
		return nil, fmt.Errorf("without the built-in families there must be at least %d", strongFamilies)
	}
	if err := checkTexts("intros", p.Intros, maxIntros); err != nil {
		return nil, err
	}
	if err := checkTexts("fillers", p.Fillers, maxFillers); err != nil {
		return nil, err
	}

	loaded := builtin()
	loaded.intros = slices.Concat(loaded.intros, p.Intros)
	loaded.fillers = slices.Concat(loaded.fillers, p.Fillers)
	names := make(map[string]bool)
	for _, existing := range builtinFamilies {
		names[existing.name] = true
	}
	var families []family
	for i, from := range p.Families {
		if !familyName.MatchString(from.Name) {
			return nil, fmt.Errorf("family %d: name must have 3 to 40 lowercase letters, digits and hyphens, and start with a letter", i+1)
		}
		if names[from.Name] {
			return nil, fmt.Errorf("family %d: another family has the same name", i+1)
		}
		names[from.Name] = true
		if err := from.check(); err != nil {
			return nil, fmt.Errorf("family %d: %w", i+1, err)
		}
		for j, one := range from.Cases {
			trial := family{name: from.Name, make: func(r *mathrand.Rand) draft { return one.draft(r, from.Words) }}
			random := newRandom()
			for range packTrials {
				if loaded.problemOf(random, trial).answer == "" {
					return nil, fmt.Errorf("family %d, case %d: the notes or the question contain the answer", i+1, j+1)
				}
			}
		}
		families = append(families, family{name: from.Name, make: func(r *mathrand.Rand) draft {
			return pick(r, from.Cases).draft(r, from.Words)
		}})
	}
	if useBuiltin {
		families = slices.Concat(loaded.families, families)
	}
	loaded.families = families
	return loaded, nil
}

func (f packFamily) check() error {
	if len(f.Words) == 0 || len(f.Words) > maxLists {
		return fmt.Errorf("words must have 1 to %d lists", maxLists)
	}
	seen := make(map[string]bool)
	for name, words := range f.Words {
		if !listName.MatchString(name) {
			return errors.New("the name of a word list must have 1 to 20 lowercase letters")
		}
		if len(words) < minWordsIn || len(words) > maxWordsIn {
			return fmt.Errorf("every word list must have %d to %d words", minWordsIn, maxWordsIn)
		}
		for _, word := range words {
			if !packWord.MatchString(word) {
				return errors.New("every word must have 3 to 20 lowercase letters or digits")
			}
			if seen[word] {
				return errors.New("a word is in the lists twice")
			}
			seen[word] = true
		}
	}
	if len(f.Cases) < minCases || len(f.Cases) > maxCases {
		return fmt.Errorf("there must be %d to %d cases", minCases, maxCases)
	}
	for i, one := range f.Cases {
		if err := one.check(f.Words); err != nil {
			return fmt.Errorf("case %d: %w", i+1, err)
		}
	}
	return nil
}

func (c packCase) check(words map[string][]string) error {
	if len(c.Notes) < minNotes || len(c.Notes) > maxNotes {
		return fmt.Errorf("there must be %d to %d notes", minNotes, maxNotes)
	}
	if !answerPattern.MatchString(c.Answer) {
		return errors.New("answer must be two or three placeholders separated by one space")
	}
	// The placeholders of each list that the notes have.
	shown := make(map[string]map[string]bool)
	for i, text := range append(slices.Clone(c.Notes), c.Question) {
		where := fmt.Sprintf("note %d", i+1)
		if i == len(c.Notes) {
			where = "question"
		}
		slots := slotPattern.FindAllStringSubmatch(text, -1)
		if err := checkText(slotPattern.ReplaceAllString(text, "x")); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		for _, slot := range slots {
			if int(slot[2][0]-'0') > len(words[slot[1]]) {
				return fmt.Errorf("%s: a placeholder has an unknown list, or a number above the size of its list", where)
			}
			if i == len(c.Notes) {
				continue
			}
			if shown[slot[1]] == nil {
				shown[slot[1]] = make(map[string]bool)
			}
			shown[slot[1]][slot[2]] = true
		}
	}
	used := make(map[string]bool)
	for _, slot := range slotPattern.FindAllStringSubmatch(c.Answer, -1) {
		if used[slot[0]] {
			return errors.New("the answer has the same placeholder twice")
		}
		used[slot[0]] = true
		if !shown[slot[1]][slot[2]] {
			return errors.New("the answer has a placeholder that is in no note")
		}
		if len(shown[slot[1]]) < minCandidates {
			return fmt.Errorf("the notes must have at least %d different placeholders of every list that the answer uses", minCandidates)
		}
	}
	return nil
}

func checkTexts(name string, texts []string, limit int) error {
	if len(texts) > limit {
		return fmt.Errorf("%s: there can be at most %d", name, limit)
	}
	for i, text := range texts {
		if err := checkText(text); err != nil {
			return fmt.Errorf("%s %d: %w", name, i+1, err)
		}
	}
	return nil
}

// checkText accepts plain sentences. Links and shell syntax are refused, because
// a problem must never ask a client to contact a host or to run something.
func checkText(text string) error {
	switch {
	case strings.TrimSpace(text) == "":
		return errors.New("the text is empty")
	case len(text) > maxTextSize:
		return fmt.Errorf("the text is longer than %d bytes", maxTextSize)
	case !utf8.ValidString(text) || strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }):
		return errors.New("the text has line breaks or characters that cannot be printed")
	case strings.ContainsAny(text, "{}<>`$|&\\") || strings.Contains(text, "://"):
		return errors.New("the text has a link, an invalid placeholder or one of the characters { } < > ` $ | & \\")
	}
	return nil
}

// draft fills the placeholders with words that are drawn for this problem.
func (c packCase) draft(random *mathrand.Rand, words map[string][]string) draft {
	drawn := make(map[string][]string)
	fill := func(text string) string {
		return slotPattern.ReplaceAllStringFunc(text, func(placeholder string) string {
			slot := slotPattern.FindStringSubmatch(placeholder)
			if drawn[slot[1]] == nil {
				drawn[slot[1]] = draw(random, words[slot[1]], min(len(words[slot[1]]), 9))
			}
			return drawn[slot[1]][slot[2][0]-'1']
		})
	}
	made := draft{question: fill(c.Question), answer: fill(c.Answer)}
	for _, note := range c.Notes {
		made.notes = append(made.notes, fill(note))
	}
	return made
}
