package persona

import (
	"math"
	"slices"
	"strings"
)

// Generator is the version of the rules below. It is stored with the names that
// they gave. Names that are stored never change: other rules need another
// version, and apply only to names that are made later.
const Generator = 2

// Pick returns a random number from 0 to n-1. The IntN method of a random
// number generator is one.
type Pick func(n int) int

// letters are letter groups. The common ones are used three times out of four.
type letters struct{ common, rare []string }

func (l letters) pick(pick Pick) string {
	if pick(4) > 0 {
		return l.common[pick(len(l.common))]
	}
	return l.rare[pick(len(l.rare))]
}

// bits is the entropy of pick.
func (l letters) bits() float64 {
	return choiceBits(0.25) + 0.75*math.Log2(float64(len(l.common))) + 0.25*math.Log2(float64(len(l.rare)))
}

// choiceBits is the entropy of a choice between two things.
func choiceBits(p float64) float64 {
	return -p*math.Log2(p) - (1-p)*math.Log2(1-p)
}

// wordShape describes one kind of invented word:
//
//	onset vowels medial [vowel medial] ending
//
// Consonants and vowels alternate, and an ending starts with a vowel. So a word
// can be taken apart in only one way, different choices always give different
// words, and at most one place in a word has two vowels in a row.
//
// There is deliberately no list of names here: a list in a public repository
// tells everybody which names belong to a decoy. The endings are common parts of
// names, not names.
type wordShape struct {
	onsets, medials, endings letters
	// long is how many words share one with the additional syllable. Zero means
	// that there is none.
	long int
}

var wordVowels = letters{
	common: strings.Fields("a e i o u"),
	rare:   strings.Fields("ai au ea ee ei ie oa ou"),
}

var (
	// The endings of a shape with long words have only one vowel. Otherwise a
	// long word could be the same as a short one with another ending.
	placeShape = wordShape{
		onsets: letters{
			common: strings.Fields("b c d f g h k l m n p r s t v w"),
			rare:   strings.Fields("bl br cl cr dr fl fr gl gr j kl kr pl pr sk sl sp st th tr z"),
		},
		medials: letters{
			common: strings.Fields("b d g k l m n p r s t v x z"),
			rare:   strings.Fields("br dr ld ll lm lt lv mb mm mp nd nn nt rd rk rl rm rn rr rt rv sh ss st th tr"),
		},
		endings: letters{
			common: strings.Fields("a an ar en er ic in is o on or us"),
			rare:   strings.Fields("al am ax el ent est ex il ix om os um"),
		},
		long: 3,
	}
	firstNameShape = wordShape{
		onsets: letters{
			common: strings.Fields("b d f h j k l m n r s t v"),
			rare:   strings.Fields("br c ch cl fr g gr p sh st th tr w z"),
		},
		medials: letters{
			common: strings.Fields("d l m n r s t v"),
			rare:   strings.Fields("b dr k ld ll lm lv nd nn nt rl rm rn rr rt sh ss st th tt z"),
		},
		endings: letters{
			common: strings.Fields("a an e en in ina o y"),
			rare:   strings.Fields("as el ena er ette ika ine is ita on or us"),
		},
	}
	lastNameShape = wordShape{
		onsets: letters{
			common: strings.Fields("b c d f g h k l m n p r s t v w"),
			rare:   strings.Fields("bl br ch cl cr dr fr gr j kl kr pr sch sh st th tr z"),
		},
		medials: letters{
			common: strings.Fields("d k l ll m n nd r rr rt s t"),
			rare:   strings.Fields("b g ld lm lt lv mm nn nt p rd rk rl rm rn ss st th tt v z"),
		},
		endings: letters{
			common: strings.Fields("en er es ey in ini ov"),
			rare:   strings.Fields("ado ak ano eck elli enko ero ersen erson ez ic insky ova"),
		},
	}
)

// invent returns a word with a capital letter.
func (s wordShape) invent(pick Pick) string {
	for {
		word := s.onsets.pick(pick) + wordVowels.pick(pick) + s.medials.pick(pick)
		if s.long > 0 && pick(s.long) == 0 {
			word += wordVowels.common[pick(len(wordVowels.common))] + s.medials.common[pick(len(s.medials.common))]
		}
		word += s.endings.pick(pick)
		if !rude(word) {
			return strings.ToUpper(word[:1]) + word[1:]
		}
	}
}

// bits is the entropy of invent, and size the number of different words. Both
// ignore the few words that are refused.
func (s wordShape) bits() float64 {
	bits := s.onsets.bits() + wordVowels.bits() + s.medials.bits() + s.endings.bits()
	if s.long > 0 {
		p := 1 / float64(s.long)
		bits += choiceBits(p) + p*math.Log2(float64(len(wordVowels.common)*len(s.medials.common)))
	}
	return bits
}

func (s wordShape) size() float64 {
	count := func(l letters) int { return len(l.common) + len(l.rare) }
	size := count(s.onsets) * count(wordVowels) * count(s.medials) * count(s.endings)
	if s.long > 0 {
		size += size * len(wordVowels.common) * len(s.medials.common)
	}
	return float64(size)
}

// CompanyNameSpace describes the invented company names of an industry: their
// number, as a power of two, and the entropy in bits, which is lower because
// common letters are preferred.
func CompanyNameSpace(template Template) (size, entropy float64) {
	fixed := math.Log2(float64(len(companyJoins) * max(1, len(template.CompanyWords))))
	return 2*math.Log2(placeShape.size()) + fixed, 2*placeShape.bits() + fixed
}

// InventWord returns a pronounceable word with a capital letter, such as the
// name of a place or a part of the name of a company.
func InventWord(pick Pick) string {
	return placeShape.invent(pick)
}

// InventUnsuspicious is InventWord without words that give a decoy away.
func InventUnsuspicious(pick Pick) string {
	for {
		if word := InventWord(pick); !Suspicious(word) {
			return word
		}
	}
}

// InventPerson returns the full name of a person who does not exist.
func InventPerson(pick Pick) string {
	for {
		if name := firstNameShape.invent(pick) + " " + lastNameShape.invent(pick); !Suspicious(name) {
			return name
		}
	}
}

// Suspicious reports whether text contains a word that tells a visitor that
// something is not real, in any case and also inside another word.
func Suspicious(text string) bool {
	return containsAny(text,
		"honeypot", "honeynet", "canary", "decoy", "deception", "gideon", "example", "test", "placeholder",
		"sample", "demo", "fake", "dummy", "synthetic", "fictional", "lorem",
	)
}

// rude reports whether an invented word contains one that nobody would use as a
// name.
func rude(word string) bool {
	return containsAny(word, "anus", "cock", "coon", "cunt", "dick", "fag", "fuc", "fuk", "nazi", "nig",
		"peni", "pis", "porn", "puss", "rape", "rapi", "sex", "shit", "slut", "tit", "turd")
}

func containsAny(text string, words ...string) bool {
	text = strings.ToLower(text)
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
}

// usernameStyles are the common ways to make a user name from a full name.
var usernameStyles = []func(first, last string) string{
	func(first, _ string) string { return first },
	func(first, last string) string { return first + "." + last },
	func(first, last string) string { return first[:1] + last },
	func(first, last string) string { return first[:1] + "." + last },
}

// splitName returns the first and last word of a name in lowercase.
func splitName(name string) (first, last string, ok bool) {
	words := strings.Fields(strings.ToLower(name))
	if len(words) < 2 {
		return "", "", false
	}
	return words[0], words[len(words)-1], true
}

// UsernameLike returns the user name of an invented person in the style of the
// first colleague. Without one that shows a style, it is "first.last".
func UsernameLike(name string, colleagues People) string {
	first, last, ok := splitName(name)
	if !ok {
		return strings.ToLower(name)
	}
	if len(colleagues) > 0 {
		if a, b, ok := splitName(colleagues[0].Name); ok {
			for _, style := range usernameStyles {
				if style(a, b) == colleagues[0].Username {
					return style(first, last)
				}
			}
		}
	}
	return first + "." + last
}

// companyJoins connect the two invented words of a company name.
var companyJoins = []string{" ", "-"}

// Invent returns names for a built-in persona without a language model. The
// same picks give the same names.
func Invent(pick Pick, template Template) *Profile {
	names := &Profile{Template: template.Name, Departments: slices.Clone(template.Departments)}
	for {
		first, second := InventWord(pick), InventWord(pick)
		names.Company = first + companyJoins[pick(len(companyJoins))] + second
		if words := template.CompanyWords; len(words) > 0 {
			names.Company += " " + words[pick(len(words))]
		}
		names.DomainLabel = strings.ToLower(first + []string{"", "-"}[pick(2)] + second)
		prefix := strings.ToLower(consonants(first)[:2] + second[:1])
		names.HostnamePattern = strings.ReplaceAll([]string{
			"#-{role}-01", "#-{role}-1", "{role}-#-01", "#{role}01", "{role}01-#", "#-{role}-p01",
		}[pick(6)], "#", prefix)
		if !Suspicious(names.Company + " " + names.DomainLabel + " " + names.HostnamePattern) {
			break
		}
	}

	style := usernameStyles[pick(len(usernameStyles))]
	taken := make(map[string]bool)
	for count := 4 + pick(5); len(names.Employees) < count; {
		name := InventPerson(pick)
		first, last, _ := splitName(name)
		username := style(first, last)
		if taken[username] || Suspicious(username) {
			continue
		}
		taken[username] = true
		names.Employees = append(names.Employees, ProfileEmployee{
			Name:       name,
			Username:   username,
			Department: names.Departments[len(names.Employees)%len(names.Departments)],
		})
	}
	return names
}

// consonants returns the consonants of an invented word, which has at least two.
func consonants(word string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("aeiouAEIOU", r) {
			return -1
		}
		return r
	}, word)
}
