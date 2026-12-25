package persona

import (
	"math"
	"slices"
	"strings"
)

// Pick returns a random number from 0 to n-1. The IntN method of a random
// number generator is one.
type Pick func(n int) int

// Letter groups of invented words. A word alternates consonants and vowels:
//
//	onset vowel medial vowel [coda]
//
// The vowel groups contain no consonants and the other way round, so every word
// can be taken apart in only one way, and different choices always give
// different words. There is deliberately no list of names here: a list in a
// public repository tells everybody which names belong to a decoy.
var (
	onsets  = strings.Fields("b bl br c ch cl cr d dr f fl fr g gl gr h j k kl kr l m n p pl pr r s sc sh sk sl sm sn sp st str t th tr v vr w z")
	vowels  = strings.Fields("a e i o u ae ai au ea ei eo ia ie io oa ou")
	medials = strings.Fields("b bb br c ck d dd dr f ff g gr k l ld ll lm ln lt lv m mb mm mp n nd ng nn nt p pp r rd rk rl rm rn rr rt rv s sh ss st t th tr tt v x z")
	codas   = strings.Fields("c d k l ld ll lm ln m n nd ng nt r rd rk rn rt s st t th x")
)

// simpleVowels is how many of the first vowels are single letters.
const simpleVowels = 5

// CompanyNameBits is the size of the space of invented company names, as a
// power of two.
func CompanyNameBits() float64 {
	word := len(onsets) * len(vowels) * len(medials) * len(vowels) * (len(codas) + 1)
	return 2 * math.Log2(float64(word))
}

// InventWord returns a pronounceable word with a capital letter.
func InventWord(pick Pick) string {
	vowel := func() string {
		// Single letters are more common, so that words stay readable.
		if pick(4) > 0 {
			return vowels[pick(simpleVowels)]
		}
		return vowels[pick(len(vowels))]
	}
	word := onsets[pick(len(onsets))] + vowel() + medials[pick(len(medials))] + vowel()
	if pick(2) == 0 {
		word += codas[pick(len(codas))]
	}
	return strings.ToUpper(word[:1]) + word[1:]
}

// InventPerson returns the full name of a person who does not exist.
func InventPerson(pick Pick) string {
	for {
		if name := InventWord(pick) + " " + InventWord(pick); !Suspicious(name) {
			return name
		}
	}
}

// Suspicious reports whether text contains a word that tells a visitor that
// something is not real, in any case and also inside another word.
func Suspicious(text string) bool {
	text = strings.ToLower(text)
	return slices.ContainsFunc([]string{
		"honeypot", "honeynet", "canary", "decoy", "deception", "gideon", "example", "test", "placeholder",
		"sample", "demo", "fake", "dummy", "synthetic", "fictional", "lorem",
	}, func(word string) bool { return strings.Contains(text, word) })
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

// Invent returns names for a built-in persona without a language model. The
// same picks give the same names.
func Invent(pick Pick, template Template) *Profile {
	names := &Profile{Template: template.Name, Departments: slices.Clone(template.Departments)}
	for {
		first, second := InventWord(pick), InventWord(pick)
		names.Company = first + " " + second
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
