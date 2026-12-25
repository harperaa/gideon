package persona

import (
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func picker(seed uint64) Pick {
	return rand.New(rand.NewPCG(seed, 0)).IntN
}

// The templates must not get names again: a published name marks a decoy.
func TestBuiltins_HaveNoNames(t *testing.T) {
	for _, name := range Names() {
		source, err := builtinFiles.ReadFile("builtin/" + name + fileSuffix)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, yaml.Unmarshal(source, &fields))
		for _, field := range []string{"company", "domain", "hostnamePattern", "employees"} {
			assert.NotContains(t, fields, field, name)
		}
	}
}

func TestLoadFor_Precedence(t *testing.T) {
	template, err := TemplateFor("startup")
	require.NoError(t, err)
	profile := Invent(picker(1), template)
	profile.HostRoles = []string{"mail"}
	profile.Departments = []string{"Alpha", "Beta", "Gamma"}
	profile.Network = "10.1.2.0/24"

	generated, err := LoadFor("startup", "", nil, profile)
	require.NoError(t, err)
	assert.Equal(t, profile.Company, generated.Company)
	assert.Equal(t, profile.Domain(), generated.Domain)
	assert.Equal(t, List(profile.Departments), List(generated.Departments))
	assert.Contains(t, generated.Hosts, "mail", "generated roles are added")
	assert.Contains(t, generated.Hosts, "db", "the roles of the template stay")
	assert.Equal(t, profile.Network, generated.Network)

	overridden, err := LoadFor("startup", "", []byte("company: Own Ltd\nhosts: [db]\ndepartments: [Own]\n"), profile)
	require.NoError(t, err)
	assert.Equal(t, "Own Ltd", overridden.Company)
	assert.Equal(t, generated.Domain, overridden.Domain, "other fields stay generated")
	assert.NotContains(t, overridden.Hosts, "mail")
	assert.Equal(t, "Own", overridden.Employees[0].Department)

	directory := writePersona(t, "clinic", customPersona)
	own, err := LoadFor("clinic", directory, nil, profile)
	require.NoError(t, err)
	assert.Equal(t, "Example Clinic", own.Company)
	assert.Equal(t, "front-01.clinic.example", own.FQDN)
	assert.Empty(t, own.Employees, "also an empty list is a value of the operator")

	both, err := LoadFor("clinic", directory, []byte("company: Own Ltd"), profile)
	require.NoError(t, err)
	assert.Equal(t, "Own Ltd", both.Company)
	assert.Equal(t, "clinic.example", both.Domain)

	other, err := LoadFor("healthcare", "", nil, profile)
	require.NoError(t, err)
	assert.Equal(t, profile.Company, other.Company)
	assert.Contains(t, other.Departments, "Radiology", "departments of another industry are not used")
	for _, employee := range other.Employees {
		assert.Contains(t, other.Departments, employee.Department)
	}

	// Without a profile, every name that the operator did not write is a placeholder.
	fields := []string{"company: Own Ltd", "domain: own.example", "hostnamePattern: '{role}-1'", "employees: []"}
	written, err := LoadFor("startup", "", []byte(strings.Join(fields, "\n")), nil)
	require.NoError(t, err)
	assert.False(t, written.Placeholder)
	for i, missing := range fields {
		others := slices.Delete(slices.Clone(fields), i, i+1)
		partial, err := LoadFor("startup", "", []byte(strings.Join(others, "\n")), nil)
		require.NoError(t, err)
		assert.True(t, partial.Placeholder, "without %s", missing)
	}
}

func TestLoadFor_VersionSets(t *testing.T) {
	for _, name := range Names() {
		template, err := TemplateFor(name)
		require.NoError(t, err)
		versions := map[string]bool{}
		for set := range 3 {
			profile := Invent(picker(1), template)
			profile.VersionSet = set
			p, err := LoadFor(name, "", nil, profile)
			require.NoError(t, err)
			versions[p.OS+p.Versions.SSH+p.Versions.HTTP+p.Versions.MySQL] = true

			profile.VersionSet = set + 3
			same, err := LoadFor(name, "", nil, profile)
			require.NoError(t, err)
			assert.Equal(t, p.Versions, same.Versions)
		}
		assert.Len(t, versions, 3, name)
	}
}

func TestInvent(t *testing.T) {
	template, err := TemplateFor("unknown")
	require.NoError(t, err)
	assert.Equal(t, DefaultTemplate, template.Name)
	for _, name := range Names() {
		industry, err := TemplateFor(name)
		require.NoError(t, err)
		assert.NotEmpty(t, industry.CompanyWords, name)
		size, entropy := CompanyNameSpace(industry)
		t.Logf("%s: 2^%.1f company names, %.1f bits of entropy", name, size, entropy)
		assert.Greater(t, size, 50.0, name)
		assert.Greater(t, entropy, 40.0, name)
	}

	username := regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)
	companies := map[string]bool{}
	for seed := range uint64(300) {
		profile := Invent(picker(seed), template)
		assert.Equal(t, profile, Invent(picker(seed), template))
		companies[profile.Company] = true
		assert.GreaterOrEqual(t, len(profile.Employees), 4)
		usernames := map[string]bool{}
		for _, employee := range profile.Employees {
			assert.Regexp(t, username, employee.Username)
			assert.False(t, usernames[employee.Username])
			usernames[employee.Username] = true
			assert.False(t, Suspicious(employee.Name) || Suspicious(employee.Username))
		}
		assert.Equal(t, 1, strings.Count(profile.HostnamePattern, rolePlaceholder))
		_, err := LoadFor("startup", "", nil, profile)
		require.NoError(t, err, "seed %d", seed)
	}
	assert.Len(t, companies, 300)
}

// Consonants and vowels must alternate: then different choices always give
// different words, and CompanyNameSpace is the real size.
func TestWordShapes_AreUnambiguous(t *testing.T) {
	const vowels = "aeiou"
	all := func(l letters) []string { return slices.Concat(l.common, l.rare) }
	for _, vowel := range all(wordVowels) {
		assert.Empty(t, strings.Trim(vowel, vowels), vowel)
	}
	for name, shape := range map[string]wordShape{"place": placeShape, "first": firstNameShape, "last": lastNameShape} {
		for _, consonant := range slices.Concat(all(shape.onsets), all(shape.medials)) {
			assert.False(t, strings.ContainsAny(consonant, vowels), "%s: %s", name, consonant)
		}
		for _, ending := range all(shape.endings) {
			assert.True(t, strings.ContainsAny(ending[:1], vowels+"y"), "%s: %s", name, ending)
			if shape.long > 0 {
				assert.Len(t, regexp.MustCompile("[aeiou]").FindAllString(ending, -1), 1, "%s: %s", name, ending)
			}
		}
		for _, list := range [][]string{all(shape.onsets), all(wordVowels), all(shape.medials), all(shape.endings)} {
			assert.Len(t, slices.Compact(slices.Sorted(slices.Values(list))), len(list), "%s: no duplicates", name)
		}
	}
}

// Names without a language model have the shape of common names: neither long
// nor full of vowels, and the company ends with a word of its industry.
func TestInvent_Shape(t *testing.T) {
	doubleVowel := regexp.MustCompile("[aeiou]{2}")
	word := func(text string) {
		t.Helper()
		assert.LessOrEqual(t, len(doubleVowel.FindAllString(text, -1)), 1, text)
		assert.GreaterOrEqual(t, len(text), 3, text)
		assert.LessOrEqual(t, len(text), 12, text)
		assert.Equal(t, strings.ToUpper(text[:1])+strings.ToLower(text[1:]), text)
	}
	for _, name := range Names() {
		template, err := TemplateFor(name)
		require.NoError(t, err)
		for seed := range uint64(200) {
			profile := Invent(picker(seed), template)
			var invented string
			for _, industryWord := range template.CompanyWords {
				if rest, found := strings.CutSuffix(profile.Company, " "+industryWord); found {
					invented = rest
				}
			}
			words := strings.FieldsFunc(invented, func(r rune) bool { return r == ' ' || r == '-' })
			require.NotEmpty(t, words, "%s has no industry word", profile.Company)
			for _, part := range words[:min(2, len(words))] {
				word(part)
			}
			for _, employee := range profile.Employees {
				parts := strings.Fields(employee.Name)
				require.Len(t, parts, 2)
				word(parts[0])
				word(parts[1])
			}
		}
	}
}

func TestSuspicious(t *testing.T) {
	for _, text := range []string{"HoneyPot Ltd", "canary", "My Example", "Testing", "Demo", "FAKE", "Samples", "placeholder-1"} {
		assert.True(t, Suspicious(text), text)
	}
	assert.False(t, Suspicious("Ordinary Name"))
}

func TestUsernameLike(t *testing.T) {
	for username, want := range map[string]string{
		"one": "three", "one.two": "three.four", "otwo": "tfour", "o.two": "t.four", "other": "three.four",
	} {
		assert.Equal(t, want, UsernameLike("Three Four", People{{Name: "One Two", Username: username}}), username)
	}
	assert.Equal(t, "three.four", UsernameLike("Three Four", nil))
	assert.Equal(t, "three.four", UsernameLike("Three Four", People{{Name: "One", Username: "one"}}))
	assert.Equal(t, "single", UsernameLike("Single", nil))
}
