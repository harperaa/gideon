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
	assert.Greater(t, CompanyNameBits(), 40.0)
	template, err := TemplateFor("unknown")
	require.NoError(t, err)
	assert.Equal(t, DefaultTemplate, template.Name)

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

// A letter must not be a vowel and a consonant: then different choices always
// give different words, and CompanyNameBits is the real size.
func TestInventWord_IsUnambiguous(t *testing.T) {
	for _, vowel := range vowels {
		assert.Empty(t, strings.Trim(vowel, "aeiou"))
	}
	for _, consonant := range slices.Concat(onsets, medials, codas) {
		assert.False(t, strings.ContainsAny(consonant, "aeiou"), consonant)
	}
	for _, list := range [][]string{onsets, vowels, medials, codas} {
		assert.Len(t, slices.Compact(slices.Sorted(slices.Values(list))), len(list), "no duplicates")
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
