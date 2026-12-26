package identity

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// syntheticReply returns an answer of a language model with names that nobody
// would mistake for real ones. change may modify it.
func syntheticReply(change func(map[string]any)) string {
	document := map[string]any{
		"company":         "Aaaa Bbbb",
		"domainLabel":     "aaaa-bbbb",
		"hostnamePattern": "ab-{role}-01",
		"hosts":           []any{"queue"},
		"departments":     []any{"Dept One", "Dept Two", "Dept Three"},
		"employees": []any{
			map[string]any{"name": "Aa Aaa", "username": "a.aaa", "department": "Dept One"},
			map[string]any{"name": "Bb Bbb", "username": "b.bbb", "department": "Dept Two"},
			map[string]any{"name": "Cc Ccc", "username": "c.ccc", "department": "Dept Three"},
			map[string]any{"name": "Dd Ddd", "username": "d.ddd", "department": "Dept One"},
		},
	}
	if change != nil {
		change(document)
	}
	data, err := json.Marshal(document)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// fakeModel gives the replies in order, and an error after the last one.
type fakeModel struct {
	replies []string
	prompts []string
}

func (f *fakeModel) complete(_ context.Context, system, user string) (string, error) {
	f.prompts = append(f.prompts, system+"\n"+user)
	if len(f.prompts) > len(f.replies) {
		return "", errors.New("language model unavailable")
	}
	return f.replies[len(f.prompts)-1], nil
}

func TestModel_NamesAreStoredOnce(t *testing.T) {
	dir := newDirectory(t)
	model := &fakeModel{replies: []string{syntheticReply(nil)}}
	options := Options{Directory: dir, Create: true, Persona: "healthcare", Model: model.complete}
	output := captureLog(t)
	install, err := Open(context.Background(), options)
	require.NoError(t, err)
	assert.Equal(t, "Aaaa Bbbb", install.Profile().Company)
	assert.Equal(t, "aaaa-bbbb.example", install.Profile().Domain())
	assert.Equal(t, "healthcare", install.Profile().Template)
	assert.NotEmpty(t, install.Profile().Network, "the network comes from the seed")
	assert.Equal(t, OriginModel, install.Origin())
	assert.Equal(t, "language model (llm)", install.Summary().NamesFrom)
	assert.NotContains(t, output.String(), "Aaaa")
	require.NoError(t, install.Close())

	// Neither a restart nor another persona asks again.
	options.Persona = "startup"
	again, err := Open(context.Background(), options)
	require.NoError(t, err)
	assert.Equal(t, "Aaaa Bbbb", again.Profile().Company)
	require.NoError(t, again.Close())
	require.Len(t, model.prompts, 1)

	model.replies = append(model.replies, syntheticReply(func(d map[string]any) { d["company"] = "Cccc Dddd" }))
	reseeded, err := Reseed(context.Background(), options)
	require.NoError(t, err)
	defer reseeded.Close()
	assert.Equal(t, "Cccc Dddd", reseeded.Profile().Company)
	assert.Len(t, model.prompts, 2)
}

// snapshot returns the content of every file in dir.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	files := map[string]string{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		require.NoError(t, err)
		files[entry.Name()] = string(data)
	}
	return files
}

func TestRegenerate(t *testing.T) {
	dir := newDirectory(t)
	model := &fakeModel{replies: []string{syntheticReply(nil)}}
	options := Options{Directory: dir, Persona: "healthcare", Model: model.complete}
	_, err := Regenerate(context.Background(), options)
	require.ErrorIs(t, err, ErrNotInitialized)
	_, err = Regenerate(context.Background(), Options{Directory: dir})
	require.ErrorIs(t, err, ErrNoModel)

	running := create(t, dir)
	assert.Equal(t, OriginFallback, running.Origin())
	certificate, err := running.Certificate("host", "")
	require.NoError(t, err)
	key, baitSeed, network := hostKey(t, running), running.BaitSeed(), running.Profile().Network
	derived := seedValues(running)
	before := snapshot(t, dir)
	_, err = Regenerate(context.Background(), options)
	require.ErrorIs(t, err, ErrRunning)
	assert.Empty(t, model.prompts, "the model is asked only when the names can be replaced")
	require.NoError(t, running.Close())

	// Nothing changes when the model fails or gives names that cannot be used.
	for _, replies := range [][]string{nil, {"text", syntheticReply(func(d map[string]any) { d["company"] = "Honeypot Ltd" })}} {
		broken := &fakeModel{replies: replies}
		failing := options
		failing.Model = broken.complete
		_, err = Regenerate(context.Background(), failing)
		require.ErrorContains(t, err, "nothing was changed")
		assert.Len(t, broken.prompts, modelAttempts)
		assert.Equal(t, before, snapshot(t, dir))
	}

	output := captureLog(t)
	replaced, err := Regenerate(context.Background(), options)
	require.NoError(t, err)
	assert.Equal(t, "Aaaa Bbbb", replaced.Profile().Company)
	assert.Equal(t, network, replaced.Profile().Network)
	assert.Equal(t, OriginModel, replaced.Origin())
	assert.Equal(t, baitSeed, replaced.BaitSeed())
	assert.Equal(t, key, hostKey(t, replaced))
	assert.NotContains(t, output.String(), "Aaaa")
	require.NoError(t, replaced.Close())
	after := snapshot(t, dir)
	require.Len(t, after, len(before))
	for name, content := range before {
		assert.Equal(t, name != profileFile, after[name] == content, "only the names are replaced: %s", name)
	}

	// The next start uses the new names, and presents the same keys.
	again := create(t, dir)
	assert.Equal(t, "Aaaa Bbbb", again.Profile().Company)
	assert.Equal(t, OriginModel, again.Origin())
	assert.Equal(t, derived, seedValues(again))
	assert.Equal(t, key, hostKey(t, again))
	same, err := again.Certificate("host", "")
	require.NoError(t, err)
	assert.Equal(t, certificate.Certificate, same.Certificate)
	assert.Equal(t, after, snapshot(t, dir))
}

// seedValues returns everything besides the names that comes from the seed.
func seedValues(install *Install) []any {
	profile := install.Profile()
	return []any{
		install.id(), install.BaitSeed(), install.MazeSalt(), install.Age(),
		profile.Network, profile.VersionSet, profile.Install,
	}
}

func TestRegenerate_SeedFromEnvironment(t *testing.T) {
	dir := newDirectory(t)
	t.Setenv(SeedEnv, syntheticSeed)
	first := create(t, dir)
	baitSeed := first.BaitSeed()
	require.NoError(t, first.Close())
	model := &fakeModel{replies: []string{syntheticReply(nil)}}
	replaced, err := Regenerate(context.Background(), Options{Directory: dir, Model: model.complete})
	require.NoError(t, err)
	defer replaced.Close()
	assert.Equal(t, baitSeed, replaced.BaitSeed())
	assert.Equal(t, "Aaaa Bbbb", replaced.Profile().Company)
}

// Nobody is asked for names that the operator wrote.
func TestOrigin_Overrides(t *testing.T) {
	dir := newDirectory(t)
	model := &fakeModel{replies: []string{syntheticReply(nil)}}
	install, err := Open(context.Background(), Options{Directory: dir, Create: true, OwnNames: true, Model: model.complete})
	require.NoError(t, err)
	assert.Empty(t, model.prompts)
	assert.Equal(t, OriginOverrides, install.Origin())
	require.NoError(t, install.Close())
	again := create(t, dir)
	assert.Equal(t, OriginOverrides, again.Origin())
	assert.Equal(t, "your persona (overrides)", again.Summary().NamesFrom)
	assert.Equal(t, OriginFallback, (*Install)(nil).Origin())
}

// Files of the first version keep their names, although the current rules would
// give others for the same seed.
func TestStoredNames_OfTheFirstVersion(t *testing.T) {
	for source, want := range map[string]struct{ origin, from string }{
		"seed":  {"fallback", "derived from the install seed, rules v1 (fallback)"},
		"model": {"llm", "language model (llm)"},
	} {
		dir := newDirectory(t)
		install := create(t, dir)
		id := install.id()
		assert.Equal(t, "derived from the install seed, rules v2 (fallback)", install.Summary().NamesFrom)
		require.NoError(t, install.Close())
		var names map[string]any
		require.NoError(t, json.Unmarshal([]byte(syntheticReply(nil)), &names))
		names["template"] = "startup"
		data, err := json.Marshal(map[string]any{"format": profileFormat, "install": id, "source": source, "profile": names})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, profileFile), data, 0o600))

		again := create(t, dir)
		assert.Equal(t, "Aaaa Bbbb", again.Profile().Company)
		assert.Equal(t, Origin(want.origin), again.Origin())
		assert.Equal(t, want.from, again.Summary().NamesFrom)
		assert.Equal(t, string(data), snapshot(t, dir)[profileFile], "the file is not written again")
		require.NoError(t, again.Close())
	}
}

// The prompt has only what the public industry template says.
func TestModel_PromptHasNoSecrets(t *testing.T) {
	dir := newDirectory(t)
	t.Setenv(SeedEnv, syntheticSeed)
	t.Setenv(canaryKeyEnv, "synthetic-canary-key")
	model := &fakeModel{replies: []string{syntheticReply(nil)}}
	install, err := Open(context.Background(), Options{Directory: dir, Create: true, Persona: "fintech", Model: model.complete})
	require.NoError(t, err)
	defer install.Close()

	template, err := persona.TemplateFor("fintech")
	require.NoError(t, err)
	require.Equal(t, []string{systemPrompt + "\n" + userPrompt(template)}, model.prompts)
	assert.Contains(t, model.prompts[0], template.Industry)
	for _, secret := range []string{syntheticSeed, "synthetic-canary-key", dir, install.BaitSeed(), install.id()} {
		assert.NotContains(t, model.prompts[0], secret)
	}
}

func TestModel_Fallback(t *testing.T) {
	for name, test := range map[string]struct {
		replies   []string
		requests  int
		fromModel bool
	}{
		"unavailable":        {nil, 2, false},
		"invalid twice":      {[]string{"text", "{}"}, 2, false},
		"valid with a retry": {[]string{"text", syntheticReply(nil)}, 2, true},
		"never a third time": {[]string{"text", "text", syntheticReply(nil)}, 2, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newDirectory(t)
			output := captureLog(t)
			model := &fakeModel{replies: test.replies}
			options := Options{Directory: dir, Create: true, Model: model.complete}
			install, err := Open(context.Background(), options)
			require.NoError(t, err)
			company := install.Profile().Company
			assert.Equal(t, test.fromModel, company == "Aaaa Bbbb")
			assert.Len(t, model.prompts, test.requests)
			if !test.fromModel {
				assert.Contains(t, output.String(), "derived from the install seed")
			}
			require.NoError(t, install.Close())

			again, err := Open(context.Background(), options)
			require.NoError(t, err)
			assert.Equal(t, company, again.Profile().Company)
			assert.Len(t, model.prompts, test.requests, "a restart never asks")
			require.NoError(t, again.Close())
		})
	}
}

func TestParseReply_RefusesInvalidNames(t *testing.T) {
	template, err := persona.TemplateFor("startup")
	require.NoError(t, err)
	_, err = parseReply(syntheticReply(nil), template)
	require.NoError(t, err)

	set := func(key string, value any) string {
		return syntheticReply(func(d map[string]any) { d[key] = value })
	}
	employee := func(key string, value any) string {
		return syntheticReply(func(d map[string]any) { d["employees"].([]any)[1].(map[string]any)[key] = value })
	}
	employees := func(count int) string {
		return syntheticReply(func(d map[string]any) {
			list := make([]any, count)
			for i := range list {
				letter := string(rune('a' + i))
				list[i] = map[string]any{"name": "Aa " + strings.ToUpper(letter), "username": "x" + letter, "department": "Dept One"}
			}
			d["employees"] = list
		})
	}
	for name, reply := range map[string]string{
		"not JSON":             "Here are your names",
		"list":                 "[]",
		"too large":            `{"company": "` + strings.Repeat("a", maxReplyBytes) + `"}`,
		"unknown field":        set("seed", "x"),
		"missing field":        syntheticReply(func(d map[string]any) { delete(d, "company") }),
		"wrong type":           set("company", 7),
		"empty company":        set("company", ""),
		"company with markup":  set("company", "Aaaa <b>"),
		"company with break":   set("company", "Aaaa\r\nBbbb"),
		"company with accents": set("company", "Aaaá Bbbb"),
		"company too long":     set("company", "A"+strings.Repeat("a", 80)),
		"template variable":    set("company", "{{.Persona.Company}}"),
		"full domain":          set("domainLabel", "aaaa.com"),
		"domain upper case":    set("domainLabel", "Aaaa"),
		"domain hyphen":        set("domainLabel", "aaaa-"),
		"pattern without role": set("hostnamePattern", "ab-01"),
		"pattern with two":     set("hostnamePattern", "{role}-{role}"),
		"pattern with dot":     set("hostnamePattern", "{role}.ab"),
		"role":                 set("hosts", []any{"My Role"}),
		"too many roles":       set("hosts", []any{"a", "b", "c", "d", "e", "f", "g", "h", "i"}),
		"duplicate department": set("departments", []any{"Dept One", "Dept One", "Dept Two"}),
		"too few people":       employees(3),
		"too many people":      employees(13),
		"username":             employee("username", "1aaa"),
		"username upper case":  employee("username", "A.aaa"),
		"username with space":  employee("username", "a aaa"),
		"same username":        employee("username", "a.aaa"),
		"same name":            employee("name", "AA AAA"),
		"one name":             employee("name", "Aa"),
		"other department":     employee("department", "Dept Nine"),
		"honeypot":             set("company", "HoneyPot Aaaa"),
		"canary":               set("domainLabel", "canary-aaaa"),
		"example":              set("company", "Aaaa Example"),
		"test in a word":       set("company", "Aaaa Testing"),
		"placeholder":          set("departments", []any{"Placeholder", "Dept Two", "Dept Three"}),
		"sample":               employee("name", "Bb Sample"),
		"demo":                 set("hostnamePattern", "demo-{role}"),
		"fake":                 set("hosts", []any{"fake"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseReply(reply, template)
			require.Error(t, err)
			assert.NotContains(t, err.Error(), "Aaaa", "the error does not repeat the answer")
		})
	}
	_, err = parseReply(employees(12), template)
	assert.NoError(t, err)
}

// The same rules apply to a file that somebody edited.
func TestStoredNamesAreValidated(t *testing.T) {
	dir := newDirectory(t)
	model := &fakeModel{replies: []string{syntheticReply(nil)}}
	install, err := Open(context.Background(), Options{Directory: dir, Create: true, Model: model.complete})
	require.NoError(t, err)
	require.NoError(t, install.Close())

	path := filepath.Join(dir, profileFile)
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	write := func(company string) {
		require.NoError(t, os.WriteFile(path, []byte(strings.Replace(string(data), "Aaaa Bbbb", company, 1)), 0o600))
	}
	write("Eeee Ffff")
	edited, err := Open(context.Background(), Options{Directory: dir})
	require.NoError(t, err)
	assert.Equal(t, "Eeee Ffff", edited.Profile().Company)
	require.NoError(t, edited.Close())

	write("Honeypot Ltd")
	_, err = Open(context.Background(), Options{Directory: dir})
	assert.ErrorContains(t, err, "banned word in company")
}

// Derived names have to pass the same validation as those of a model.
func TestDerivedNamesAreValid(t *testing.T) {
	for i := range 200 {
		install := &Install{derive: newDerive([]byte{byte(i)})}
		for _, name := range persona.Names() {
			template, err := persona.TemplateFor(name)
			require.NoError(t, err)
			require.NoError(t, checkProfile(persona.Invent(install.random("profile").IntN, template)), "seed %d, %s", i, name)
		}
	}
}
