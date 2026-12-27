package reasongate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const samplePack = "../../docs/examples/reasoning-pack.yaml"

func readSample(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(samplePack)
	require.NoError(t, err)
	return string(data)
}

func TestPack_Sample(t *testing.T) {
	loaded, err := loadMaterial(samplePack)
	require.NoError(t, err)
	require.Len(t, loaded.families, len(builtinFamilies)+1)
	assert.Equal(t, len(builtinIntros)+1, len(loaded.intros))

	own, random := loaded.families[len(builtinFamilies)], newRandom()
	assert.Equal(t, "sample-shelves", own.name)
	for range 100 {
		p := loaded.problemOf(random, own)
		require.NotEmpty(t, p.answer)
		assert.NotContains(t, simplify(p.text), p.answer)
		assert.NotContains(t, p.text, "{")
		assert.GreaterOrEqual(t, countWords(p.text), minWords)
	}

	_, err = New(Options{PackPath: samplePack})
	assert.NoError(t, err)
	assert.NoError(t, ValidatePack(""), "the pack is optional")
}

func TestPack_Invalid(t *testing.T) {
	sample := readSample(t)
	for name, tc := range map[string]struct{ old, replacement, want string }{
		"version":          {"version: 1", "version: 2", "version must be 1"},
		"unknown field":    {"version: 1", "version: 1\nzzprivate: 3", "unknown field: see line"},
		"two documents":    {"version: 1", "version: 1\n---\nversion: 1", "exactly one YAML document"},
		"one family only":  {"includeBuiltin: true", "includeBuiltin: false", "at least 2"},
		"link":             {"about the weather", "at https://zzprivate.example", "fillers 1: the text has a link"},
		"shell":            {"about the weather", "$(zzprivate)", "fillers 1: the text has a link"},
		"built-in name":    {"sample-shelves", "patch-order", "another family has the same name"},
		"bad name":         {"sample-shelves", "ZZprivate", "name must have"},
		"few words":        {"[hammer, wrench, chisel, pliers, spanner, mallet]", "[zzprivate]", "every word list must have"},
		"bad word":         {"hammer", "zz-private", "every word must have"},
		"word twice":       {"hammer", "upper", "in the lists twice"},
		"unknown list":     {"the {tool1} was on", "the {zzprivate1} was on", "case 1: note 1: a placeholder has an unknown list"},
		"free answer":      {`"{tool3} {shelf1}"`, `"zzprivate {shelf1}"`, "answer must be"},
		"answer not shown": {`"{tool3} {shelf1}"`, `"{tool6} {shelf1}"`, "in no note"},
		"answer in text":   {"at noon the {tool1}", "{tool3} {shelf1} at noon the {tool1}", "contain the answer"},
		"few candidates":   {"the {tool4} was on", "a thing was on", "at least 4 different placeholders"},
		"long text":        {"about the weather", strings.Repeat("zzprivate ", 40), "longer than 300 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Contains(t, sample, tc.old)
			path := filepath.Join(t.TempDir(), "zzpath.yaml")
			require.NoError(t, os.WriteFile(path, []byte(strings.Replace(sample, tc.old, tc.replacement, 1)), 0o600))
			_, err := New(Options{PackPath: path})
			require.ErrorContains(t, err, tc.want)
			for _, secret := range []string{"zz", "ZZ", "SAMPLE", "hammer"} {
				assert.NotContains(t, err.Error(), secret, "an error shows neither the content nor the path")
			}
		})
	}
}

func TestPack_Files(t *testing.T) {
	dir := t.TempDir()
	large := filepath.Join(dir, "zzlarge.yaml")
	require.NoError(t, os.WriteFile(large, []byte("version: 1\n#"+strings.Repeat("x", MaxPackBytes)), 0o600))
	empty := filepath.Join(dir, "zzempty.yaml")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	secret := filepath.Join(dir, "zzsecret.yaml")
	require.NoError(t, os.WriteFile(secret, []byte(readSample(t)), 0o000))

	cases := map[string]string{
		filepath.Join(dir, "zzmissing.yaml"): "the file does not exist",
		dir:                                  "not a regular file",
		large:                                "larger than 65536 bytes",
		empty:                                "empty or not valid YAML",
	}
	if os.Getuid() != 0 {
		cases[secret] = "no permission to read the file as user"
	}
	for path, want := range cases {
		err := ValidatePack(path)
		require.ErrorContains(t, err, want)
		assert.NotContains(t, err.Error(), dir)
		assert.NotContains(t, err.Error(), "zz")
	}
}
