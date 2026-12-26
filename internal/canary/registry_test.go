package canary

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testKey = "synthetic-key-synthetic-key-synthetic"

func mustKey(t *testing.T, text string) Key {
	t.Helper()
	key, err := NewKey(text)
	require.NoError(t, err)
	return key
}

func openRegistry(t *testing.T, path string) *Registry {
	t.Helper()
	r, err := Open(path, mustKey(t, testKey))
	require.NoError(t, err)
	t.Cleanup(func() { r.Close() })
	return r
}

func newRegistry(t *testing.T) (*Registry, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "canaries", "registry.json")
	return openRegistry(t, path), path
}

func mint(t *testing.T, r *Registry, request Request) Minted {
	t.Helper()
	minted, err := r.Mint(request)
	require.NoError(t, err)
	return minted
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

func TestKey(t *testing.T) {
	for _, text := range []string{"", "   ", strings.Repeat("x", MinKeyBytes-1), strings.Repeat("x", MinKeyBytes-1) + "  "} {
		_, err := NewKey(text)
		require.ErrorContains(t, err, KeyEnv)
		assert.NotContains(t, err.Error(), "xxx")
	}
	key := mustKey(t, testKey)
	assert.NotContains(t, fmt.Sprintf("%v %+v %#v %s", key, key, key, key), "synthetic")

	t.Setenv(KeyEnv, "")
	_, err := KeyFromEnv()
	require.Error(t, err)
	t.Setenv(KeyEnv, testKey)
	fromEnv, err := KeyFromEnv()
	require.NoError(t, err)
	assert.Equal(t, key, fromEnv)
	_, err = Open(filepath.Join(t.TempDir(), "x", "registry.json"), Key{})
	assert.ErrorContains(t, err, "needs a key")
}

func TestDerivation(t *testing.T) {
	key := mustKey(t, testKey)
	value := key.value("aws-key", TypeAPIKey, "nonce")
	assert.Equal(t, value, key.value("aws-key", TypeAPIKey, "nonce"))
	for _, other := range []string{
		key.value("aws-key2", TypeAPIKey, "nonce"),
		key.value("aws-key", TypeAPIKey, "nonce2"),
		mustKey(t, testKey+"2").value("aws-key", TypeAPIKey, "nonce"),
	} {
		assert.NotEqual(t, value, other)
	}
	assert.NotEqual(t, key.mac("ab", "c"), key.mac("a", "bc"))
	assert.Len(t, key.fingerprint(value), 64)

	// Every character of an alphabet comes up.
	s := &stream{seed: []byte("seed")}
	seen := map[rune]bool{}
	for _, c := range s.fill("abcdefghijk", 1000) {
		seen[c] = true
	}
	assert.Len(t, seen, 11)
}

func TestMint_Values(t *testing.T) {
	r, _ := newRegistry(t)
	for label, want := range map[string]string{
		"AWS backup":    `^AKIA[A-Z2-7]{8}0EXAMPLE$`,
		"ci github":     `^ghp_[0-9A-Za-z]{29}EXAMPLE$`,
		"internal-api":  `^sk_prod_[0-9A-Za-z]{24}EXAMPLE$`,
		"flaws tracker": `^sk_prod_`,
	} {
		minted := mint(t, r, Request{Type: TypeAPIKey, Label: label})
		assert.Regexp(t, want, minted.Value, label)
		assert.Equal(t, []string{minted.Value}, mintedPattern.FindAllString("x="+minted.Value+";", -1), "the pattern knows the shape")
		assert.Empty(t, minted.Password)
	}
	url := mint(t, r, Request{Type: TypeURL, Label: "Shared report (2026)!"})
	assert.Equal(t, "shared-report-2026", url.ID)
	assert.Regexp(t, `^/share/[0-9a-z]{24}$`, url.Value)

	generated := mint(t, r, Request{Type: TypeCredential, Label: "app-database"})
	assert.Regexp(t, `^svc-[a-z]+-example$`, generated.Username)
	assert.Regexp(t, `^[A-Z][a-z]+-[0-9A-Za-z]{16}-example$`, generated.Password)
	assert.Equal(t, []string{generated.Password}, mintedPattern.FindAllString("pass:"+generated.Password+"\n", -1))
	assert.Empty(t, generated.Value)
	assert.NotContains(t, fmt.Sprintf("%v %+v %#v %s", generated, generated, generated, generated), generated.Password)

	other := mint(t, r, Request{Type: TypeURL, Label: "日本語"})
	assert.Regexp(t, `^canary-[0-9a-f]{16}$`, other.ID)
	long := mint(t, r, Request{Type: TypeURL, Label: strings.Repeat("a", 62) + " b"})
	assert.Equal(t, strings.Repeat("a", 62), long.ID)
}

func TestMint_Refuses(t *testing.T) {
	r, _ := newRegistry(t)
	mint(t, r, Request{Type: TypeURL, Label: "taken label"})
	for _, label := range []string{"taken label", " taken label ", "Taken-Label"} {
		_, err := r.Mint(Request{Type: TypeAPIKey, Label: label})
		require.ErrorIs(t, err, ErrDuplicate, label)
	}
	place := Placement{Service: "ftp", Location: "/a"}
	for name, request := range map[string]Request{
		"type":               {Type: "beacon", Label: "a"},
		"no label":           {Type: TypeURL, Label: " "},
		"long label":         {Type: TypeURL, Label: strings.Repeat("a", 101)},
		"label with newline": {Type: TypeURL, Label: "a\nb"},
		"username of a url":  {Type: TypeURL, Label: "a", Username: "root"},
		"bad username":       {Type: TypeCredential, Label: "a", Username: "a b"},
		"empty placement":    {Type: TypeURL, Label: "a", Placements: []Placement{{Service: "ftp"}}},
		"many placements": {Type: TypeURL, Label: "a", Placements: []Placement{
			place, place, place, place, place, place, place, place, place, place, place,
			place, place, place, place, place, place, place, place, place, place,
		}},
	} {
		_, err := r.Mint(request)
		require.ErrorIs(t, err, ErrInvalid, name)
		require.ErrorIs(t, request.Check(), ErrInvalid, name)
	}
	assert.Len(t, r.List(), 1)

	for i := len(r.order); i < maxCanaries; i++ {
		r.order = append(r.order, &entry{ID: fmt.Sprint("filler-", i)})
	}
	_, err := r.Mint(Request{Type: TypeURL, Label: "one more"})
	assert.ErrorIs(t, err, ErrFull)
}

func TestRegistry_NeverHoldsValues(t *testing.T) {
	r, path := newRegistry(t)
	credential := mint(t, r, Request{
		Type: TypeCredential, Label: "app-database", Username: "dbadmin",
		Placements: []Placement{{Service: "ftp", Location: "/.env"}},
	})
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"})
	url := mint(t, r, Request{Type: TypeURL, Label: "report"})
	assert.Equal(t, "dbadmin", credential.Username)

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	list, err := json.Marshal(r.List())
	require.NoError(t, err)
	for _, output := range []string{readFile(t, path), string(list)} {
		assert.Contains(t, output, "app-database")
		for _, secret := range []string{credential.Password, "dbadmin", key.Value, url.Value, testKey} {
			assert.NotContains(t, output, secret)
		}
	}
	assert.NotContains(t, string(list), "nonce")
	assert.NotContains(t, string(list), "fingerprint")

	// Exactly the documented fields are stored.
	var file struct{ Canaries []map[string]any }
	require.NoError(t, json.Unmarshal([]byte(readFile(t, path)), &file))
	var fields []string
	for field := range file.Canaries[0] {
		fields = append(fields, field)
	}
	assert.ElementsMatch(t, []string{"id", "type", "label", "createdAt", "nonce", "fingerprint", "placements", "hitCount"}, fields)
}

func TestRegistry_Reopen(t *testing.T) {
	r, path := newRegistry(t)
	credential := mint(t, r, Request{Type: TypeCredential, Label: "app-database", Username: "dbadmin"})
	mint(t, r, Request{Type: TypeURL, Label: "old"})
	require.NoError(t, r.Revoke("old"))

	_, err := Open(path, mustKey(t, testKey))
	require.ErrorIs(t, err, ErrLocked, "one process at a time")
	require.NoError(t, r.Close())
	require.NoError(t, r.Close())
	_, err = r.Mint(Request{Type: TypeURL, Label: "late"})
	require.ErrorIs(t, err, ErrClosed)
	require.ErrorIs(t, r.Revoke("app-database"), ErrClosed)

	_, err = Open(path, mustKey(t, testKey+"-other"))
	require.ErrorContains(t, err, "another "+KeyEnv)

	again := openRegistry(t, path)
	assert.Equal(t, r.List(), again.List())
	value, found, err := again.ResolveCanary("app-database", bait.CanaryPassword)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, credential.Password, value)
	user, found, err := again.ResolveCanary("app-database", bait.CanaryUser)
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "dbadmin", user)
}

func TestRegistry_Revoke(t *testing.T) {
	r, path := newRegistry(t)
	changes := 0
	r.OnChange(func() { changes++ })
	minted := mint(t, r, Request{Type: TypeAPIKey, Label: "aws-key"})
	nonce, fingerprint := r.byID["aws-key"].Nonce, r.byID["aws-key"].Fingerprint
	require.Contains(t, readFile(t, path), nonce)

	require.ErrorIs(t, r.Revoke("nope"), ErrNotFound)
	require.NoError(t, r.Revoke("aws-key"))
	require.NoError(t, r.Revoke("aws-key"), "again")
	assert.Equal(t, 2, changes)
	assert.NotContains(t, readFile(t, path), nonce)
	assert.Contains(t, readFile(t, path), fingerprint)

	_, found, err := r.ResolveCanary("aws-key", bait.CanaryToken)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Equal(t, bait.ShapeAWSKey, r.CanaryShape("aws-key"))
	assert.Empty(t, r.CanaryShape("nope"))
	metadata, ok := r.lookup(minted.Value)
	require.True(t, ok, "a later use is still recognized")
	assert.NotNil(t, metadata.RevokedAt)
	_, err = r.Mint(Request{Type: TypeAPIKey, Label: "aws-key"})
	assert.ErrorIs(t, err, ErrDuplicate)
}

func TestRegistry_ResolveCanary(t *testing.T) {
	r, _ := newRegistry(t)
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"})
	credential := mint(t, r, Request{Type: TypeCredential, Label: "app-database"})
	for _, tc := range []struct {
		id    string
		field bait.CanaryField
		want  string
	}{
		{"internal-api", bait.CanaryToken, key.Value},
		{"internal-api", bait.CanaryUser, ""},
		{"internal-api", bait.CanaryPassword, ""},
		{"app-database", bait.CanaryToken, credential.Password},
		{"app-database", bait.CanaryPassword, credential.Password},
		{"app-database", bait.CanaryUser, credential.Username},
		{"unknown", bait.CanaryToken, ""},
	} {
		value, found, err := r.ResolveCanary(tc.id, tc.field)
		require.NoError(t, err)
		assert.Equal(t, tc.want, value, "%s %s", tc.id, tc.field)
		assert.Equal(t, tc.want != "", found)
	}
}

func TestRegistry_FailedSaveChangesNothing(t *testing.T) {
	r, path := newRegistry(t)
	mint(t, r, Request{Type: TypeURL, Label: "kept"})
	before := r.List()

	// A directory in place of the file cannot be replaced.
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.MkdirAll(filepath.Join(path, "child"), 0o700))
	_, err := r.Mint(Request{Type: TypeURL, Label: "lost"})
	require.ErrorContains(t, err, "saving the canary registry")
	require.Error(t, r.Revoke("kept"))
	assert.Equal(t, before, r.List())
	_, found, err := r.ResolveCanary("kept", bait.CanaryToken)
	require.NoError(t, err)
	assert.True(t, found)

	require.NoError(t, os.RemoveAll(path))
	mint(t, r, Request{Type: TypeURL, Label: "lost"})
}

func TestRegistry_Ensure(t *testing.T) {
	r, _ := newRegistry(t)
	tokens := []Request{{Type: TypeURL, Label: "one"}, {Type: TypeCredential, Label: "two"}}
	require.NoError(t, r.Ensure(tokens))
	require.NoError(t, r.Revoke("one"))
	require.NoError(t, r.Ensure(tokens))
	list := r.List()
	require.Len(t, list, 2)
	assert.NotNil(t, list[0].RevokedAt, "stays revoked")
	assert.ErrorContains(t, r.Ensure([]Request{{Type: TypeAPIKey, Label: "two"}}), "choose another label")
	assert.ErrorIs(t, r.Ensure([]Request{{Type: "x", Label: "three"}}), ErrInvalid)
}

func TestOpen_RefusesUnsafeFiles(t *testing.T) {
	r, path := newRegistry(t)
	mint(t, r, Request{Type: TypeURL, Label: "one"})
	require.NoError(t, r.Close())
	dir, valid := filepath.Dir(path), readFile(t, path)
	open := func() error {
		_, err := Open(path, mustKey(t, testKey))
		return err
	}

	changed := func(old, replacement string) string { return strings.Replace(valid, old, replacement, 1) }
	for _, tc := range []struct{ content, want string }{
		{"", "damaged"},
		{`{"version":2,"canaries":[]}`, "version 2"},
		{`{"version":1,"extra":true}`, "damaged"},
		{`{"version":1,"canaries":[]} {}`, "more than one document"},
		{`{"version":1,"canaries":[null]}`, "empty entry"},
		{changed(`"one"`, `"One"`), "not valid"},
		{changed(`"type": "url"`, `"type": "x"`), "type must be"},
		{changed(`"type": "url"`, `"type": "api_key"`), "another " + KeyEnv},
		{changed(`"nonce": "`, `"nonce": "x`), "another " + KeyEnv},
		{changed(`"hitCount": 0`, `"hitCount": -1`), "not valid"},
		{changed(`"fingerprint": "`, `"fingerprint": "x`), "not valid"},
	} {
		require.NoError(t, os.WriteFile(path, []byte(tc.content), 0o600))
		assert.ErrorContains(t, open(), tc.want, tc.content)
	}

	require.NoError(t, os.WriteFile(path, []byte(valid), 0o600))
	require.NoError(t, os.Chmod(path, 0o640))
	require.ErrorContains(t, open(), "0600")
	require.ErrorContains(t, PathCheck(path), "0600")

	target := filepath.Join(dir, "target.json")
	require.NoError(t, os.Rename(path, target))
	require.NoError(t, os.Chmod(target, 0o600))
	require.NoError(t, os.Symlink("target.json", path))
	require.ErrorContains(t, open(), "not a regular file")
	require.ErrorContains(t, PathCheck(path), "regular file")

	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Chmod(dir, 0o750))
	require.ErrorContains(t, open(), "remove group and other access")
	require.ErrorContains(t, PathCheck(path), "remove group and other access")
}

func TestPathCheck(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, PathCheck(filepath.Join(dir, "canaries", "registry.json"), "", filepath.Join(dir, "quarantine")))
	assert.ErrorContains(t, PathCheck(filepath.Join(dir, "quarantine", "registry.json"), filepath.Join(dir, "quarantine")), "must not be inside")
	assert.Error(t, PathCheck(" "))
	assert.Error(t, PathCheck(dir+"/"))
}

func TestCredential_DamagedUsername(t *testing.T) {
	key := mustKey(t, testKey)
	nonce, err := key.newNonce("one", "root")
	require.NoError(t, err)
	_, err = key.username("two", nonce)
	require.ErrorContains(t, err, "cannot be opened")
	_, err = key.username("one", nonce+"!")
	assert.ErrorContains(t, err, "damaged")
}
