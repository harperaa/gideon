package canary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const roomyLog = 1 << 20

func keepHits(t *testing.T, r *Registry, maxBytes int64) {
	t.Helper()
	require.NoError(t, r.KeepHits(maxBytes))
}

// echo uses values in commands, and waits until they are recorded.
func echo(t *testing.T, r *Registry, values ...string) []string {
	t.Helper()
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)
	for _, value := range values {
		d.Command(testOrigin, "echo "+value)
	}
	d.Close(10 * time.Second)
	var severities []string
	for _, event := range tr.all() {
		severities = append(severities, event.Severity)
	}
	return severities
}

func TestHitLog_SurvivesRestart(t *testing.T) {
	const source = `{{fakePassword "db"}}`
	r, path := newRegistry(t)
	keepHits(t, r, roomyLog)
	minted := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api", Placements: []Placement{{Service: "ftp", Location: "/.env"}}})
	secret := baitFile(t, r, "test", source)
	secretID := r.ListBait()[0].ID
	stale := readFile(t, path)
	echo(t, r, minted.Value, minted.Value, secret)
	before, err := r.Hits("internal-api", maxHits)
	require.NoError(t, err)
	require.NoError(t, r.Close())

	logPath := path + ".hits.ndjson"
	info, err := os.Stat(logPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	info, err = os.Stat(filepath.Dir(logPath))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	stored := readFile(t, logPath)
	assert.Equal(t, 3, strings.Count(stored, "\n"))
	for _, value := range []string{minted.Value, secret, testKey} {
		assert.NotContains(t, stored, value)
	}

	// The registry of before the hits, as after a crash.
	require.NoError(t, os.WriteFile(path, []byte(stale), 0o600))
	again := openRegistry(t, path)
	keepHits(t, again, roomyLog)
	baitFile(t, again, "test", source)
	for id, want := range map[string]int{"internal-api": 2, secretID: 1} {
		metadata, err := again.Get(id)
		require.NoError(t, err)
		assert.Equal(t, want, metadata.HitCount, id)
		assert.NotNil(t, metadata.LastHitAt, id)
		hits, err := again.Hits(id, maxHits)
		require.NoError(t, err)
		assert.Len(t, hits, want, id)
	}
	after, err := again.Hits("internal-api", maxHits)
	require.NoError(t, err)
	assert.Equal(t, before, after)

	assert.Equal(t, []string{"critical"}, echo(t, again, minted.Value))
	after, err = again.Hits("internal-api", 1)
	require.NoError(t, err)
	assert.Equal(t, 3, after[0].Canary.HitCount)
	assert.False(t, after[0].Canary.FirstHit)
	require.NoError(t, again.Close())
	assert.Contains(t, readFile(t, path), `"hitCount": 3`)
}

func TestHitLog_IsOptional(t *testing.T) {
	r, path := newRegistry(t)
	minted := mint(t, r, Request{Type: TypeURL, Label: "one"})
	d := newDetector(t, r, roomy, &recorder{})
	d.HTTP(testOrigin, HTTPRequest{Path: minted.Value})
	d.Close(10 * time.Second)
	assert.NoFileExists(t, path+hitLogSuffix)
	assert.Error(t, r.KeepHits(0))
}

func TestHitLog_RotatesOnce(t *testing.T) {
	r, path := newRegistry(t)
	const limit = 2000
	keepHits(t, r, limit)
	minted := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"})
	values := make([]string, 50)
	for i := range values {
		values[i] = minted.Value
	}
	echo(t, r, values...)
	require.NoError(t, r.Close())

	current, older := readFile(t, path+hitLogSuffix), readFile(t, path+hitLogSuffix+rotatedSuffix)
	assert.LessOrEqual(t, len(current), limit)
	assert.LessOrEqual(t, len(older), limit)
	entries, err := os.ReadDir(filepath.Dir(path))
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	assert.ElementsMatch(t, []string{
		"registry.json", "registry.json.lock", "registry.json.hits.ndjson", "registry.json.hits.ndjson.1",
	}, names)

	again := openRegistry(t, path)
	keepHits(t, again, limit)
	hits, err := again.Hits("internal-api", maxHits)
	require.NoError(t, err)
	require.Len(t, hits, strings.Count(current, "\n")+strings.Count(older, "\n"))
	for i, hit := range hits {
		assert.Equal(t, 50-i, hit.Canary.HitCount, "the newest first, without a gap between the files")
	}
}

func TestHitLog_FailedRotation(t *testing.T) {
	r, path := newRegistry(t)
	keepHits(t, r, 1)
	hit := Hit{DateTime: "2026-01-01T00:00:00Z"}
	require.NoError(t, r.keep(hit), "one hit always fits")

	// A directory cannot be replaced.
	blocked := path + hitLogSuffix + rotatedSuffix
	require.NoError(t, os.MkdirAll(filepath.Join(blocked, "child"), 0o700))
	require.Error(t, r.keep(hit))
	require.Error(t, r.keep(hit))
	require.NoError(t, r.syncHits())
	require.NoError(t, os.RemoveAll(blocked))
	require.NoError(t, r.keep(hit))
	assert.Equal(t, 1, strings.Count(readFile(t, path+hitLogSuffix), "\n"))
	assert.FileExists(t, blocked)

	require.NoError(t, r.Close())
	assert.ErrorIs(t, r.keep(hit), ErrClosed)
}

func TestHitLog_SkipsWhatDoesNotFit(t *testing.T) {
	r, path := newRegistry(t)
	mint(t, r, Request{Type: TypeURL, Label: "one"})
	require.NoError(t, r.Close())
	line := func(id, canaryType, at, count string) string {
		return `{"DateTime":"` + at + `","Canary":{"CanaryID":"` + id + `","Type":"` + canaryType + `","HitCount":` + count + `}}`
	}
	const later = "2100-01-01T00:00:00Z"
	content := strings.Join([]string{
		line("one", "url", later, "4"),
		"",
		"not JSON",
		line("one", "url", "yesterday", "9"),
		line("one", "url", later, "0"),
		line("one", "api_key", later, "9"),
		line("one", "url", "2001-01-01T00:00:00Z", "9"), // before it was minted
		line("other", "url", later, "9"),
		line("one", "bait", later, "9"),
		line("bait-Token", "bait", later, "9"),
		`{"DateTime":"2100-01`, // a crash while writing
	}, "\n")
	require.NoError(t, os.WriteFile(path+hitLogSuffix, []byte(content), 0o600))

	again := openRegistry(t, path)
	keepHits(t, again, roomyLog)
	metadata, err := again.Get("one")
	require.NoError(t, err)
	assert.Equal(t, 4, metadata.HitCount)
	hits, err := again.Hits("one", maxHits)
	require.NoError(t, err)
	assert.Len(t, hits, 1)
	assert.Empty(t, again.baitHits)

	// The next hit starts a line of its own.
	require.NoError(t, again.keep(hits[0]))
	require.NoError(t, again.Close())
	assert.Contains(t, readFile(t, path+hitLogSuffix), "\"2100-01\n{\"DateTime\":\""+later)
}

func TestHitLog_RefusesUnsafeFiles(t *testing.T) {
	for _, suffix := range []string{hitLogSuffix, hitLogSuffix + rotatedSuffix} {
		r, path := newRegistry(t)
		file := path + suffix
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		require.NoError(t, os.Chmod(file, 0o640))
		require.ErrorContains(t, r.KeepHits(roomyLog), "0600")
		require.NoError(t, os.Remove(file))
		require.NoError(t, os.Symlink("registry.json", file))
		require.ErrorContains(t, r.KeepHits(roomyLog), "not a regular file")
	}
}
