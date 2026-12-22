package artifacts

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func testQuarantine(t *testing.T, maxTotal int64) (*quarantine, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "quarantine")
	q, err := openQuarantine(dir, maxTotal)
	require.NoError(t, err)
	t.Cleanup(q.close)
	return q, dir
}

func testSample(data string) Sample {
	return Sample{
		Origin: Origin{Protocol: "HTTP", Service: "test", ServiceAddress: ":8080", SessionID: "session-1", SourceIP: "192.0.2.10"},
		Source: SourceHTTPUpload,
		Data:   []byte(data),
	}
}

func put(t *testing.T, q *quarantine, sample Sample) (outcome, digest) {
	t.Helper()
	d := computeDigest(sample.Data)
	result, err := q.put(d, sample)
	require.NoError(t, err)
	return result, d
}

func readMetadata(t *testing.T, dir, sha string) Metadata {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, sha+".json"))
	require.NoError(t, err)
	var metadata Metadata
	require.NoError(t, json.Unmarshal(data, &metadata))
	return metadata
}

func TestQuarantine_Permissions(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	result, d := put(t, q, testSample("#!/bin/sh\necho synthetic\n"))
	assert.Equal(t, outcomeStored, result)

	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o700), info.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
		info, err := entry.Info()
		require.NoError(t, err)
		assert.True(t, info.Mode().IsRegular())
		assert.Equal(t, fs.FileMode(0o400), info.Mode().Perm(), entry.Name())
		assert.Zero(t, info.Mode().Perm()&0o111, "no executable bit on %s", entry.Name())
	}
	assert.Equal(t, []string{d.SHA256, d.SHA256 + ".json"}, names)

	stored, err := os.ReadFile(filepath.Join(dir, d.SHA256))
	require.NoError(t, err)
	assert.Equal(t, "#!/bin/sh\necho synthetic\n", string(stored))
}

func TestQuarantine_Metadata(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	q.now = func() time.Time { return now }

	sample := testSample("payload")
	sample.Name = "../../etc/cron.d/\x1b[2Jevil\u202egpj.sh"
	sample.ContentType = "image/png"
	sample.URLs = []string{"http://192.0.2.1/a"}
	sample.Truncated = true
	_, d := put(t, q, sample)

	metadata := readMetadata(t, dir, d.SHA256)
	assert.Equal(t, 1, metadata.SchemaVersion)
	assert.Equal(t, d.SHA256, metadata.SHA256)
	assert.Equal(t, d.MD5, metadata.MD5)
	assert.Equal(t, d.SSDeep, metadata.SSDeep)
	assert.Equal(t, int64(7), metadata.Size)
	assert.Equal(t, "text/plain", metadata.MimeType)
	assert.True(t, metadata.Truncated)
	assert.Equal(t, now, metadata.FirstSeen)
	assert.Equal(t, now, metadata.LastSeen)
	assert.Equal(t, []Observation{{
		Time:                 now,
		Source:               SourceHTTPUpload,
		Protocol:             "HTTP",
		Service:              "test",
		ServiceAddress:       ":8080",
		SessionID:            "session-1",
		SourceIP:             "192.0.2.10",
		UntrustedName:        "../../etc/cron.d/\uFFFD[2Jevil\uFFFDgpj.sh",
		UntrustedContentType: "image/png",
		URLs:                 []string{"http://192.0.2.1/a"},
	}}, metadata.Observations)
}

func TestQuarantine_HostileNamesStayInside(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	for n, name := range []string{"../escape", "/etc/passwd", "a/b/c", "..", "", strings.Repeat("x", 10_000), "nul\x00byte"} {
		sample := testSample(fmt.Sprintf("payload %d", n))
		sample.Name = name
		_, d := put(t, q, sample)
		assert.LessOrEqual(t, len(readMetadata(t, dir, d.SHA256).Observations[0].UntrustedName), maxLabelBytes)
	}

	outside, err := os.ReadDir(filepath.Dir(dir))
	require.NoError(t, err)
	assert.Len(t, outside, 1, "only the quarantine itself")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 14)
	for _, entry := range entries {
		assert.Regexp(t, `^[0-9a-f]{64}(\.json)?$`, entry.Name())
	}
}

func TestQuarantine_Deduplicates(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	q.now = func() time.Time { return now }

	sample := testSample("same")
	sample.Truncated = true
	first, d := put(t, q, sample)
	used := q.used
	start := now
	for n := 2; n <= 30; n++ {
		now = now.Add(time.Minute)
		again := testSample("same")
		again.SessionID = fmt.Sprintf("session-%d", n)
		result, _ := put(t, q, again)
		assert.Equal(t, outcomeDuplicate, result)
	}
	assert.Equal(t, outcomeStored, first)

	metadata := readMetadata(t, dir, d.SHA256)
	assert.Equal(t, start, metadata.FirstSeen)
	assert.Equal(t, now, metadata.LastSeen)
	assert.Equal(t, int64(30), metadata.TimesSeen)
	assert.False(t, metadata.Truncated, "captured in full once")
	require.Len(t, metadata.Observations, maxObservations)
	assert.Equal(t, "session-1", metadata.Observations[0].SessionID)
	assert.Equal(t, "session-22", metadata.Observations[1].SessionID)
	assert.Equal(t, "session-30", metadata.Observations[maxObservations-1].SessionID)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 2)

	require.NoError(t, q.scan())
	assert.GreaterOrEqual(t, q.used, used)
}

func TestQuarantine_TotalLimit(t *testing.T) {
	// Room for one artifact and its sidecar, one block each.
	q, dir := testQuarantine(t, 2*blockSize)
	now := time.Now()
	q.now = func() time.Time { return now }
	q.scanned = now

	_, kept := put(t, q, testSample("first"))

	second := testSample("second")
	result, err := q.put(computeDigest(second.Data), second)
	require.ErrorIs(t, err, errQuarantineFull)
	assert.Equal(t, outcomeNotStored, result)
	assert.NoFileExists(t, filepath.Join(dir, computeDigest(second.Data).SHA256))

	// Content that is already stored still counts as stored.
	result, _ = put(t, q, testSample("first"))
	assert.Equal(t, outcomeDuplicate, result)

	// Space freed by the operator is noticed after a while.
	require.NoError(t, os.Remove(filepath.Join(dir, kept.SHA256)))
	require.NoError(t, os.Remove(filepath.Join(dir, kept.SHA256+".json")))
	_, err = q.put(computeDigest(second.Data), second)
	require.ErrorIs(t, err, errQuarantineFull)
	now = now.Add(rescanInterval)
	result, _ = put(t, q, second)
	assert.Equal(t, outcomeStored, result)
}

func TestQuarantine_CountsExistingFiles(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	put(t, q, testSample("one"))
	used := q.used
	assert.Equal(t, int64(2*blockSize), used)

	left := filepath.Join(dir, tempPrefix+"left")
	require.NoError(t, os.WriteFile(left, []byte("x"), 0o400))
	old := time.Now().Add(-2 * staleTempAge)
	require.NoError(t, os.Chtimes(left, old, old))
	reopened, err := openQuarantine(dir, 1<<20)
	require.NoError(t, err)
	defer reopened.close()
	assert.Equal(t, used, reopened.used)
	assert.NoFileExists(t, left)

	// Another process may still be writing a recent one.
	recent := filepath.Join(dir, tempPrefix+"recent")
	require.NoError(t, os.WriteFile(recent, []byte("x"), 0o400))
	again, err := openQuarantine(dir, 1<<20)
	require.NoError(t, err)
	defer again.close()
	assert.FileExists(t, recent)
}

func TestQuarantine_RefusesLinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("untouched"), 0o600))

	t.Run("artifact", func(t *testing.T) {
		q, dir := testQuarantine(t, 1<<20)
		sample := testSample("payload")
		d := computeDigest(sample.Data)
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, d.SHA256)))
		result, err := q.put(d, sample)
		require.ErrorIs(t, err, errUnsafeEntry)
		assert.Equal(t, outcomeNotStored, result)
	})
	t.Run("sidecar", func(t *testing.T) {
		q, dir := testQuarantine(t, 1<<20)
		sample := testSample("payload")
		d := computeDigest(sample.Data)
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, d.SHA256+".json")))
		result, err := q.put(d, sample)
		require.ErrorIs(t, err, errUnsafeEntry)
		assert.Equal(t, outcomeNotStored, result)
	})
	t.Run("directory", func(t *testing.T) {
		target := t.TempDir()
		require.NoError(t, os.Chmod(target, 0o700))
		link := filepath.Join(t.TempDir(), "link")
		require.NoError(t, os.Symlink(target, link))
		_, err := openQuarantine(link, 1<<20)
		assert.ErrorContains(t, err, "must be a directory")
	})

	content, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(content))
}

func TestOpenQuarantine_RefusesUnsafeDirectories(t *testing.T) {
	t.Run("open to others", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "open")
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o755))
		_, err := openQuarantine(dir, 1<<20)
		assert.ErrorContains(t, err, "remove group and other access")
	})
	t.Run("file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		require.NoError(t, os.WriteFile(file, nil, 0o600))
		_, err := openQuarantine(file, 1<<20)
		assert.Error(t, err)
	})
}

func TestQuarantine_DamagedSidecarIsReplaced(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	sample := testSample("payload")
	d := computeDigest(sample.Data)
	require.NoError(t, os.WriteFile(filepath.Join(dir, d.SHA256+".json"), []byte("{broken"), 0o600))

	result, _ := put(t, q, sample)
	assert.Equal(t, outcomeStored, result)
	assert.Equal(t, int64(1), readMetadata(t, dir, d.SHA256).TimesSeen)
}

func TestQuarantine_ErrorsAfterClose(t *testing.T) {
	q, _ := testQuarantine(t, 1<<20)
	q.close()
	sample := testSample("payload")
	result, err := q.put(computeDigest(sample.Data), sample)
	assert.Error(t, err)
	assert.Equal(t, outcomeNotStored, result)
	assert.Error(t, q.write("name", nil))
	assert.Error(t, q.scan())
}
