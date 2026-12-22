package artifacts

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReader_ReadsWithoutChanging(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	_, d := put(t, q, testSample("payload"))
	// Another process may be writing right now.
	require.NoError(t, os.WriteFile(filepath.Join(dir, tempPrefix+"other"), []byte("x"), 0o400))
	before, err := os.ReadDir(dir)
	require.NoError(t, err)

	r, err := OpenReader(dir)
	require.NoError(t, err)
	defer r.Close()

	hashes, err := r.List()
	require.NoError(t, err)
	assert.Equal(t, []string{d.SHA256}, hashes)
	metadata, err := r.Metadata(d.SHA256)
	require.NoError(t, err)
	assert.Equal(t, d.SHA256, metadata.SHA256)
	var out bytes.Buffer
	require.NoError(t, r.CopyTo(&out, d.SHA256))
	assert.Equal(t, "payload", out.String())

	after, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, after, len(before))
}

func TestReader_RefusesUnknownAndDamaged(t *testing.T) {
	q, dir := testQuarantine(t, 1<<20)
	_, d := put(t, q, testSample("payload"))
	r, err := OpenReader(dir)
	require.NoError(t, err)
	defer r.Close()

	for _, hash := range []string{strings.Repeat("0", 64), "../" + d.SHA256, "", d.SHA256 + sidecarSuffix} {
		_, err := r.Metadata(hash)
		require.ErrorIs(t, err, ErrNotFound, hash)
		require.ErrorIs(t, r.CopyTo(&bytes.Buffer{}, hash), ErrNotFound, hash)
	}

	path := filepath.Join(dir, d.SHA256)
	require.NoError(t, os.Chmod(path, 0o600))
	require.NoError(t, os.WriteFile(path, []byte("changed"), 0o600))
	require.ErrorContains(t, r.CopyTo(&bytes.Buffer{}, d.SHA256), "does not match")
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Symlink("/dev/zero", path))
	require.Error(t, r.CopyTo(&bytes.Buffer{}, d.SHA256))

	sidecar := path + sidecarSuffix
	require.NoError(t, os.Remove(sidecar))
	for _, content := range []string{"{", "{}", `{"schemaVersion":1,"sha256":"other"}`} {
		require.NoError(t, os.WriteFile(sidecar, []byte(content), 0o600))
		_, err := r.Metadata(d.SHA256)
		require.Error(t, err, content)
	}
}

func TestReader_RefusesOpenDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quarantine")
	_, err := OpenReader(dir)
	require.Error(t, err)
	require.NoDirExists(t, dir)
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o755))
	_, err = OpenReader(dir)
	require.ErrorContains(t, err, "remove group and other access")
}

func TestQuarantine_SharedWithAnotherProcess(t *testing.T) {
	first, dir := testQuarantine(t, 4*blockSize)
	now := time.Now()
	first.now = func() time.Time { return now }
	first.scanned = now

	second, err := openQuarantine(dir, 4*blockSize)
	require.NoError(t, err)
	defer second.close()
	put(t, second, testSample("one"))
	put(t, second, testSample("two"))

	// The first one notices what the second one stored, although it has room by
	// its own count.
	now = now.Add(rescanInterval)
	third := testSample("three")
	_, err = first.put(computeDigest(third.Data), third)
	require.ErrorIs(t, err, errQuarantineFull)
}
