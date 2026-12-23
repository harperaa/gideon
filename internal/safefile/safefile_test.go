package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func openRoot(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	t.Cleanup(func() { root.Close() })
	return root, dir
}

func TestIsSHA256(t *testing.T) {
	assert.True(t, IsSHA256(strings.Repeat("0a", 32)))
	for _, name := range []string{"", "abc", strings.Repeat("0A", 32), strings.Repeat("0g", 32), strings.Repeat("0a", 33), "../" + strings.Repeat("a", 61)} {
		assert.False(t, IsSHA256(name), name)
	}
}

func TestReadRegular(t *testing.T) {
	root, dir := openRoot(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), []byte("12345"), 0o600))

	data, err := ReadRegular(root, "file", 5)
	require.NoError(t, err)
	assert.Equal(t, "12345", string(data))
	_, err = ReadRegular(root, "file", 4)
	require.ErrorIs(t, err, ErrTooLarge)

	require.NoError(t, os.Symlink("file", filepath.Join(dir, "link")))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "dir"), 0o700))
	for _, name := range []string{"link", "dir"} {
		_, err = ReadRegular(root, name, 5)
		require.ErrorIs(t, err, ErrNotRegular, name)
	}
	_, err = ReadRegular(root, "missing", 5)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = ReadRegular(root, "../outside", 5)
	require.Error(t, err)
}

func TestWriteAtomic_ReplacesLinks(t *testing.T) {
	root, dir := openRoot(t)
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("untouched"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "report")))

	require.NoError(t, WriteAtomic(root, "report", []byte("new"), 0o600))
	data, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(data))
	info, err := os.Lstat(filepath.Join(dir, "report"))
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())

	// A directory cannot be replaced: nothing is left behind.
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "taken", "child"), 0o700))
	require.Error(t, WriteAtomic(root, "taken", []byte("new"), 0o600))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 2)
}

func TestCheckPrivateDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir")
	require.Error(t, CheckPrivateDir(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, CheckPrivateDir(dir))
	require.NoError(t, os.Symlink(dir, dir+"-link"))
	require.ErrorContains(t, CheckPrivateDir(dir+"-link"), "must be a directory")
	require.NoError(t, os.Chmod(dir, 0o750))
	require.ErrorContains(t, CheckPrivateDir(dir), "remove group and other access")
}

func TestCheckExecutable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wrapper")
	require.ErrorContains(t, CheckExecutable("wrapper"), "absolute")
	require.ErrorContains(t, CheckExecutable(dir+"/../wrapper"), "clean")
	require.ErrorContains(t, CheckExecutable(path), "does not exist")
	require.ErrorContains(t, CheckExecutable(dir), "regular file")

	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"), 0o600))
	require.ErrorContains(t, CheckExecutable(path), "not executable")
	require.NoError(t, os.Chmod(path, 0o755))
	require.NoError(t, CheckExecutable(path))
	for _, mode := range []os.FileMode{0o775, 0o757} {
		require.NoError(t, os.Chmod(path, mode))
		require.ErrorContains(t, CheckExecutable(path), "remove write access")
	}

	open := filepath.Join(dir, "open")
	require.NoError(t, os.Mkdir(open, 0o700))
	require.NoError(t, os.Chmod(open, 0o777))
	inside := filepath.Join(open, "wrapper")
	require.NoError(t, os.WriteFile(inside, []byte("#!/bin/sh\n"), 0o700))
	require.ErrorContains(t, CheckExecutable(inside), "everybody can write")
}

func TestOverlap(t *testing.T) {
	dir := t.TempDir()
	quarantine := filepath.Join(dir, "quarantine")
	require.NoError(t, os.Mkdir(quarantine, 0o700))
	require.NoError(t, os.Symlink(quarantine, filepath.Join(dir, "link")))

	for path, want := range map[string]bool{
		quarantine:                             true,
		dir:                                    true,
		filepath.Join(quarantine, "a", "b"):    true,
		filepath.Join(dir, "link", "reports"):  true,
		filepath.Join(dir, "reports"):          false,
		filepath.Join(dir, "quarantine-other"): false,
	} {
		got, err := Overlap(quarantine, path)
		require.NoError(t, err)
		assert.Equal(t, want, got, path)

		inside, err := Inside(quarantine, path)
		require.NoError(t, err)
		assert.Equal(t, want && path != dir, inside, path)
	}
}
