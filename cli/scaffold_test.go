package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execScaffold(args ...string) (string, error) {
	cmd := newScaffoldCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestScaffold_IsRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"scaffold"})
	require.NoError(t, err)
	assert.Equal(t, "scaffold", cmd.Name())
}

func TestScaffold_List(t *testing.T) {
	out, err := execScaffold("--list")
	require.NoError(t, err)
	for _, want := range []string{"web-stack: ", "database: ", "devops: ", "enterprise: ", "  http-2375-docker-api.yaml\n"} {
		assert.Contains(t, out, want)
	}
}

func TestScaffold_WritesProfile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "decoys")
	out, err := execScaffold("--profile", "devops", "--out", dir)
	require.NoError(t, err)
	assert.Contains(t, out, "Wrote 5 service(s)")
	_, err = os.Stat(filepath.Join(dir, "http-8080-jenkins.yaml"))
	require.NoError(t, err)

	_, err = execScaffold("--profile", "devops", "--out", dir)
	require.ErrorContains(t, err, "refusing to overwrite")
	_, err = execScaffold("--profile", "devops", "--out", dir, "--force")
	require.NoError(t, err)
}

func TestScaffold_InvalidArguments(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"nothing":         {},
		"no out":          {"--profile", "devops"},
		"no profile":      {"--out", dir},
		"unknown profile": {"--profile", "../devops", "--out", dir},
		"extra argument":  {"devops"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := execScaffold(args...)
			require.Error(t, err)
		})
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
