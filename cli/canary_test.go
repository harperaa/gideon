package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execCanary(args ...string) (string, error) {
	cmd := newCanaryCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// useRegistry points the core configuration at a registry of the test.
func useRegistry(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	previous := rootConfCore
	rootConfCore = filepath.Join(dir, "missing.yaml")
	t.Cleanup(func() { rootConfCore = previous })
	registry := filepath.Join(dir, "canaries", "registry.json")
	t.Setenv("GIDEON_CANARIES_REGISTRY", registry)
	t.Setenv(canary.KeyEnv, strings.Repeat("synthetic-", 4))
	return registry
}

func TestCanary_IsRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"canary", "mint"})
	require.NoError(t, err)
	assert.Equal(t, "mint", cmd.Name())
	help, err := execCanary()
	require.NoError(t, err)
	assert.Contains(t, help, "mint")
}

func TestCanaryMint(t *testing.T) {
	registry := useRegistry(t)
	out, err := execCanary("mint", "--type", "credential", "--label", "app-database", "--username", "dbadmin",
		"--service", "ftp", "--location", "/.env")
	require.NoError(t, err)
	var minted canary.Minted
	require.NoError(t, json.Unmarshal([]byte(out), &minted))
	assert.Equal(t, "app-database", minted.ID)
	assert.Equal(t, "dbadmin", minted.Username)
	assert.NotEmpty(t, minted.Password)
	assert.Equal(t, []canary.Placement{{Service: "ftp", Location: "/.env"}}, minted.Placements)

	stored, err := os.ReadFile(registry)
	require.NoError(t, err)
	assert.Contains(t, string(stored), "app-database")
	assert.NotContains(t, string(stored), minted.Password)
	assert.NotContains(t, string(stored), "dbadmin")

	out, err = execCanary("mint", "--type", "url", "--label", "app-database")
	require.ErrorIs(t, err, canary.ErrDuplicate)
	assert.NotContains(t, out, "/share/")
}

func TestCanaryMint_Errors(t *testing.T) {
	registry := useRegistry(t)
	for want, args := range map[string][]string{
		"type must be": {"mint", "--label", "a"},
		"label must":   {"mint", "--type", "url"},
		"placement":    {"mint", "--type", "url", "--label", "a", "--service", "ftp"},
	} {
		_, err := execCanary(args...)
		assert.ErrorContains(t, err, want)
	}
	valid := []string{"mint", "--type", "url", "--label", "a"}

	key, err := canary.KeyFromEnv()
	require.NoError(t, err)
	running, err := canary.Open(registry, key)
	require.NoError(t, err)
	_, err = execCanary(valid...)
	require.ErrorIs(t, err, canary.ErrLocked)
	require.NoError(t, running.Close())

	t.Setenv("GIDEON_ARTIFACTS_DIRECTORY", filepath.Dir(registry))
	_, err = execCanary(valid...)
	require.ErrorContains(t, err, "must not be inside")
	t.Setenv("GIDEON_ARTIFACTS_DIRECTORY", "")
	t.Setenv(canary.KeyEnv, "short")
	_, err = execCanary(valid...)
	require.ErrorContains(t, err, "too short")
	t.Setenv("GIDEON_CANARIES_ENABLED", "maybe")
	_, err = execCanary(valid...)
	assert.ErrorContains(t, err, "reading core config")
}
