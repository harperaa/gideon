package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execAnalyze(ctx context.Context, args ...string) (string, error) {
	cmd := newAnalyzeCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	return out.String(), err
}

// syntheticQuarantine returns a quarantine with one harmless artifact.
func syntheticQuarantine(t *testing.T) (dir, name string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "quarantine")
	require.NoError(t, os.Mkdir(dir, 0o700))
	content := []byte("#!/bin/sh\necho synthetic sample\n")
	hash := sha256.Sum256(content)
	name = hex.EncodeToString(hash[:])
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), content, 0o400))
	metadata := fmt.Sprintf(`{"schemaVersion":1,"sha256":%q,"mimeType":"text/plain","observations":[{"source":"http_upload"}]}`, name)
	require.NoError(t, os.WriteFile(filepath.Join(dir, name+".json"), []byte(metadata), 0o400))
	return dir, name
}

func TestAnalyze_IsRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"analyze"})
	require.NoError(t, err)
	assert.Equal(t, "analyze", cmd.Name())
}

func TestAnalyze_Once(t *testing.T) {
	quarantine, name := syntheticQuarantine(t)
	reports := filepath.Join(t.TempDir(), "reports")

	out, err := execAnalyze(t.Context(), "--once", "--quarantine", quarantine, "--reports", reports)
	require.NoError(t, err)
	assert.Equal(t, "Wrote 1 report(s)\n", out)
	assert.FileExists(t, filepath.Join(reports, name+".json"))

	// The second run gets the directories from the environment.
	t.Setenv("GIDEON_ARTIFACTS_DIRECTORY", quarantine)
	t.Setenv("GIDEON_ANALYSIS_REPORTS_DIRECTORY", reports)
	out, err = execAnalyze(t.Context(), "--once")
	require.NoError(t, err)
	assert.Equal(t, "Wrote 0 report(s)\n", out, "an artifact is analyzed once")
}

func TestAnalyze_RunsUntilCanceled(t *testing.T) {
	quarantine, _ := syntheticQuarantine(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := execAnalyze(ctx, "--quarantine", quarantine, "--reports", filepath.Join(t.TempDir(), "reports"))
	assert.NoError(t, err)
}

func TestAnalyze_InvalidArguments(t *testing.T) {
	quarantine, _ := syntheticQuarantine(t)
	reports := filepath.Join(t.TempDir(), "reports")
	for name, args := range map[string][]string{
		"missing quarantine":        {"--once", "--quarantine", filepath.Join(quarantine, "none"), "--reports", reports},
		"reports in the quarantine": {"--once", "--quarantine", quarantine, "--reports", filepath.Join(quarantine, "reports")},
		"missing rules":             {"--once", "--quarantine", quarantine, "--reports", reports, "--rules", filepath.Join(quarantine, "none")},
		"zero timeout":              {"--once", "--quarantine", quarantine, "--reports", reports, "--timeout", "0s"},
		"extra argument":            {"sample"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := execAnalyze(t.Context(), args...)
			assert.Error(t, err)
		})
	}
	assert.NoDirExists(t, filepath.Join(quarantine, "reports"))
}
