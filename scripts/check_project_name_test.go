// Package scripts tests the checks of the Verify workflow.
package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func runNameCheck(t *testing.T, dir string) (string, error) {
	t.Helper()
	script, err := filepath.Abs("check-project-name.sh")
	require.NoError(t, err)
	command := exec.Command("sh", script)
	command.Dir = dir
	output, err := command.CombinedOutput()
	return string(output), err
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	command := exec.Command("git", args...)
	command.Dir = dir
	output, err := command.CombinedOutput()
	require.NoError(t, err, string(output))
}

func TestProjectName_AcceptsThisRepository(t *testing.T) {
	if _, err := os.Stat(filepath.Join("..", ".git")); err != nil {
		t.Skip("not a Git checkout")
	}
	output, err := runNameCheck(t, ".")
	assert.NoError(t, err, output)
}

func TestProjectName_FindsBothSpellings(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	// Joined here, so this file does not match the check.
	name, misspelled := "Beel"+"zebub", "beel"+"sebub"
	for path, test := range map[string]struct {
		content string
		allowed bool
	}{
		"LICENSE":            {name + " and " + misspelled, true},
		"docs/LICENSE":       {name, false},
		"NOTICE":             {name, false},
		"README.md":          {"about " + name, false},
		"chart/values.yaml":  {misspelled + "ServiceConfigs: |\n", false},
		"chart/config.yaml":  {"{{ .Values." + misspelled + "ServiceConfigs }}\n", false},
		misspelled + ".yaml": {"x", false},
		"other.yaml":         {"serviceConfigs: |\n", true},
	} {
		t.Run(path, func(t *testing.T) {
			repo := t.TempDir()
			git(t, repo, "init", "-q")
			file := filepath.Join(repo, filepath.FromSlash(path))
			require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
			require.NoError(t, os.WriteFile(file, []byte(test.content), 0o600))
			git(t, repo, "add", "-f", path)
			output, err := runNameCheck(t, repo)
			if test.allowed {
				assert.NoError(t, err, output)
				return
			}
			require.Error(t, err)
			assert.Contains(t, output, "former project name")
		})
	}
}
