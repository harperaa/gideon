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

func TestProjectName_AllowsOneCreditPerReadme(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	name, slug, misspelled := "Beel"+"zebub", "beel"+"zebub", "beel"+"sebub"
	link := "[" + name + "](https://github.com/" + slug + "-labs/" + slug + ")"
	credit := "Built on " + link + " by the " + name + " Labs team.\n"
	for title, test := range map[string]struct {
		path    string
		content string
		allowed bool
	}{
		"credit in the README":        {"README.md", "# Gideon\n\n" + credit, true},
		"credit in a translation":     {"docs/readme/README.pt-BR.md", credit, true},
		"second credit":               {"README.md", credit + "\n" + credit, false},
		"second mention":              {"README.md", credit + "\nAbout " + name + ".\n", false},
		"mention before the credit":   {"README.md", "About " + name + ".\n\n" + credit, false},
		"second mention, same line":   {"README.md", "Like " + name + ": " + credit, false},
		"second link, same line":      {"README.md", link + " " + credit, false},
		"misspelling":                 {"README.md", credit + "\n" + misspelled + "\n", false},
		"misspelling, same line":      {"README.md", misspelled + " " + credit, false},
		"other link target":           {"README.md", "[" + name + "](https://example.com/" + slug + ")\n", false},
		"longer link target":          {"README.md", "[" + name + "](https://github.com/" + slug + "-labs/" + slug + "/issues)\n", false},
		"credit in another document":  {"docs/index.md", credit, false},
		"credit in a nested README":   {"docs/README.md", credit, false},
		"credit below docs/readme":    {"docs/readme/README.d/x.md", credit, false},
		"credit in a file of its own": {"NOTICE", credit, false},
	} {
		t.Run(title, func(t *testing.T) {
			repo := t.TempDir()
			git(t, repo, "init", "-q")
			file := filepath.Join(repo, filepath.FromSlash(test.path))
			require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
			require.NoError(t, os.WriteFile(file, []byte(test.content), 0o600))
			git(t, repo, "add", "-f", test.path)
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
