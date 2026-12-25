package identity

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const repository = "../.."

// runCheck runs the script of the Verify workflow in dir.
func runCheck(t *testing.T, dir string) (string, error) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join(repository, "scripts", "check-generated-identity.sh"))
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

func TestCheckScript_AcceptsThisRepository(t *testing.T) {
	if _, err := os.Stat(filepath.Join(repository, ".git")); err != nil {
		t.Skip("not a Git checkout")
	}
	output, err := runCheck(t, repository)
	assert.NoError(t, err, output)
}

func TestCheckScript_FindsCommittedIdentities(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := newDirectory(t)
	install := create(t, dir)
	_, err := install.Certificate("host", "")
	require.NoError(t, err)
	require.NoError(t, install.Close())
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return string(data)
	}
	seed := strings.TrimSpace(strings.TrimPrefix(read(seedFile), seedPrefix))

	// The check also reads this file, so no text here may match it.
	files := map[string]string{
		"renamed/notes.txt": read(seedFile),
		"renamed/data.json": read(profileFile),
		"compose.yaml":      "environment:\n  " + SeedEnv + ": \"" + seed + "\"\n",
		"deploy.env":        SeedEnv + "=" + seed + "\n",
		"docs/output.md":    "Names from:" + "            derived from the install seed\n",
		"docs/own.md":       "Names from:" + "            your persona (overrides)\n",
		"state/other":       "x\n",
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		files["some/where/"+entry.Name()] = "x\n"
	}
	require.Len(t, files, 12)
	for name, content := range files {
		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()
			git(t, repo, "init", "-q")
			path := filepath.Join(repo, filepath.FromSlash(name))
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(repo, "README.md"), []byte(SeedEnv+" is a variable\n"), 0o600))
			git(t, repo, "add", "README.md")
			output, err := runCheck(t, repo)
			require.NoError(t, err, output)

			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			git(t, repo, "add", "-f", name)
			output, err = runCheck(t, repo)
			require.Error(t, err)
			assert.Contains(t, output, name)
			assert.NotContains(t, output, seed)
		})
	}
}

func TestIgnoreFiles(t *testing.T) {
	for file, prefix := range map[string]string{".gitignore": "", ".dockerignore": "**/"} {
		data, err := os.ReadFile(filepath.Join(repository, file))
		require.NoError(t, err)
		lines := strings.Split(string(data), "\n")
		for _, name := range []string{seedFile, profileFile, lockFile, "*" + pemSuffix} {
			assert.Contains(t, lines, prefix+name, file)
		}
	}
}
