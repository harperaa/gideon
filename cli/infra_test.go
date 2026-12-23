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

func execInfra(args ...string) (string, error) {
	cmd := newInfraCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	// With nil, cobra would use the arguments of the test binary.
	cmd.SetArgs(append([]string{}, args...))
	err := cmd.Execute()
	return out.String(), err
}

func writeSpec(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "env.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestInfra_IsRegistered(t *testing.T) {
	for _, name := range []string{"build", "modules", "example"} {
		cmd, _, err := rootCmd.Find([]string{"infra", name})
		require.NoError(t, err)
		assert.Equal(t, name, cmd.Name())
	}
	out, err := execInfra()
	require.NoError(t, err)
	assert.Contains(t, out, "infra example --persona healthcare")
}

func TestInfra_Modules(t *testing.T) {
	want, err := execInfra("modules")
	require.NoError(t, err)
	out, err := execInfra("modules", "--list")
	require.NoError(t, err)
	assert.Equal(t, want, out)
	assert.Regexp(t, `ssh-jumphost +ssh +22 +no +yes +`, out)
	assert.Regexp(t, `ftp-fileserver +ftp +2121 +yes +yes +`, out)
}

// The printed example builds, and the result passes `gideon validate`.
func TestInfra_ExampleBuildValidate(t *testing.T) {
	example, err := execInfra("example", "--persona", "healthcare")
	require.NoError(t, err)
	spec := writeSpec(t, example)
	dir := filepath.Join(t.TempDir(), "environment")

	out, err := execInfra("build", "--spec", spec, "--out", dir, "--dry-run")
	require.NoError(t, err)
	assert.Contains(t, out, "nothing was written")
	assert.Contains(t, out, "imaging-archive (credential)")
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist)

	out, err = execInfra("build", "--spec", spec, "--out", dir)
	require.NoError(t, err)
	assert.Regexp(t, `patient-portal +wordpress +http +8080`, out)
	assert.Contains(t, out, "services/patient-portal.yaml")
	assert.Contains(t, out, "gideon run --conf-core")
	for _, name := range []string{"GIDEON_SERVICES_CONFIG", "GIDEON_PERSONA_NAME", "GIDEON_BAIT_TEMPLATES_DIRECTORY"} {
		t.Setenv(name, "")
	}
	require.NoError(t, runValidate(filepath.Join(dir, "gideon.yaml"), filepath.Join(dir, "services")))

	for _, extra := range [][]string{nil, {"--dry-run"}} {
		_, err = execInfra(append([]string{"build", "--spec", spec, "--out", dir}, extra...)...)
		require.ErrorContains(t, err, "refusing to overwrite")
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "services", "old.yaml"), nil, 0o600))
	out, err = execInfra("build", "--spec", spec, "--out", dir, "--force")
	require.NoError(t, err)
	assert.Contains(t, out, "services/old.yaml", "a file that would be loaded as well is mentioned")
}

func TestInfra_InvalidArguments(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	valid := writeSpec(t, "apiVersion: v1\nmodules: [{module: redis}]\n")
	for name, args := range map[string][]string{
		"no spec":          {"build", "--out", dir},
		"no out":           {"build", "--spec", valid},
		"missing file":     {"build", "--spec", valid + ".missing", "--out", dir},
		"spec is a dir":    {"build", "--spec", filepath.Dir(valid), "--out", dir},
		"invalid spec":     {"build", "--spec", writeSpec(t, "apiVersion: v1\n"), "--out", dir},
		"unknown persona":  {"build", "--spec", writeSpec(t, "apiVersion: v1\npersona: {name: nobody}\nmodules: [{module: redis}]\n"), "--out", dir},
		"port conflict":    {"build", "--spec", writeSpec(t, "apiVersion: v1\nmodules: [{module: redis, port: 2113}]\n"), "--out", dir},
		"extra argument":   {"build", "--spec", valid, "--out", dir, "extra"},
		"unknown example":  {"example", "--persona", "../startup"},
		"modules argument": {"modules", "extra"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := execInfra(args...)
			require.Error(t, err)
		})
	}
	_, err := os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist, "a failed build writes nothing")
}
