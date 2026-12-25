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

func execBait(args ...string) (string, error) {
	cmd := newBaitCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestBait_IsRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"bait"})
	require.NoError(t, err)
	assert.Equal(t, "bait", cmd.Name())
}

func TestBait_List(t *testing.T) {
	templates := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(templates, "notes.tmpl"), []byte("x"), 0o600))
	out, err := execBait("--list", "--templates-dir", templates)
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^env +credentials-config +\.env +\S`, out)
	assert.Regexp(t, `(?m)^notes +operator +notes +\S`, out)
}

func TestBait_Render(t *testing.T) {
	t.Setenv("GIDEON_BAIT_SEED", "")
	first, err := execBait("--render", "env", "--persona", "healthcare", "--seed", "one")
	require.NoError(t, err)
	install, err := readInstall()
	require.NoError(t, err)
	assert.Contains(t, first, install.Profile().Domain())
	require.NoError(t, install.Close())

	again, err := execBait("--render", "env", "--persona", "healthcare", "--seed", "one")
	require.NoError(t, err)
	assert.Equal(t, first, again)

	t.Setenv("GIDEON_BAIT_SEED", "one")
	fromEnvironment, err := execBait("--render", "env", "--persona", "healthcare")
	require.NoError(t, err)
	assert.Equal(t, first, fromEnvironment)

	neutral, err := execBait("--render", "env")
	require.NoError(t, err)
	assert.Contains(t, neutral, install.Profile().Company)

	t.Setenv("GIDEON_BAIT_SEED", "")
	first, err = execBait("--render", "env")
	require.NoError(t, err)
	again, err = execBait("--render", "env")
	require.NoError(t, err)
	assert.Equal(t, first, again, "the install seed is the default")
	assert.NotEqual(t, neutral, first)

	t.Setenv("GIDEON_IDENTITY_DIRECTORY", filepath.Join(t.TempDir(), "missing"))
	_, err = execBait("--render", "env")
	require.NoError(t, err, "names are invented when there is no identity")
	_, err = execBait("--render", "env", "--persona", "healthcare")
	require.ErrorContains(t, err, "run `gideon init` first")
}

func TestBait_Errors(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"--list", "--render", "env"},
		{"--render", "nope"},
		{"--render", "env", "--persona", "nobody"},
		{"--render", "env", "--persona-dir", "x"},
		{"--list", "--templates-dir", "/does/not/exist"},
		{"argument"},
	} {
		_, err := execBait(args...)
		assert.Error(t, err, args)
	}
}

func TestBait_ValidateAndRun(t *testing.T) {
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv("GIDEON_BAIT_SEED", "test")
	services := t.TempDir()
	write := func(template string) {
		require.NoError(t, os.WriteFile(filepath.Join(services, "http.yaml"), []byte(`
apiVersion: "v1"
protocol: "http"
address: "127.0.0.1:18080"
commands:
  - regex: "^/dump$"
    bait: "`+template+`"
fallbackCommand:
  handler: "Not Found"
  statusCode: 404
`), 0o600))
	}
	core := filepath.Join(t.TempDir(), "core.yaml")
	require.NoError(t, os.WriteFile(core, []byte("core: {}"), 0o600))
	validate := func() (output string, err error) {
		output = captureOutput(t, func() { err = runValidate(core, services) })
		return output, err
	}

	write("database-dump")
	output, err := validate()
	require.NoError(t, err, output)

	write("nope")
	output, err = validate()
	require.Error(t, err)
	assert.Contains(t, output, `unknown bait template "nope"`)

	oldCore, oldServices := rootConfCore, rootConfServices
	t.Cleanup(func() { rootConfCore, rootConfServices = oldCore, oldServices })
	rootConfCore, rootConfServices = core, services
	assert.ErrorContains(t, runGideon(runCmd, nil), `unknown bait template "nope"`)
}
