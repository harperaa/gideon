package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPersona_ValidateAndRun(t *testing.T) {
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	services := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(services, "ssh.yaml"), []byte(`
apiVersion: "v1"
protocol: "ssh"
address: "127.0.0.1:2222"
description: "{{.Persona.Company}}"
passwordRegex: "^root$"
deadlineTimeoutSeconds: 10
commands:
  - regex: "^hostname$"
    handler: "{{.Persona.Hostname}}"
`), 0o600))
	core := func(content string) string {
		path := filepath.Join(t.TempDir(), "core.yaml")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	validate := func(corePath string) (string, error) {
		var err error
		output := captureOutput(t, func() { err = runValidate(corePath, services) })
		return output, err
	}

	output, err := validate(core("core: {persona: {name: startup}}"))
	require.NoError(t, err, output)

	withoutPersona := core("core: {}")
	output, err = validate(withoutPersona)
	require.Error(t, err)
	assert.Contains(t, output, "core.persona.name is not set")

	unknown := core("core: {persona: {name: nobody}}")
	output, err = validate(unknown)
	require.Error(t, err)
	assert.Contains(t, output, `unknown persona "nobody"`)

	// The runtime refuses to start for the same reasons.
	oldCore, oldServices := rootConfCore, rootConfServices
	t.Cleanup(func() { rootConfCore, rootConfServices = oldCore, oldServices })
	rootConfServices = services
	rootConfCore = withoutPersona
	assert.ErrorContains(t, runGideon(runCmd, nil), "core.persona.name is not set")
	rootConfCore = unknown
	assert.ErrorContains(t, runGideon(runCmd, nil), `unknown persona "nobody"`)
}
