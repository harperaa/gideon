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
	service := filepath.Join(services, "ssh.yaml")
	const content = `
apiVersion: "v1"
protocol: "ssh"
address: "127.0.0.1:2222"
description: "{{.Persona.Company}}"
passwordRegex: "^root$"
deadlineTimeoutSeconds: 10
commands:
  - regex: "^hostname$"
    handler: "{{.Persona.Hostname}}"
`
	require.NoError(t, os.WriteFile(service, []byte(content), 0o600))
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

	// Without a persona, the names of the installation fill the variables, but
	// not the fields that are missing.
	output, err = validate(core("core: {}"))
	require.Error(t, err)
	assert.Contains(t, output, "missing property 'serverVersion'")
	assert.Contains(t, output, "1 errors")
	require.NoError(t, os.WriteFile(service, []byte(content+"serverVersion: OpenSSH\nserverName: \"{{.Persona.Hostname}}\"\n"), 0o600))
	output, err = validate(core("core: {}"))
	require.NoError(t, err, output)

	unknown := core("core: {persona: {name: nobody}}")
	output, err = validate(unknown)
	require.Error(t, err)
	assert.Contains(t, output, `unknown persona "nobody"`)

	// The runtime refuses to start for the same reason.
	oldCore, oldServices := rootConfCore, rootConfServices
	t.Cleanup(func() { rootConfCore, rootConfServices = oldCore, oldServices })
	rootConfServices = services
	rootConfCore = unknown
	assert.ErrorContains(t, runGideon(runCmd, nil), `unknown persona "nobody"`)
}
