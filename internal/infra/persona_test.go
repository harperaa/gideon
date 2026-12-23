package infra

import (
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadPersona(t *testing.T, name string) *persona.Persona {
	t.Helper()
	p, err := persona.Load(name, "", nil)
	require.NoError(t, err)
	return p
}

// renderModule returns the service file of a module that is alone in a spec.
func renderModule(t *testing.T, entry ModuleSpec, personaName string) string {
	t.Helper()
	var identity *persona.Persona
	if personaName != "" {
		identity = loadPersona(t, personaName)
	}
	env, err := Render(&Spec{Modules: []ModuleSpec{entry}}, identity)
	require.NoError(t, err)
	require.Len(t, env.Services, 1)
	return string(env.Services[0].Data)
}

func TestPersona_ReplacesGenericValues(t *testing.T) {
	ssh := renderModule(t, ModuleSpec{Module: "ssh-jumphost"}, "healthcare")
	assert.Contains(t, ssh, `serverVersion: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"`)
	assert.Contains(t, ssh, `serverName: "erh-portal-01"`)

	telnet := renderModule(t, ModuleSpec{Module: "telnet-iot"}, "healthcare")
	assert.Contains(t, telnet, "Linux erh-portal-01 5.4.0", "command output names the same host")
	assert.NotContains(t, telnet, "telnet-server")

	files := renderModule(t, ModuleSpec{Module: "exposed-files"}, "fintech")
	assert.Contains(t, files, "<address>Apache/2.4.57 (Red Hat Enterprise Linux)")
	assert.NotContains(t, files, "Apache/2.4.52")

	// The version also applies when the port is not the usual one.
	mysql := renderModule(t, ModuleSpec{Module: "mysql", Port: 13306}, "manufacturing")
	assert.Contains(t, mysql, `banner: "5.7.44"`)
	assert.Contains(t, mysql, `description: "Mysql 5.7.44"`)
	assert.Contains(t, mysql, `address: ":13306"`)
}

func TestPersona_KeepsProductSpecificValues(t *testing.T) {
	// The last one has pages that only Apache has, and the persona uses nginx.
	for _, name := range []string{"jenkins", "docker-api", "router-admin", "postgres", "exposed-files"} {
		module, err := FindModule(name)
		require.NoError(t, err)
		want, err := configurations.Services.ReadFile(module.source)
		require.NoError(t, err)
		assert.Equal(t, string(want), renderModule(t, ModuleSpec{Module: name}, "startup"), name)
	}
}

func TestPersonalize_InvalidYAML(t *testing.T) {
	_, err := personalize([]byte("commands: ["), loadPersona(t, "startup"))
	assert.ErrorContains(t, err, "parsing the embedded configuration")
}
