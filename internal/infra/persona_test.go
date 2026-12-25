package infra

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testInstall returns the same names for the whole test run.
func testInstall(t *testing.T) *identity.Install {
	t.Helper()
	t.Setenv(identity.SeedEnv, strings.Repeat("0123456789abcdef", 4))
	install, err := identity.Open(context.Background(), identity.Options{Directory: filepath.Join(t.TempDir(), "missing")})
	require.NoError(t, err)
	return install
}

func loadPersona(t *testing.T, name string) *persona.Persona {
	t.Helper()
	p, err := persona.Load(name, "", nil)
	require.NoError(t, err)
	return p
}

// renderModule returns the service file of a module that is alone in a spec.
func renderModule(t *testing.T, entry ModuleSpec, personaName string) string {
	t.Helper()
	var selected *persona.Persona
	if personaName != "" {
		selected = loadPersona(t, personaName)
	}
	env, err := Render(&Spec{Modules: []ModuleSpec{entry}}, selected)
	require.NoError(t, err)
	require.Len(t, env.Services, 1)
	return string(env.Services[0].Data)
}

func TestPersona_ReplacesGenericValues(t *testing.T) {
	ssh := renderModule(t, ModuleSpec{Module: "ssh-jumphost"}, "healthcare")
	assert.Contains(t, ssh, `serverVersion: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"`)
	assert.Contains(t, ssh, `serverName: "placeholder-portal"`)

	telnet := renderModule(t, ModuleSpec{Module: "telnet-iot"}, "healthcare")
	assert.Contains(t, telnet, "Linux placeholder-portal 5.4.0", "command output names the same host")
	assert.NotContains(t, telnet, "telnet-server")

	files := renderModule(t, ModuleSpec{Module: "exposed-files"}, "fintech")
	assert.Contains(t, files, "<address>Apache/2.4.57 (Red Hat Enterprise Linux) Server at {{.Request.Host}} Port")
	assert.NotContains(t, files, "{{.Persona")

	// The version also applies when the port is not the usual one.
	mysql := renderModule(t, ModuleSpec{Module: "mysql", Port: 13306}, "manufacturing")
	assert.Contains(t, mysql, `banner: "5.7.44"`)
	assert.Contains(t, mysql, `description: "MySQL 5.7.44"`)
	assert.Contains(t, mysql, `address: ":13306"`)
}

func TestPersona_KeepsProductSpecificValues(t *testing.T) {
	router, err := FindModule("router-admin")
	require.NoError(t, err)
	want, err := configurations.Services.ReadFile(router.source)
	require.NoError(t, err)
	assert.Equal(t, string(want), renderModule(t, ModuleSpec{Module: "router-admin"}, "startup"))
	// Products get a version of their own, and never the web server of the persona.
	for name, version := range map[string]string{
		"grafana":        `description: "Grafana \d+\.\d+\.\d+"`,
		"tomcat-manager": `<h1>Apache Tomcat/\d+\.\d+\.\d+</h1>`,
	} {
		data := renderModule(t, ModuleSpec{Module: name}, "startup")
		assert.Regexp(t, version, data)
		assert.NotContains(t, data, "{{.Persona", name)
		assert.NotContains(t, data, "nginx", name)
	}
	assert.Contains(t, renderModule(t, ModuleSpec{Module: "jenkins"}, "startup"), "Server: Jetty(10.0.")
	// These pages exist only on Apache, and the persona uses nginx.
	files := renderModule(t, ModuleSpec{Module: "exposed-files"}, "startup")
	assert.Contains(t, files, "Server: Apache/2.4.")
	assert.NotContains(t, files, "nginx")
}

// Without a persona the files keep their variables, and gideon fills them with
// the names of the installation that runs them.
func TestNoPersona_KeepsVariables(t *testing.T) {
	module, err := FindModule("mysql")
	require.NoError(t, err)
	want, err := configurations.Services.ReadFile(module.source)
	require.NoError(t, err)
	assert.Equal(t, string(want), renderModule(t, ModuleSpec{Module: "mysql"}, ""))
	assert.Contains(t, string(want), "{{.Persona.")
}

func TestPersonalize_UnknownVariable(t *testing.T) {
	_, err := personalize([]byte("banner: '{{.Persona.Nope}}'"), loadPersona(t, "startup"))
	assert.ErrorContains(t, err, "unknown persona variable {{.Persona.Nope}}")
}
