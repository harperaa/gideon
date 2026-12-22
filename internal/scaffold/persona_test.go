package scaffold

import (
	"os"
	"path/filepath"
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

// scaffolded writes one file for a persona and returns its content.
func scaffolded(t *testing.T, source, personaName string) string {
	t.Helper()
	dir := t.TempDir()
	files, err := Profile{sources: []string{source}}.WriteFor(loadPersona(t, personaName), dir, false)
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(dir, files[0]))
	require.NoError(t, err)
	return string(data)
}

func TestWriteFor_EveryPersonaGivesValidServices(t *testing.T) {
	for _, name := range persona.Names() {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			total := 0
			for _, profile := range Profiles() {
				files, err := profile.WriteFor(loadPersona(t, name), dir, false)
				require.NoError(t, err)
				total += len(files)
			}
			services, result := loadAndValidate(t, dir)
			assert.Len(t, services, total)
			assert.Zero(t, result.TotalErrors, "%+v", result.Results)
		})
	}
}

func TestWriteFor_ReplacesGenericValues(t *testing.T) {
	ssh := scaffolded(t, "services/ssh-22.yaml", "healthcare")
	assert.Contains(t, ssh, `serverVersion: "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"`)
	assert.Contains(t, ssh, `serverName: "erh-portal-01"`)

	telnet := scaffolded(t, "services/telnet-23.yaml", "healthcare")
	assert.Contains(t, telnet, "Linux erh-portal-01 5.4.0", "command output names the same host")
	assert.NotContains(t, telnet, "telnet-server")

	files := scaffolded(t, "services/decoys/http-8090-exposed-files.yaml", "fintech")
	assert.Contains(t, files, "<address>Apache/2.4.57 (Red Hat Enterprise Linux)")
	assert.NotContains(t, files, "Apache/2.4.52")

	mysql := scaffolded(t, "services/tcp-3306.yaml", "manufacturing")
	assert.Contains(t, mysql, `banner: "5.7.44"`)
	assert.Contains(t, mysql, `description: "Mysql 5.7.44"`)
}

func TestWriteFor_KeepsProductSpecificValues(t *testing.T) {
	for source, name := range map[string]string{
		"services/decoys/http-8080-jenkins.yaml":       "startup",
		"services/decoys/http-2375-docker-api.yaml":    "startup",
		"services/decoys/http-8084-router-login.yaml":  "startup",
		"services/decoys/tcp-5432-postgresql.yaml":     "startup",
		"services/decoys/http-8090-exposed-files.yaml": "startup", // Apache pages, nginx persona
	} {
		want, err := configurations.Services.ReadFile(source)
		require.NoError(t, err)
		assert.Equal(t, string(want), scaffolded(t, source, name), source)
	}
}

func TestPersonalize_InvalidYAML(t *testing.T) {
	_, err := personalize([]byte("commands: ["), loadPersona(t, "startup"))
	assert.ErrorContains(t, err, "parsing the embedded configuration")
}
