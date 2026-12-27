package parser

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func clearBaitEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"GIDEON_BAIT_SEED", "GIDEON_BAIT_TEMPLATES_DIRECTORY", "GIDEON_BAIT_AGENT_FILES", "GIDEON_PERSONA_NAME", "GIDEON_PERSONA_DIRECTORY"} {
		t.Setenv(name, "")
	}
}

func baitEngine(t *testing.T) *bait.Engine {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	return engine
}

func TestBaitConfig(t *testing.T) {
	clearBaitEnv(t)
	templates := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(templates, "notes.tmpl"), []byte("{{.Persona.Company}} {{fakeToken}}"), 0o600))
	notes := func(content string) string {
		core, err := readCore(t, content)
		require.NoError(t, err)
		file, err := core.Core.Bait.Engine.Render("notes")
		require.NoError(t, err)
		return file.Content
	}
	seeded := fmt.Sprintf("core: {persona: {name: healthcare}, bait: {seed: one, templatesDirectory: %q}}", templates)
	first := notes(seeded)
	assert.Contains(t, first, "Placeholder Company ", "the persona wins over the names from the seed")
	assert.Equal(t, first, notes(seeded))

	reference := fmt.Sprintf("core: {bait: {seed: \"${GIDEON_BAIT_SEED}\", templatesDirectory: %q}}", templates)
	assert.NotEqual(t, notes(reference), notes(reference), "an unset variable means a random seed")
	t.Setenv("GIDEON_BAIT_SEED", "two")
	assert.Equal(t, notes(reference), notes(reference))
	assert.NotEqual(t, first, notes(seeded), "the variable wins")

	t.Setenv("GIDEON_BAIT_SEED", "")
	t.Setenv("GIDEON_BAIT_TEMPLATES_DIRECTORY", templates)
	assert.NotContains(t, notes("core: {}"), "Placeholder")
	assert.NotEqual(t, notes("core: {}"), notes("core: {}"), "without an identity, everything is random")

	t.Setenv("GIDEON_BAIT_TEMPLATES_DIRECTORY", "")
	_, err := readCore(t, `core: {bait: {seed: "${OTHER_SECRET}"}}`)
	assert.ErrorContains(t, err, "core.bait.seed is not expanded")
	_, err = readCore(t, `core: {bait: {templatesDirectory: "/does/not/exist"}}`)
	assert.ErrorContains(t, err, "core.bait: templates directory")
}

func TestBaitConfig_AgentFiles(t *testing.T) {
	clearBaitEnv(t)
	enabled := func(content string) bool {
		core, err := readCore(t, content)
		require.NoError(t, err)
		return core.Core.Bait.AgentFiles
	}
	assert.False(t, enabled("core: {}"), "off by default")
	assert.True(t, enabled("core: {bait: {agentFiles: true}}"))
	t.Setenv("GIDEON_BAIT_AGENT_FILES", "true")
	assert.True(t, enabled("core: {}"))
	t.Setenv("GIDEON_BAIT_AGENT_FILES", "false")
	assert.False(t, enabled("core: {bait: {agentFiles: true}}"), "the variable wins")
	t.Setenv("GIDEON_BAIT_AGENT_FILES", "maybe")
	_, err := readCore(t, "core: {}")
	assert.ErrorContains(t, err, "GIDEON_BAIT_AGENT_FILES must be a boolean")
}

func readBaitService(t *testing.T, engine *bait.Engine, content string) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "service.yaml"), []byte(content), 0o600))
	reader := Init("", dir)
	reader.UseBait(engine)
	services, err := reader.ReadConfigurationsServices()
	lenient, issues, lenientErr := reader.ReadConfigurationsServicesForValidation()
	require.NoError(t, lenientErr)
	assert.Len(t, lenient, len(services))
	return services, issues, err
}

const baitHTTPService = `
apiVersion: "v1"
protocol: "http"
address: ":8080"
commands:
  - regex: "^/\\.env$"
    bait: "env"
    statusCode: 200
fallbackCommand:
  bait: "employee-directory"
`

const baitFTPService = `
apiVersion: "v1"
protocol: "ftp"
address: ":2121"
passwordRegex: "^x$"
ftp:
  files:
    - path: "/dump.sql"
      bait: "database-dump"
    - path: "/readme.txt"
      content: "plain"
`

func TestApplyBait(t *testing.T) {
	engine := baitEngine(t)
	services, issues, err := readBaitService(t, engine, baitHTTPService)
	require.NoError(t, err)
	assert.Empty(t, issues)
	http := services[0]
	require.NotNil(t, http.Commands[0].BaitFile)
	assert.Contains(t, http.Commands[0].BaitFile.Content, "DB_PASSWORD=")
	assert.Equal(t, "employee-directory", http.FallbackCommand.BaitFile.Template)
	assert.True(t, http.UsesBait())
	assert.Empty(t, ValidateConfigSchema(http))
	result := Validate(services, nil)
	assert.Zero(t, result.TotalErrors, result)

	services, _, err = readBaitService(t, engine, baitFTPService)
	require.NoError(t, err)
	ftp := services[0]
	assert.Equal(t, "database-dump", ftp.FTP.Files[0].BaitFile.Template)
	assert.Nil(t, ftp.FTP.Files[1].BaitFile)
	assert.True(t, ftp.UsesBait())
	assert.Empty(t, ValidateConfigSchema(ftp))

	// The rendered content is not part of the hash that detects changes.
	before, err := ftp.HashCode()
	require.NoError(t, err)
	ftp.FTP.Files[0].BaitFile = nil
	after, err := ftp.HashCode()
	require.NoError(t, err)
	assert.Equal(t, before, after)
	assert.Positive(t, Validate([]GideonServiceConfiguration{ftp}, nil).TotalErrors, "a template that was not rendered is an error")

	assert.False(t, GideonServiceConfiguration{Commands: []Command{{Handler: "x"}}}.UsesBait())
}

func TestApplyBait_Errors(t *testing.T) {
	engine := baitEngine(t)
	for name, test := range map[string]struct {
		engine        *bait.Engine
		content, want string
	}{
		"unknown template": {engine, "protocol: http\ncommands: [{regex: x, bait: nope}]", `commands[0]: unknown bait template "nope"`},
		"unknown fallback": {engine, "protocol: http\nfallbackCommand: {bait: nope}", `fallbackCommand: unknown bait template "nope"`},
		"unknown file":     {engine, "protocol: ftp\nftp: {files: [{path: /a, bait: nope}]}", `ftp.files[0]: unknown bait template "nope"`},
		"with handler":     {engine, "protocol: http\ncommands: [{regex: x, bait: env, handler: y}]", "cannot be combined with handler or plugin"},
		"with plugin":      {engine, "protocol: http\ncommands: [{regex: x, bait: env, plugin: LLMHoneypot}]", "cannot be combined with handler or plugin"},
		"with content":     {engine, "protocol: ftp\nftp: {files: [{path: /a, bait: env, content: y}]}", "cannot be combined with directory, content or size"},
		"with size":        {engine, "protocol: ftp\nftp: {files: [{path: /a, bait: env, size: 5}]}", "cannot be combined with directory, content or size"},
		"directory":        {engine, "protocol: ftp\nftp: {files: [{path: /a, bait: env, directory: true}]}", "cannot be combined with directory, content or size"},
		"ssh command":      {engine, "protocol: ssh\ncommands: [{regex: x, bait: env}]", "only in HTTP commands and FTP files"},
		"ftp command":      {engine, "protocol: ftp\ncommands: [{regex: x, bait: env}]", "only in HTTP commands and FTP files"},
		"no engine":        {nil, "protocol: http\ncommands: [{regex: x, bait: env}]", "was not loaded"},
	} {
		t.Run(name, func(t *testing.T) {
			services, issues, err := readBaitService(t, test.engine, test.content)
			assert.ErrorContains(t, err, test.want)
			assert.Empty(t, services)
			require.Len(t, issues, 1)
			assert.Equal(t, LevelError, issues[0].Level)
			assert.Contains(t, issues[0].Message, test.want)
		})
	}
}

// Only the protocols that serve bait accept the field in their schema.
func TestBaitSchema(t *testing.T) {
	for protocol, valid := range map[string]bool{"http": true, "ssh": false, "telnet": false, "tcp": false, "ftp": false} {
		svc := GideonServiceConfiguration{
			ApiVersion: "v1", Protocol: protocol, Address: ":2000", ServerVersion: "x", PasswordRegex: "x", DeadlineTimeoutSeconds: 5,
			Commands: []Command{{RegexStr: "x"}},
		}
		require.Empty(t, ValidateConfigSchema(svc), protocol)
		svc.Commands[0].Bait = "env"
		assert.Equal(t, valid, len(ValidateConfigSchema(svc)) == 0, protocol)
	}
}
