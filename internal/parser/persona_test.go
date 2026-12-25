package parser

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func startupPersona(t *testing.T) *persona.Persona {
	t.Helper()
	p, err := persona.Load("startup", "", nil)
	require.NoError(t, err)
	return p
}

// readCore reads a core configuration without the environment of the test run.
func readCore(t *testing.T, content string) (*GideonCoreConfigurations, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "core.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return Init(path, "").ReadConfigurationsCore()
}

// readServices reads one service file with p.
func readServices(t *testing.T, p *persona.Persona, content string) ([]GideonServiceConfiguration, error) {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "service.yaml"), []byte(content), 0o600))
	reader := Init("", dir)
	reader.UsePersona(p)
	reader.UseBait(baitEngine(t))
	return reader.ReadConfigurationsServices()
}

func readService(t *testing.T, p *persona.Persona, content string) GideonServiceConfiguration {
	t.Helper()
	services, err := readServices(t, p, content)
	require.NoError(t, err)
	require.Len(t, services, 1)
	return services[0]
}

func TestPersonaConfig(t *testing.T) {
	t.Setenv("GIDEON_PERSONA_NAME", "")
	t.Setenv("GIDEON_PERSONA_DIRECTORY", "")

	for name, content := range map[string]string{
		"absent":         "core: {}",
		"empty name":     "core: {persona: {name: \"\", directory: \"\", overrides: {}}}",
		"null overrides": "core: {persona: {overrides: }}",
	} {
		core, err := readCore(t, content)
		require.NoError(t, err, name)
		assert.Nil(t, core.Core.Persona.Resolved, name)
	}

	core, err := readCore(t, `
core:
  persona:
    name: healthcare
    overrides:
      company: "Example Clinic"
      versions: { http: "nginx/1.24.0" }
`)
	require.NoError(t, err)
	require.NotNil(t, core.Core.Persona.Resolved)
	assert.Equal(t, "Example Clinic", core.Core.Persona.Resolved.Company)
	assert.Equal(t, "nginx/1.24.0", core.Core.Persona.Resolved.Versions.HTTP)
	assert.Equal(t, "OpenSSH_8.2p1 Ubuntu-4ubuntu0.11", core.Core.Persona.Resolved.Versions.SSH)

	for content, want := range map[string]string{
		"core: {persona: {name: nobody}}":                           `unknown persona "nobody"`,
		"core: {persona: {overrides: {company: x}}}":                "needs core.persona.name",
		"core: {persona: {name: startup, overrides: text}}":         "overrides",
		"core: {persona: {name: startup, overrides: {compny: x}}}":  "compny",
		"core: {persona: {name: startup, overrides: {domain: a b}}}": "is not a domain name",
	} {
		_, err := readCore(t, content)
		assert.ErrorContains(t, err, want, content)
	}
}

func TestPersonaConfig_Environment(t *testing.T) {
	dir := t.TempDir()
	source, err := os.ReadFile("../persona/builtin/fintech.yaml")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "my-bank.yaml"), source, 0o600))
	t.Setenv("GIDEON_PERSONA_NAME", "my-bank")
	t.Setenv("GIDEON_PERSONA_DIRECTORY", dir)
	core, err := readCore(t, "core: {persona: {name: startup}}")
	require.NoError(t, err)
	assert.Equal(t, "my-bank", core.Core.Persona.Resolved.Name)
}

// Without a persona, every shipped service is exactly what its file says.
func TestNoPersona_LeavesServicesUnchanged(t *testing.T) {
	t.Setenv("GIDEON_LLM_HOST", "http://127.0.0.1:1/v1/chat/completions")
	t.Setenv("GIDEON_LLM_MODEL", "stub")
	var sources []string
	for _, pattern := range []string{"services/*.yaml", "services/decoys/*.yaml"} {
		files, err := fs.Glob(configurations.Services, pattern)
		require.NoError(t, err)
		sources = append(sources, files...)
	}
	require.NotEmpty(t, sources)
	for _, source := range sources {
		t.Run(source, func(t *testing.T) {
			data, err := configurations.Services.ReadFile(source)
			require.NoError(t, err)

			var want GideonServiceConfiguration
			require.NoError(t, yaml.Unmarshal(data, &want))
			require.NoError(t, want.ExpandPluginEnv())
			var wantRaw any
			require.NoError(t, yaml.Unmarshal(data, &wantRaw))

			got := readService(t, nil, string(data))
			assert.Nil(t, got.Persona)
			assert.Equal(t, wantRaw, got.RawConfig)
			wantJSON, err := json.Marshal(want)
			require.NoError(t, err)
			gotJSON, err := json.Marshal(got)
			require.NoError(t, err)
			assert.Equal(t, string(wantJSON), string(gotJSON))
		})
	}
}

func TestApplyPersona_Defaults(t *testing.T) {
	p := startupPersona(t)
	type fields struct{ banner, version, name string }
	for name, test := range map[string]struct {
		config string
		want   fields
	}{
		"ssh":             {"protocol: ssh\naddress: ':22'", fields{"", p.Versions.SSH, p.Hostname}},
		"ssh explicit":    {"protocol: ssh\naddress: ':22'\nserverVersion: OpenSSH\nserverName: box", fields{"", "OpenSSH", "box"}},
		"telnet":          {"protocol: telnet\naddress: ':23'\nbanner: ''", fields{p.Versions.Telnet, "", p.Hostname}},
		"telnet explicit": {"protocol: telnet\naddress: ':23'\nbanner: Router\nserverName: r1", fields{"Router", "", "r1"}},
		"ftp":             {"protocol: ftp\naddress: ':21'", fields{"", p.Versions.FTP, ""}},
		"ftp banner":      {"protocol: ftp\naddress: ':21'\nbanner: Files", fields{"Files", "", ""}},
		"ftp version":     {"protocol: ftp\naddress: ':21'\nserverVersion: X", fields{"", "X", ""}},
		"http":            {"protocol: http\naddress: ':80'", fields{"", p.Versions.HTTP, p.FQDN}},
		"http explicit":   {"protocol: http\naddress: ':80'\nserverVersion: IIS\nserverName: w", fields{"", "IIS", "w"}},
		"mysql":           {"protocol: tcp\naddress: ':3306'", fields{"", p.Versions.MySQL, p.Hostname}},
		"mysql explicit":  {"protocol: tcp\naddress: ':3306'\nserverVersion: '5.0'\nserverName: d", fields{"", "5.0", "d"}},
		"other tcp":       {"protocol: tcp\naddress: ':9999'", fields{"", "", p.Hostname}},
		"mcp":             {"protocol: mcp\naddress: ':8000'", fields{}},
	} {
		t.Run(name, func(t *testing.T) {
			svc := readService(t, p, test.config)
			assert.Equal(t, test.want, fields{svc.Banner, svc.ServerVersion, svc.ServerName})
			assert.Same(t, p, svc.Persona)
		})
	}
}

// The people in the shipped MCP tool results belong to the persona, and to a
// neutral organization without one.
func TestApplyPersona_MCPAddresses(t *testing.T) {
	data, err := configurations.Services.ReadFile("services/mcp-8000.yaml")
	require.NoError(t, err)
	p := startupPersona(t)
	for domain, identity := range map[string]*persona.Persona{"example.com": nil, p.Domain: p} {
		svc := readService(t, identity, string(data))
		require.NotEmpty(t, svc.Tools)
		for _, tool := range svc.Tools {
			assert.Contains(t, tool.Handler, "email: admin@"+domain+",", tool.Name)
		}
		assert.Equal(t, "internal-tools", svc.ServerName)
		assert.Empty(t, ValidateConfigSchema(svc))
	}
}

const templatedSSH = `
apiVersion: "v1"
protocol: "ssh"
address: ":22"
description: "{{.Persona.Company}} shell"
passwordRegex: "^root$"
commands:
  - regex: "^hostname$"
    handler: "{{.Persona.FQDN}}"
  - regex: "^(.+)$"
    handler: "$1: {{ not ours }}"
plugin:
  prompt: "You are {{.Persona.Hostname}}, run by {{.Persona.Admin.Name}}."
`

func TestApplyPersona_Variables(t *testing.T) {
	p := startupPersona(t)
	svc := readService(t, p, templatedSSH)
	assert.Equal(t, "Quillbyte Labs shell", svc.Description)
	assert.Equal(t, "app-prod-01.quillbyte.example", svc.Commands[0].Handler)
	assert.Equal(t, "$1: {{ not ours }}", svc.Commands[1].Handler)
	assert.Equal(t, "You are app-prod-01, run by Robin Example.", svc.Plugin.Prompt)
	assert.True(t, svc.Commands[0].Regex.MatchString("hostname"))

	// The schema requires serverVersion, which the persona supplies.
	assert.Empty(t, ValidateConfigSchema(svc))
	raw := svc.RawConfig.(map[string]any)
	assert.Equal(t, svc.ServerVersion, raw["serverVersion"])
	assert.Equal(t, svc.Description, raw["description"])
}

// Every supported field is rendered in the struct as well as in the document.
func TestApplyPersona_AllFields(t *testing.T) {
	p := startupPersona(t)
	const variable = "{{.Persona.Company}}"
	command := Command{Handler: variable, Headers: []string{"X-Owner: " + variable}}
	svc := GideonServiceConfiguration{
		Description: variable, Banner: variable, ServerVersion: variable, ServerName: variable,
		Commands: []Command{command}, FallbackCommand: Command{Handler: variable, Headers: []string{variable}},
		Tools:  []Tool{{Description: variable, Handler: variable, Params: []Param{{Description: variable}}}},
		Plugin: Plugin{Prompt: variable, InputValidationPrompt: variable, OutputValidationPrompt: variable},
		FTP:    &FTP{Files: []FTPFile{{Path: "/" + variable, Content: variable}}},
	}
	require.True(t, svc.UsesPersona())
	raw, err := svc.rawDocument()
	require.NoError(t, err)
	svc.RawConfig = raw
	require.NoError(t, svc.ApplyPersona(p))
	assert.False(t, svc.UsesPersona())

	fromDocument, err := json.Marshal(svc.RawConfig)
	require.NoError(t, err)
	fromStruct, err := json.Marshal(svc)
	require.NoError(t, err)
	assert.JSONEq(t, string(fromDocument), string(fromStruct))
	assert.NotContains(t, string(fromStruct), "Persona")
	assert.Equal(t, "X-Owner: Quillbyte Labs", svc.Commands[0].Headers[0])
}

func TestApplyPersona_Errors(t *testing.T) {
	p := startupPersona(t)
	_, err := readServices(t, nil, templatedSSH)
	require.ErrorIs(t, err, errNoPersona)
	assert.ErrorContains(t, err, "service.yaml")

	for content, want := range map[string]string{
		"protocol: ssh\ndescription: '{{.Persona.Compny}}'":                   "unknown persona variable {{.Persona.Compny}}",
		"protocol: ssh\ndescription: '{{.Persona.Company | html}}'":           "is not a persona variable",
		"protocol: ssh\npasswordRegex: '^{{.Persona.Company}}$'":              "passwordRegex: persona variables are not supported",
		"protocol: ssh\nplugin: {host: 'http://{{.Persona.Domain}}/'}":        "host: persona variables are not supported",
		"protocol: ssh\ncommands: [{regex: '^{{.Persona.Company}}$'}]":        "regex: persona variables are not supported",
		"protocol: ssh\ncommands: [{regex: x, handler: '{{.Persona.Hosts}}'}]": "is a group",
	} {
		_, err := readServices(t, p, content)
		assert.ErrorContains(t, err, want, content)
	}
}

func TestApplyPersona_Lenient(t *testing.T) {
	t.Setenv("GIDEON_SERVICES_CONFIG", `[
		{"protocol":"ssh","address":":22","description":"{{.Persona.Nope}}"},
		{"protocol":"ssh","address":":23","description":"{{.Persona.Domain}}"}
	]`)
	reader := Init("", "")
	reader.UsePersona(startupPersona(t))
	services, issues, err := reader.ReadConfigurationsServicesForValidation()
	require.NoError(t, err)
	require.Len(t, issues, 1)
	assert.Equal(t, LevelError, issues[0].Level)
	assert.Contains(t, issues[0].Filename, "[0]")
	require.Len(t, services, 1)
	assert.Equal(t, "quillbyte.example", services[0].Description)
}
