package parser

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mountedHTTP = `
apiVersion: "v1"
protocol: "http"
address: ":80"
commands:
  - regex: "^/$"
    handler: "home"
mounts:
  mcp:
    serverName: "{{.Persona.Hostname}}"
    tools:
      - name: "account"
        description: "Accounts of {{.Persona.Company}}"
        params:
          - name: "id"
            description: "ID at {{.Persona.Company}}"
        handler: "admin@example.com since {{.Clock.Weekly.Start}}"
`

func TestMounts_Persona(t *testing.T) {
	for name, p := range map[string]*persona.Persona{"selected": startupPersona(t), "implicit": installPersona(t, 1)} {
		t.Run(name, func(t *testing.T) {
			svc := readService(t, p, mountedHTTP)
			assert.Empty(t, ValidateConfigSchema(svc))
			require.NotNil(t, svc.Mounts)
			require.NotNil(t, svc.Mounts.MCP)
			mount := svc.Mounts.MCP
			assert.Equal(t, p.Hostname, mount.ServerName)
			require.Len(t, mount.Tools, 1)
			assert.Equal(t, "Accounts of "+p.Company, mount.Tools[0].Description)
			assert.Equal(t, "ID at "+p.Company, mount.Tools[0].Params[0].Description)
			domain := "example.com"
			if !p.Implicit {
				domain = p.Domain
			}
			assert.Equal(t, "admin@"+domain+" since {{.Clock.Weekly.Start}}", mount.Tools[0].Handler)
		})
	}
	_, err := readServices(t, nil, mountedHTTP)
	assert.ErrorContains(t, err, "persona variables are used")
}

func TestMounts_Invalid(t *testing.T) {
	p := installPersona(t, 1)
	const start = "apiVersion: v1\nprotocol: http\naddress: ':80'\ncommands: [{regex: '^/$'}]\nmounts: "
	for _, tc := range []struct{ content, want string }{
		{"null", "mounts must be an object"},
		{"{mcp: null}", "mounts.mcp must be an object"},
		{"{mcp: {tools: [null]}}", "mounts.mcp.tools[0] must be an object"},
		{"{mcp: {tools: [{name: a, params: [null]}]}}", "mounts.mcp.tools[0].params[0] must be an object"},
		{"{mcp: {tools: [{name: a, handler: '{{.Request.Host}}'}]}}", "only in HTTP services"},
		{"{mcp: {tools: [{name: a, description: '{{.Clock.Time}}'}]}}", "description: {{.Clock}}"},
		{"{mcp: {tools: [{name: '{{.Persona.Company}}', handler: 'x'}]}}", "not supported in this field"},
	} {
		_, err := readServices(t, p, start+tc.content)
		assert.ErrorContains(t, err, tc.want, tc.content)
	}
	for _, content := range []string{"{other: {}}", "{mcp: {}}", "{mcp: {tools: []}}", "{mcp: {tools: [{name: a}], port: 1}}"} {
		assert.NotEmpty(t, ValidateConfigSchema(readService(t, p, start+content)), content)
	}
	for _, protocol := range []string{"ssh", "telnet", "tcp", "ftp", "mcp"} {
		svc := readService(t, p, "apiVersion: v1\nprotocol: "+protocol+"\naddress: ':1'\nmounts: {mcp: {tools: [{name: a}]}}")
		assert.Contains(t, issueText(ValidateConfigSchema(svc), LevelError), "/mounts", protocol)
	}
}

func TestToolChain_Config(t *testing.T) {
	p := installPersona(t, 1)
	const http = "apiVersion: v1\nprotocol: http\naddress: ':80'\ncommands: [{regex: '^/$'}]\n"
	const mcp = "apiVersion: v1\nprotocol: mcp\naddress: ':1'\ntools: [{name: a}]\n"
	for content, want := range map[string]bool{
		http: false,
		http + "mounts: {mcp: {tools: [{name: a}]}}":                   false,
		http + "mounts: {mcp: {tools: [{name: a}], toolChain: true}}":  true,
		http + "mounts: {mcp: {tools: [{name: a}], toolChain: false}}": false,
		mcp:                      false,
		mcp + "toolChain: true":  true,
		mcp + "toolChain: false": false,
	} {
		svc := readService(t, p, content)
		assert.Empty(t, issueText(ValidateConfigSchema(svc), LevelError), content)
		assert.Equal(t, want, svc.HasToolChain(), content)
	}
	assert.NotEmpty(t, ValidateConfigSchema(readService(t, p, http+"toolChain: true")), "a web service has it on the mount")
	for _, protocol := range []string{"ssh", "telnet", "tcp", "ftp"} {
		svc := readService(t, p, "apiVersion: v1\nprotocol: "+protocol+"\naddress: ':1'\ntoolChain: true")
		assert.Contains(t, issueText(ValidateConfigSchema(svc), LevelError), "/toolChain", protocol)
	}
}
