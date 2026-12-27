package parser

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/webapps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const webAppsStart = "apiVersion: v1\nprotocol: http\naddress: ':80'\ncommands: [{regex: '^/$', handler: home}]\nmounts: "

func TestMounts_WebApps(t *testing.T) {
	p := installPersona(t, 1)
	for content, want := range map[string][]string{
		"{aiGateway: true, notebook: true}":  {webapps.AIGateway, webapps.Notebook},
		"{notebook: true}":                   {webapps.Notebook},
		"{aiGateway: true, notebook: false}": {webapps.AIGateway},
		"{aiGateway: false}":                 nil,
	} {
		svc := readService(t, p, webAppsStart+content)
		assert.Empty(t, ValidateConfigSchema(svc), content)
		assert.Empty(t, validateDerivedConfiguration(svc), content)
		assert.Equal(t, len(want) > 0, svc.UsesPersona(), content)
		var names []string
		for _, app := range svc.Apps {
			names = append(names, app.Name)
		}
		assert.Equal(t, want, names, content)
	}

	svc := readService(t, startupPersona(t), webAppsStart+"{notebook: true}")
	require.Len(t, svc.Apps, 1)
	page, found := svc.Apps[0].Find("/login")
	require.True(t, found)
	assert.NotContains(t, page.Body, "{{.Persona")
}

func TestMounts_WebAppsInvalid(t *testing.T) {
	_, err := readServices(t, nil, webAppsStart+"{aiGateway: true}")
	assert.ErrorIs(t, err, errNoPersona)
	_, err = readServices(t, installPersona(t, 1), "apiVersion: v1\nprotocol: ssh\naddress: ':22'\nmounts: {notebook: true}")
	assert.ErrorContains(t, err, "only in HTTP services")

	unprepared := GideonServiceConfiguration{Protocol: "http", Mounts: &Mounts{AIGateway: true}}
	assert.Contains(t, issueText(validateDerivedConfiguration(unprepared), LevelError), "not prepared")
}
