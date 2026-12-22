package TELNET

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoginGreeting(t *testing.T) {
	const unchanged = "\r\nlogin: "
	assert.Equal(t, unchanged, loginGreeting(parser.GideonServiceConfiguration{Protocol: "telnet"}))
	assert.Equal(t, unchanged, loginGreeting(parser.GideonServiceConfiguration{Protocol: "telnet", Banner: "ignored"}),
		"without a persona the banner has no effect")

	p, err := persona.Load("startup", "", nil)
	require.NoError(t, err)
	greeting := func(banner string) string {
		svc := parser.GideonServiceConfiguration{Protocol: "telnet", Banner: banner}
		require.NoError(t, svc.ApplyPersona(p))
		return loginGreeting(svc)
	}
	assert.Equal(t, "\r\nUbuntu 24.04.1 LTS\r\nlogin: ", greeting(""))
	assert.Equal(t, "\r\nCore switch\r\nQuillbyte Labs\r\nlogin: ", greeting("Core switch\n{{.Persona.Company}}\n"))
}
