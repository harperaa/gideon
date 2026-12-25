package SSH

import (
	"regexp"
	"testing"

	"github.com/harperaa/gideon/v3/internal/historystore"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func shippedSSH(t *testing.T) map[string]parser.GideonServiceConfiguration {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv(parser.LLMHostEnvVar, "http://127.0.0.1:1/v1/chat/completions")
	t.Setenv(parser.LLMModelEnvVar, "stub")
	filler, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	reader := parser.Init("", "../../../../configurations/services")
	reader.UsePersona(filler)
	services, err := reader.ReadConfigurationsServices()
	require.NoError(t, err)
	shipped := map[string]parser.GideonServiceConfiguration{}
	for _, svc := range services {
		if svc.Protocol == "ssh" {
			shipped[svc.Filename] = svc
		}
	}
	require.Len(t, shipped, 2)
	return shipped
}

// The shipped static shell looks like one Linux host.
func TestShippedSSH_StaticReplies(t *testing.T) {
	svc := shippedSSH(t)["ssh-22.yaml"]
	for input, want := range map[string]string{
		"pwd":             "/root\n",
		"hostname":        svc.ServerName + "\n",
		"uname -m":        "x86_64\n",
		"wget http://x/y": "bash: wget: command not found\n",
	} {
		sess := &mockSession{rawCmd: input, user: "root"}
		handleSession(sess, svc, &mockTracer{}, historystore.NewHistoryStore(), nil, nil)
		assert.Equal(t, want, string(sess.writeBuf), input)
	}
	for _, input := range []string{"ls", "ps", "docker ps", "docker images", "uname -a"} {
		sess := &mockSession{rawCmd: input, user: "root"}
		handleSession(sess, svc, &mockTracer{}, historystore.NewHistoryStore(), nil, nil)
		output := string(sess.writeBuf)
		assert.NotContains(t, output, "command not found", input)
		for _, unwanted := range []string{"ttys", "dockerd", "docker.raw.sock", ".ssh"} {
			assert.NotContains(t, output, unwanted, input)
		}
	}
}

func TestShippedSSH_Passwords(t *testing.T) {
	for name, svc := range shippedSSH(t) {
		accepted := regexp.MustCompile(svc.PasswordRegex)
		for _, password := range []string{"root", "admin", "admin123", "password", "P@ssw0rd", "qwerty", "123456", "1234", "changeme"} {
			assert.True(t, accepted.MatchString(password), "%s: %s", name, password)
		}
		for _, password := range []string{"", "Smoker666", "Ly123456", "sinus", "xroot", "kT7-unlikely-9q"} {
			assert.False(t, accepted.MatchString(password), "%s: %s", name, password)
		}
	}
}
