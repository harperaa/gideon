package SSH

import (
	"regexp"
	"testing"

	"github.com/harperaa/gideon/v3/internal/historystore"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStaticReply(t *testing.T) {
	for _, tc := range []struct{ regex, handler, input, want string }{
		{`^\s*(\S+).*$`, "bash: $1: command not found", " foo --bar", "bash: foo: command not found"},
		{`^(\w+) (\w+)$`, "$2 $1 $1", "a b", "b a a"},
		{`^(.+)$`, "costs $100, $0, $2 and $HOME", "x", "costs $100, $0, $2 and $HOME"},
		{`^(.+)$`, "[$1]", "$1$1", "[$1$1]"},
		{`^x$`, "$1", "x", "$1"},
		{`^(.+)$`, "plain", "x", "plain"},
	} {
		command := parser.Command{Regex: regexp.MustCompile(tc.regex), Handler: tc.handler}
		assert.Equal(t, tc.want, staticReply(command, tc.input), tc.handler)
	}
	assert.Equal(t, "$1", staticReply(parser.Command{Handler: "$1"}, "x"))
}

func TestCommandNotFound(t *testing.T) {
	assert.Equal(t, "bash: foo: command not found", commandNotFound("  foo -a b"))
	assert.Empty(t, commandNotFound(" \t"))
}

func shippedSSH(t *testing.T) map[string]parser.GideonServiceConfiguration {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv(parser.LLMHostEnvVar, "http://127.0.0.1:1/v1/chat/completions")
	t.Setenv(parser.LLMModelEnvVar, "stub")
	services, err := parser.Init("", "../../../../configurations/services").ReadConfigurationsServices()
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
