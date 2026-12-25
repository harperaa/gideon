package parser

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReply_Groups(t *testing.T) {
	for _, tc := range []struct{ regex, handler, input, want string }{
		{`^\s*(\S+).*$`, "bash: $1: command not found", " foo --bar", "bash: foo: command not found"},
		{`^(\w+) (\w+)$`, "$2 $1 $1", "a b", "b a a"},
		{`^(.+)$`, "costs $100, $0, $2 and $HOME", "x", "costs $100, $0, $2 and $HOME"},
		{`^(.+)$`, "[$1]", "$1$1", "[$1$1]"},
		{`^x$`, "$1", "x", "$1"},
		{`^(.+)$`, "plain", "x", "plain"},
	} {
		command := Command{Regex: regexp.MustCompile(tc.regex), Handler: tc.handler}
		assert.Equal(t, tc.want, command.Reply(nil, tc.input), tc.handler)
	}
	assert.Equal(t, "$1", Command{Handler: "$1"}.Reply(nil, "x"))
}

// What a client types is never searched for variables.
func TestReply_KeepsVariablesOfTheClient(t *testing.T) {
	live := installPersona(t, 1).Live()
	command := Command{Regex: regexp.MustCompile(`^(.+)$`), Handler: "{{.Clock.Unix}} $1"}
	assert.Regexp(t, `^[0-9]+ \{\{\.Clock\.Unix\}\}$`, command.Reply(live, "{{.Clock.Unix}}"))
}

func TestCommandNotFound(t *testing.T) {
	assert.Equal(t, "bash: foo: command not found", CommandNotFound("  foo -a b"))
	assert.Empty(t, CommandNotFound(" \t"))
}
