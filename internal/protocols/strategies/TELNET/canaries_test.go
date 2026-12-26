package TELNET

import (
	"regexp"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPromptBait(t *testing.T) {
	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	line := lab.Detector.Prompt(canary.PromptTelnet, ":23")
	token := line[strings.LastIndex(line, " ")+1:]
	strategy := newTelnetStrategy()
	strategy.SetCanaries(lab.Detector)
	conf := parser.GideonServiceConfiguration{PasswordRegex: "^root$", PromptBait: line}

	refused := newScriptedConn("root\nwrong\n")
	handleTelnetConnection(refused, conf, lab.Tracer, strategy)
	assert.NotContains(t, refused.output(), line, "only after a login")

	conn := newScriptedConn("root\nroot\necho " + token + "\nexit\n")
	handleTelnetConnection(conn, conf, lab.Tracer, strategy)
	assert.Equal(t, 1, strings.Count(conn.output(), line+"\r\n"))

	hits := lab.Hits()
	require.Len(t, hits, 1)
	assert.Equal(t, "prompt_bait command echo", hits[0].Canary.Type+" "+hits[0].Canary.Where+" "+hits[0].Canary.Action)
}

func TestCanaries(t *testing.T) {
	lab := canarytest.New(t)
	credential := lab.Mint(canary.TypeCredential, "app-database")
	first := lab.Mint(canary.TypeAPIKey, "aws-backup")
	second := lab.Mint(canary.TypeAPIKey, "internal-api")
	strategy := newTelnetStrategy()
	strategy.SetCanaries(lab.Detector)
	conf := parser.GideonServiceConfiguration{
		PasswordRegex: ".*",
		Commands:      []parser.Command{{Regex: regexp.MustCompile("^aws"), Handler: "ok"}},
	}
	conn := newScriptedConn("root\n" + credential.Password + "\n" +
		"aws configure set aws_access_key_id " + first.Value + "\n" +
		"export KEY=" + second.Value + "\n" +
		"exit\n")
	handleTelnetConnection(conn, conf, lab.Tracer, strategy)

	hits := lab.Hits()
	_, others := lab.Tracer.Events()
	require.Len(t, hits, 3)
	require.Len(t, others, 5, "login, start, two commands, end")
	assert.Equal(t, "app-database telnet_login", hits[0].Canary.CanaryID+" "+hits[0].Canary.Where)
	assert.Equal(t, others[0].ID, hits[0].ID, "the ID of the login")
	assert.Equal(t, "aws-backup command", hits[1].Canary.CanaryID+" "+hits[1].Canary.Where)
	assert.Equal(t, "internal-api command", hits[2].Canary.CanaryID+" "+hits[2].Canary.Where)
	assert.Equal(t, others[1].ID, hits[2].ID, "the ID of the session")
	assert.NotEqual(t, others[0].ID, others[1].ID)
}
