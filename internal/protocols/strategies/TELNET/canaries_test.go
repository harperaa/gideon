package TELNET

import (
	"regexp"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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
