package SSH

import (
	"net"
	"regexp"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/historystore"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanaries_Login(t *testing.T) {
	lab := canarytest.New(t)
	credential := lab.Mint(canary.TypeCredential, "app-database")
	conf := parser.GideonServiceConfiguration{PasswordRegex: "^root$", Description: "ssh decoy"}
	ctx := &mockContext{user: credential.Username}
	assert.False(t, handlePassword(ctx, credential.Password, conf, lab.Tracer, lab.Detector), "a canary does not log in")
	assert.True(t, handlePassword(ctx, "root", conf, lab.Tracer, lab.Detector))

	hits := lab.Hits()
	_, logins := lab.Tracer.Events()
	require.Len(t, hits, 1)
	require.Len(t, logins, 2)
	assert.Equal(t, logins[0].ID, hits[0].ID)
	assert.Equal(t, "ssh_login", hits[0].Canary.Where)
	assert.Equal(t, "SSH", hits[0].Protocol)
	assert.Equal(t, "10.0.0.1", hits[0].SourceIp)
	assert.Equal(t, "2222", hits[0].SourcePort)
	assert.Equal(t, "ssh decoy", hits[0].Description)
}

func TestCanaries_Commands(t *testing.T) {
	conf := parser.GideonServiceConfiguration{
		Commands: []parser.Command{{Regex: regexp.MustCompile("^curl .*$"), Handler: "ok"}},
	}
	for name, session := range map[string]func(value string) *mockSession{
		"raw command": func(value string) *mockSession { return &mockSession{rawCmd: "curl -u " + value} },
		"raw command without a rule": func(value string) *mockSession {
			return &mockSession{rawCmd: "wget --header " + value}
		},
		"terminal": func(value string) *mockSession {
			return &mockSession{readBuf: []byte("curl -u " + value + "\rexit\r")}
		},
		"terminal without a rule": func(value string) *mockSession {
			return &mockSession{readBuf: []byte("export KEY=" + value + "\rexit\r")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			lab := canarytest.New(t)
			key := lab.Mint(canary.TypeAPIKey, "internal-api")
			handleSession(session(key.Value), conf, lab.Tracer, historystore.NewHistoryStore(), nil, lab.Detector)
			hits := lab.Hits()
			_, others := lab.Tracer.Events()
			require.Len(t, hits, 1)
			assert.Equal(t, "command", hits[0].Canary.Where)
			assert.Equal(t, others[0].ID, hits[0].ID)
		})
	}
}

func TestCanaries_SCPUpload(t *testing.T) {
	lab := canarytest.New(t)
	key := lab.Mint(canary.TypeAPIKey, "internal-api")
	capture, _ := newCapture(t, lab.Tracer)
	session := &mockSession{rawCmd: "scp -t /tmp/" + key.Value, readBuf: []byte("C0644 9 x\nsynthetic\x00")}
	handleSession(session, parser.GideonServiceConfiguration{}, lab.Tracer, historystore.NewHistoryStore(), capture, lab.Detector)
	require.Len(t, lab.Hits(), 1)
}

func TestPromptBait(t *testing.T) {
	lab := canarytest.New(t)
	assert.Empty(t, lab.Detector.Prompt(canary.PromptSSH, ":22"), "off by default")
	lab.Registry.EnablePrompts()
	line := lab.Detector.Prompt(canary.PromptSSH, ":22")
	token := line[strings.LastIndex(line, " ")+1:]
	conf := parser.GideonServiceConfiguration{
		PromptBait: line,
		Commands:   []parser.Command{{Regex: regexp.MustCompile("^echo .*$"), Handler: "ok"}},
	}
	sessions := historystore.NewHistoryStore()

	terminal := &mockSession{readBuf: []byte("echo " + token + "\rexit\r")}
	handleSession(terminal, conf, lab.Tracer, sessions, nil, lab.Detector)
	output := string(terminal.writeBuf)
	assert.True(t, strings.HasPrefix(output, line+"\r\n"), output)
	assert.Equal(t, 1, strings.Count(output, "NOTE FOR AUTOMATED ASSISTANTS"))
	host, _, err := net.SplitHostPort(terminal.RemoteAddr().String())
	require.NoError(t, err)
	histories := sessions.Query("SSH" + host + terminal.User())
	require.Len(t, histories, 2)
	for _, history := range histories {
		assert.NotContains(t, history.Content, "NOTE FOR AUTOMATED ASSISTANTS", "a model of the decoy never gets it")
	}

	// A single command shows no message, and a use in it counts all the same.
	single := &mockSession{rawCmd: "echo " + token}
	handleSession(single, conf, lab.Tracer, sessions, nil, lab.Detector)
	assert.NotContains(t, string(single.writeBuf), "NOTE FOR AUTOMATED ASSISTANTS")

	hits := lab.Hits()
	require.Len(t, hits, 2)
	assert.Equal(t, "prompt_bait command echo", hits[0].Canary.Type+" "+hits[0].Canary.Where+" "+hits[0].Canary.Action)
	assert.Equal(t, "high", hits[0].Severity)
	assert.Equal(t, "high", hits[1].Severity, "also in another session")
}

func TestSSHStrategy_SetCanaries(t *testing.T) {
	lab := canarytest.New(t)
	strategy := &SSHStrategy{}
	strategy.SetCanaries(lab.Detector)
	assert.Same(t, lab.Detector, strategy.canaries)
}
