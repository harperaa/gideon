package SSH

import (
	"regexp"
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

func TestSSHStrategy_SetCanaries(t *testing.T) {
	lab := canarytest.New(t)
	strategy := &SSHStrategy{}
	strategy.SetCanaries(lab.Detector)
	assert.Same(t, lab.Detector, strategy.canaries)
}
