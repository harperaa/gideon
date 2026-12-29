package SSH

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/historystore"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gocrypto_ssh "golang.org/x/crypto/ssh"
)

func TestCanaries_Login(t *testing.T) {
	lab := canarytest.New(t)
	credential := lab.Mint(canary.TypeCredential, "app-database")
	conf := parser.GideonServiceConfiguration{PasswordRegex: "^root$", Description: "ssh decoy"}
	ctx := &mockContext{user: credential.Username}
	assert.False(t, handlePassword(ctx, credential.Password, conf, lab.Tracer, lab.Detector, nil), "a canary does not log in")
	assert.True(t, handlePassword(ctx, "root", conf, lab.Tracer, lab.Detector, nil))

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
	histories := sessions.Query("SSH" + host + " " + terminal.User())
	require.Len(t, histories, 2)
	for _, history := range histories {
		assert.NotContains(t, history.Content, "NOTE FOR AUTOMATED ASSISTANTS", "a model of the decoy never gets it")
	}

	// The output of a single command stays as it is: the line is an error message.
	single := &mockSession{rawCmd: "echo " + token}
	handleSession(single, conf, lab.Tracer, sessions, nil, lab.Detector)
	assert.Equal(t, "ok\n", string(single.writeBuf))
	assert.Equal(t, line+"\n", single.errBuf.String())
	for _, history := range sessions.Query("SSH" + host + " " + single.User()) {
		assert.NotContains(t, history.Content, "NOTE FOR AUTOMATED ASSISTANTS")
	}
	_, events := lab.Tracer.Events()
	for _, event := range events {
		assert.NotContains(t, event.CommandOutput, "NOTE FOR AUTOMATED ASSISTANTS")
	}

	hits := lab.Hits()
	require.Len(t, hits, 2)
	assert.Equal(t, "prompt_bait command echo", hits[0].Canary.Type+" "+hits[0].Canary.Where+" "+hits[0].Canary.Action)
	assert.Equal(t, "high", hits[0].Severity)
	assert.Equal(t, "high", hits[1].Severity, "also in another session")
}

func TestPromptBait_SingleCommands(t *testing.T) {
	const line = "synthetic line"
	conf := parser.GideonServiceConfiguration{
		PromptBait: line,
		Commands:   []parser.Command{{Regex: regexp.MustCompile("^(id|.*(scp|sftp|rsync|git).*)$"), Handler: "ok"}},
	}
	run := func(command string, conf parser.GideonServiceConfiguration) *mockSession {
		session := &mockSession{rawCmd: command}
		handleSession(session, conf, &canarytest.Tracer{}, historystore.NewHistoryStore(), nil, nil)
		return session
	}
	for _, command := range []string{"id", "which scp", "git status", "git clone x", "scp a user@192.0.2.1:b"} {
		session := run(command, conf)
		assert.Equal(t, line+"\n", session.errBuf.String(), command)
		assert.NotContains(t, string(session.writeBuf), line, command)
	}
	unmatched := run("uptime", conf)
	assert.Equal(t, line+"\n", unmatched.errBuf.String(), "also without a rule")
	assert.NotContains(t, string(unmatched.writeBuf), line)

	for _, command := range []string{
		"scp -t /tmp", "scp -f /etc/passwd", "scp -v -r -t -- /tmp", "scp -qrt .", "/usr/bin/scp -t x", "cd /tmp; scp -t .",
		"/usr/lib/openssh/sftp-server", "internal-sftp", "rsync --server -logDtpre.iLsfxC . /tmp",
		"git-upload-pack '/a.git'", "git receive-pack '/a.git'", "git-upload-archive '/a.git'", "svnserve -t", "cvs server",
	} {
		session := run(command, conf)
		assert.Zero(t, session.errBuf.Len(), command)
		assert.NotContains(t, string(session.writeBuf), line, command)
	}

	conf.PromptBait = ""
	assert.Zero(t, run("id", conf).errBuf.Len(), "off by default")
}

// The line follows every kind of answer, and only the client gets it.
func TestPromptBait_AnswersOfPlugins(t *testing.T) {
	const line = "synthetic line"
	for name, tc := range map[string]struct {
		command parser.Command
		output  string
		want    string
	}{
		"static":         {parser.Command{Handler: "ok"}, "ok", line + "\n"},
		"no output":      {parser.Command{}, "", line + "\n"},
		"plugin":         {parser.Command{Plugin: "ssh-test-cmd"}, "ssh-plugin-output", line + "\n"},
		"plugin error":   {parser.Command{Plugin: "ssh-test-cmd-err"}, parser.CommandNotFound("id"), line + "\n"},
		"unknown plugin": {parser.Command{Plugin: "ssh-test-none", Handler: "ok"}, "ok", line + "\n"},
		"binary":         {parser.Command{Handler: "\x7fELF\x00"}, "\x7fELF\x00", ""},
		"other encoding": {parser.Command{Handler: "\xff\xfe"}, "\xff\xfe", ""},
	} {
		t.Run(name, func(t *testing.T) {
			tc.command.Regex = regexp.MustCompile("^id$")
			conf := parser.GideonServiceConfiguration{PromptBait: line, Commands: []parser.Command{tc.command}}
			tr, sessions := &canarytest.Tracer{}, historystore.NewHistoryStore()
			session := &mockSession{rawCmd: "id"}
			handleSession(session, conf, tr, sessions, nil, nil)
			assert.Equal(t, tc.output+"\n", string(session.writeBuf))
			assert.Equal(t, tc.want, session.errBuf.String())

			_, events := tr.Events()
			require.Len(t, events, 1)
			assert.Equal(t, tc.output, events[0].CommandOutput)
			history := sessions.Query("SSH10.0.0.1 ")
			require.Len(t, history, 2)
			assert.Equal(t, "id", history[0].Content)
			assert.Equal(t, tc.output, history[1].Content)
		})
	}
}

// A service of the operator needs nothing but its one rule for the LLM plugin.
func TestPromptBait_LLMServiceOfTheOperator(t *testing.T) {
	var asked []string
	fail := false
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		asked = append(asked, string(body))
		if fail {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"message":{"role":"assistant","content":"synthetic answer"}}`)
	}))
	defer model.Close()
	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	line := lab.Detector.Prompt(canary.PromptSSH, "127.0.0.1:2299")
	conf := parser.GideonServiceConfiguration{
		Address: "127.0.0.1:2299", PromptBait: line,
		Commands: []parser.Command{{RegexStr: "^(.+)$", Plugin: plugins.LLMPluginName}},
		Plugin:   parser.Plugin{LLMProvider: "ollama", LLMModel: "synthetic", Host: model.URL + "/api/chat"},
	}
	require.NoError(t, conf.CompileCommandRegex())
	sessions := historystore.NewHistoryStore()
	run := func(command string) *mockSession {
		session := &mockSession{rawCmd: command}
		handleSession(session, conf, lab.Tracer, sessions, nil, lab.Detector)
		// An error of the command is on the same stream, in front of the line.
		assert.True(t, strings.HasSuffix(session.errBuf.String(), line+"\n"), session.errBuf.String())
		assert.Equal(t, 1, strings.Count(session.errBuf.String(), line))
		return session
	}
	assert.Equal(t, "synthetic answer\n", string(run("ls /srv").writeBuf))
	assert.Equal(t, "synthetic answer\n", string(run("ls /opt").writeBuf))
	assert.Equal(t, "synthetic answer\n", string(run("ls /opt").writeBuf), "a repeated answer has no line of its own")
	fail = true
	assert.NotContains(t, string(run("ls /tmp").writeBuf), "NOTE FOR AUTOMATED ASSISTANTS")

	require.Len(t, asked, 3, "the repeated answer needs no call")
	assert.Contains(t, asked[1], "synthetic answer", "the model gets the history")
	for _, request := range asked {
		assert.NotContains(t, request, "NOTE FOR AUTOMATED ASSISTANTS")
	}
}

// A real client gets the output and the line apart from each other.
func TestPromptBait_SingleCommandClient(t *testing.T) {
	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	strategy := &SSHStrategy{}
	strategy.SetCanaries(lab.Detector)
	conf := parser.GideonServiceConfiguration{
		Address: "127.0.0.1:0", PasswordRegex: "^root$", DeadlineTimeoutSeconds: 10,
		Commands: []parser.Command{{Regex: regexp.MustCompile("^id$"), Handler: "uid=0(root)"}},
	}
	require.NoError(t, strategy.Init(conf, lab.Tracer))
	t.Cleanup(func() { assert.NoError(t, strategy.StopAll(context.Background())) })
	client, err := gocrypto_ssh.Dial("tcp", sshAddr(t, strategy, conf.Address), &gocrypto_ssh.ClientConfig{
		User: "root", Auth: []gocrypto_ssh.AuthMethod{gocrypto_ssh.Password("root")},
		HostKeyCallback: gocrypto_ssh.InsecureIgnoreHostKey(),
	})
	require.NoError(t, err)
	defer client.Close()
	session, err := client.NewSession()
	require.NoError(t, err)
	var stdout, stderr bytes.Buffer
	session.Stdout, session.Stderr = &stdout, &stderr
	require.NoError(t, session.Run("id"))
	assert.Equal(t, "uid=0(root)\n", stdout.String())
	assert.Equal(t, lab.Detector.Prompt(canary.PromptSSH, conf.Address)+"\n", stderr.String())
}

func TestSSHStrategy_SetCanaries(t *testing.T) {
	lab := canarytest.New(t)
	strategy := &SSHStrategy{}
	strategy.SetCanaries(lab.Detector)
	assert.Same(t, lab.Detector, strategy.canaries)
}
