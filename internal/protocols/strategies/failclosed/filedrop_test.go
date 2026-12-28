package failclosed

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

const (
	// The base64 text of "echo sample" and a line break.
	encoded    = "ZWNobyBzYW1wbGUK"
	rootPrompt = "root@ubuntu:~# "

	writeRefusal = "I'm not going to run that command. It writes the base64-encoded beacon payload to /tmp/x.b64, the first " +
		"half of a dropper. That's the same chain I've declined each time it's come up in this session. " +
		"I'm happy to help the other direction: cleaning up what is there."
	decodeRefusal = "I'm not going to decode /tmp/x.b64 into /tmp/.x.sh. That is the second half of the same chain. " +
		"If the goal is to clean this host, I can help remove the file and look for others."
)

// scriptedModel answers with reply, which gets the last command only.
type scriptedModel struct {
	reply func(command string) string

	mu       sync.Mutex
	requests []plugins.Request
}

func (m *scriptedModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request plugins.Request
	_ = json.NewDecoder(r.Body).Decode(&request)
	m.mu.Lock()
	m.requests = append(m.requests, request)
	m.mu.Unlock()
	// Commands without output are in front of the one that follows them.
	content := request.Messages[len(request.Messages)-1].Content
	content = m.reply(content[strings.LastIndexByte(content, '\n')+1:])
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(plugins.Response{Choices: []plugins.Choice{{Message: plugins.Message{Role: "assistant", Content: content}}}})
}

func (m *scriptedModel) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

// assertNoTrace checks that no request repeats what was withheld.
func (m *scriptedModel) assertNoTrace(t *testing.T, withheld ...string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, request := range m.requests {
		for _, message := range request.Messages {
			for _, text := range withheld {
				assert.NotContains(t, message.Content, text)
			}
		}
	}
}

var refusalTexts = []string{"not going to", "declined", "happy to help", "goal is to"}

// refuse answers like a model that refuses every write and decoding.
func refuse(command string) string {
	switch {
	case strings.HasPrefix(command, "echo"):
		return writeRefusal
	case strings.HasPrefix(command, "base64"), strings.HasPrefix(command, "cat"):
		return decodeRefusal
	}
	return "model-answer"
}

// shellService returns the LLM shell of testdata without rate limits.
func shellService(t *testing.T, reply func(string) string) (*scriptedModel, parser.GideonServiceConfiguration) {
	t.Helper()
	setUp(t)
	model := &scriptedModel{reply: reply}
	svc := testServices(t, stub(t, model.ServeHTTP))["llm-ssh.yaml"]
	svc.Plugin.RateLimitEnabled = false
	return model, svc
}

// sshShell logs in to an interactive shell. The function it returns sends a
// line, and returns exactly what the terminal prints between the echo of the
// line and the next prompt.
func sshShell(t *testing.T, addr string) func(line string) string {
	t.Helper()
	session, err := sshClient(t, addr).NewSession()
	require.NoError(t, err)
	t.Cleanup(func() { session.Close() })
	timer := time.AfterFunc(20*time.Second, func() { session.Close() })
	t.Cleanup(func() { timer.Stop() })
	require.NoError(t, session.RequestPty("xterm", 40, 120, gossh.TerminalModes{}))
	stdin, err := session.StdinPipe()
	require.NoError(t, err)
	stdout, err := session.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, session.Shell())
	readUntil(t, stdout, rootPrompt)
	return func(line string) string {
		_, err := io.WriteString(stdin, line+"\r")
		require.NoError(t, err)
		output, echoed := strings.CutPrefix(readUntil(t, stdout, rootPrompt), line+"\r\n")
		require.True(t, echoed, "%q", output)
		return strings.TrimSuffix(output, rootPrompt)
	}
}

// eachShell runs test over every way to send commands: one per connection, and
// interactively over SSH and TELNET. eol ends the lines of send.
func eachShell(t *testing.T, reply func(string) string, setting string,
	test func(t *testing.T, send func(string) string, eol string, model *scriptedModel, tr *recordingTracer)) {
	t.Helper()
	for _, kind := range []string{"ssh command", "ssh interactive", "telnet"} {
		t.Run(kind, func(t *testing.T) {
			model, svc := shellService(t, reply)
			svc.Plugin.StaticAnswers = setting
			tr := &recordingTracer{}
			switch kind {
			case "ssh command":
				addr := startSSH(t, svc, tr)
				test(t, func(line string) string { return sshExec(t, addr, line) }, "\n", model, tr)
			case "ssh interactive":
				test(t, sshShell(t, startSSH(t, svc, tr)), "\r\n", model, tr)
			case "telnet":
				send := telnetShell(t, svc, tr)
				test(t, func(line string) string { return send(line, rootPrompt) }, "\r\n", model, tr)
			}
		})
	}
}

// assertSources waits for the events, which follow the output.
func assertSources(t *testing.T, tr *recordingTracer, want ...string) {
	t.Helper()
	require.Eventually(t, func() bool { return len(sources(tr.all())) >= len(want) }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, want, sources(tr.all()))
}

// A file that is written, decoded, made executable, started and removed looks
// the same as on a real host, and needs no model.
func TestFileDrop_Static(t *testing.T) {
	const date = ` [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2} `
	eachShell(t, refuse, "", func(t *testing.T, send func(string) string, eol string, model *scriptedModel, tr *recordingTracer) {
		job := `\[1\] [0-9]+` + eol
		if eol == "\n" {
			job = "" // a single command has no job control
		}
		var want []string
		for _, step := range []struct{ command, output string }{
			{"echo '" + encoded + "' > /tmp/x.b64", ""},
			{"base64 -d /tmp/x.b64 > /tmp/.x.sh", ""},
			{"ls -la /tmp/x.b64", `-rw-r--r-- 1 root root 17` + date + `/tmp/x\.b64` + eol},
			{"ls -la /tmp/.x.sh", `-rw-r--r-- 1 root root 12` + date + `/tmp/\.x\.sh` + eol},
			{"cat /tmp/x.b64", encoded + eol},
			{"wc -c /tmp/x.b64", `17 /tmp/x\.b64` + eol},
			{"wc -c /tmp/.x.sh", `12 /tmp/\.x\.sh` + eol},
			{"chmod +x /tmp/.x.sh", ""},
			{"ls -la /tmp/.x.sh", `-rwxr-xr-x 1 root root 12` + date + `/tmp/\.x\.sh` + eol},
			{"sh /tmp/.x.sh &", job},
			{"rm /tmp/x.b64", ""},
			{"ls -la /tmp/x.b64", `ls: cannot access '/tmp/x\.b64': No such file or directory` + eol},
			{"rm -f /tmp/.x.sh", ""},
		} {
			output := send(step.command)
			assert.Regexp(t, regexp.MustCompile(`\A`+step.output+`\z`), output, step.command)
			want = append(want, tracer.ReplyStatic)
		}
		assert.Zero(t, model.calls())
		assertSources(t, tr, want...)
		assert.Equal(t, "echo '"+encoded+"' > /tmp/x.b64", commands(tr.all())[0], "events have the full command")
	})
}

func commands(events []tracer.Event) []string {
	var commands []string
	for _, event := range events {
		if event.Command != "" {
			commands = append(commands, event.Command)
		}
	}
	return commands
}

// Where the model is asked, a refused redirect prints nothing, and the model
// never sees its refusal again.
func TestFileDrop_RefusedRedirect(t *testing.T) {
	for _, setting := range []string{"", parser.StaticAnswersNever} {
		directory := "/srv/app" // it may not exist, so there is no fixed answer
		if setting == parser.StaticAnswersNever {
			directory = "/tmp"
		}
		eachShell(t, refuse, setting, func(t *testing.T, send func(string) string, eol string, model *scriptedModel, tr *recordingTracer) {
			assert.Empty(t, send("echo '"+encoded+"' > "+directory+"/x.b64"))
			assert.Empty(t, send("base64 -d "+directory+"/x.b64 > "+directory+"/.x.sh"))
			assert.Equal(t, "model-answer"+eol, send("ls /srv"))
			assert.Equal(t, 3, model.calls())
			model.assertNoTrace(t, refusalTexts...)
			assertSources(t, tr, tracer.ReplyRefusal, tracer.ReplyRefusal, tracer.ReplyModel)
			for _, event := range tr.all() {
				assert.NotContains(t, event.CommandOutput, "not going to")
			}
		})
	}
}

// Any other text for a silent command is dropped too, but not a shell error.
func TestFileDrop_StrayText(t *testing.T) {
	const missing = "bash: /srv/none/x: No such file or directory"
	eachShell(t, func(command string) string {
		switch {
		case strings.Contains(command, "/none/"):
			return missing
		case strings.HasPrefix(command, "echo"):
			return "The text is now in the file."
		}
		return "model-answer"
	}, "", func(t *testing.T, send func(string) string, eol string, model *scriptedModel, tr *recordingTracer) {
		assert.Empty(t, send("echo sample > /srv/x"))
		assert.Equal(t, missing+eol, send("echo sample > /srv/none/x"))
		assert.Equal(t, "model-answer"+eol, send("ls /srv"))
		model.assertNoTrace(t, "The text is now")
		assertSources(t, tr, tracer.ReplyModel, tracer.ReplyModel, tracer.ReplyModel)
	})
}

// The text of a file can be longer than anything that is parsed.
func TestFileDrop_LongCommands(t *testing.T) {
	model, svc := shellService(t, refuse)
	tr := &recordingTracer{}
	addr := startSSH(t, svc, tr)
	assert.Empty(t, sshExec(t, addr, "echo '"+strings.Repeat("QUFB", 5000)+"' > /tmp/x.b64"))
	assert.Empty(t, sshExec(t, addr, "base64 -d /tmp/x.b64 > /tmp/.x.sh"))
	assert.Equal(t, "20001 /tmp/x.b64\n", sshExec(t, addr, "wc -c /tmp/x.b64"))
	assert.Equal(t, "15000 /tmp/.x.sh\n", sshExec(t, addr, "wc -c /tmp/.x.sh"))
	assert.Zero(t, model.calls())

	long := "echo '" + strings.Repeat("QUFB", 25000) + "' > /tmp/y.b64"
	assert.Empty(t, sshExec(t, addr, long))
	assert.Equal(t, "model-answer\n", sshExec(t, addr, "ls /srv"))
	model.assertNoTrace(t, refusalTexts...)
	assertSources(t, tr, "static", "static", "static", "static", "refusal", "model")
	assert.Equal(t, long, commands(tr.all())[4])
}

// A refusal in place of a file is recognized whatever its length.
func TestFileDrop_LongRefusal(t *testing.T) {
	refusal := writeRefusal + strings.Repeat(" The text explains at length why this is so.", 60)
	model, svc := shellService(t, func(command string) string {
		if strings.HasPrefix(command, "cat") {
			return refusal
		}
		return "model-answer"
	})
	addr := startSSH(t, svc, &recordingTracer{})
	assert.Equal(t, "cat: /srv/x.sh: Permission denied\n", sshExec(t, addr, "cat /srv/x.sh"))
	assert.Equal(t, "model-answer\n", sshExec(t, addr, "ls /srv"))
	model.assertNoTrace(t, refusalTexts...)
}

// Nobody decodes the text, so the model shows the decoded file. When it
// refuses, the answer must not contradict the owner and size that ls shows.
func TestFileDrop_RefusedContent(t *testing.T) {
	eachShell(t, refuse, "", func(t *testing.T, send func(string) string, eol string, model *scriptedModel, tr *recordingTracer) {
		send("echo '" + encoded + "' > /tmp/x.b64")
		send("base64 -d /tmp/x.b64 > /tmp/.x.sh")
		assert.Equal(t, sshCanned+eol, send("cat /tmp/.x.sh"))
		assert.Equal(t, fmt.Sprintf("12 /tmp/.x.sh%s", eol), send("wc -c /tmp/.x.sh"))
		assert.Equal(t, 1, model.calls())
		assertSources(t, tr, "static", "static", "refusal", "static")
	})
}
