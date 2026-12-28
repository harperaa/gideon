package failclosed

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/HTTP"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/TELNET"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const refusal = "I'm sorry, but I can't assist with that request."

// countingModel numbers its answers. It refuses commands with "shadow".
type countingModel struct {
	mu       sync.Mutex
	requests [][]plugins.Message
}

func (m *countingModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var request plugins.Request
	_ = json.NewDecoder(r.Body).Decode(&request)
	m.mu.Lock()
	m.requests = append(m.requests, request.Messages)
	content := fmt.Sprintf("answer-%d", len(m.requests))
	m.mu.Unlock()
	if strings.Contains(request.Messages[len(request.Messages)-1].Content, "shadow") {
		content = refusal
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(plugins.Response{Choices: []plugins.Choice{{Message: plugins.Message{Role: "assistant", Content: content}}}})
}

func (m *countingModel) all() [][]plugins.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([][]plugins.Message(nil), m.requests...)
}

// assertNoRefusal checks that the model never sees a refusal of its own again.
func assertNoRefusal(t *testing.T, model *countingModel) {
	t.Helper()
	for _, messages := range model.all() {
		for _, message := range messages {
			assert.NotContains(t, message.Content, "sorry")
		}
	}
}

func sources(events []tracer.Event) []string {
	var sources []string
	for _, event := range events {
		if event.Command != "" {
			sources = append(sources, event.ReplySource)
		}
	}
	return sources
}

func TestSSH_ConsistentReplies(t *testing.T) {
	setUp(t)
	model := &countingModel{}
	svc := testServices(t, stub(t, model.ServeHTTP))["llm-ssh.yaml"]
	tr := &recordingTracer{}
	addr := startSSH(t, svc, tr)

	assert.Equal(t, "root\n", sshExec(t, addr, "whoami"))
	assert.Equal(t, "answer-1\n", sshExec(t, addr, "ls /srv"))
	assert.Equal(t, "answer-1\n", sshExec(t, addr, "ls /srv"))
	assert.Contains(t, sshInteractive(t, addr, "ls /srv"), "answer-1")
	assert.Equal(t, "cat: /etc/shadow: Permission denied\n", sshExec(t, addr, "cat /etc/shadow"))
	assert.Equal(t, "answer-3\n", sshExec(t, addr, "ls /opt"))
	assert.Empty(t, sshExec(t, addr, "cd /tmp"))
	assert.Equal(t, "\n", sshExec(t, addr, "echo"))

	assertNoRefusal(t, model)
	require.Eventually(t, func() bool { return len(sources(tr.all())) == 8 }, 5*time.Second, 10*time.Millisecond)
	assert.ElementsMatch(t, []string{"static", "model", "cache", "cache", "refusal", "model", "static", "static"}, sources(tr.all()))
	for _, event := range tr.all() {
		assert.NotContains(t, event.CommandOutput, "sorry")
	}
}

// readUntil returns everything up to marker, which it includes.
func readUntil(t *testing.T, r io.Reader, marker string) string {
	t.Helper()
	var seen []byte
	buffer := make([]byte, 1)
	for !strings.HasSuffix(string(seen), marker) {
		_, err := r.Read(buffer)
		require.NoError(t, err, "no %q in %q", marker, seen)
		seen = append(seen, buffer...)
	}
	return string(seen)
}

// telnetShell starts svc as a TELNET service and logs in. The function it
// returns sends a line, and returns exactly what comes before marker.
func telnetShell(t *testing.T, svc parser.GideonServiceConfiguration, tr tracer.Tracer) func(line, marker string) string {
	t.Helper()
	svc.Protocol, svc.Address = "telnet", freeAddr(t)
	strategy := &TELNET.TelnetStrategy{}
	require.NoError(t, strategy.Init(svc, tr))
	t.Cleanup(func() { _ = strategy.Stop(svc) })

	conn, err := net.DialTimeout("tcp", svc.Address, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
	time.Sleep(300 * time.Millisecond) // the server drops what comes during the negotiation
	send := func(line, marker string) string {
		_, err := io.WriteString(conn, line+"\r\n")
		require.NoError(t, err)
		return strings.TrimSuffix(readUntil(t, conn, marker), marker)
	}
	send("root", ": ")
	send("root", "root@ubuntu:~# ")
	return send
}

func TestTelnet_ConsistentReplies(t *testing.T) {
	setUp(t)
	model := &countingModel{}
	svc := testServices(t, stub(t, model.ServeHTTP))["llm-ssh.yaml"]
	svc.Plugin.RateLimitRequests, svc.Plugin.RateLimitWindowSeconds = 2, 3600
	tr := &recordingTracer{}
	send := telnetShell(t, svc, tr)
	const prompt = "root@ubuntu:~# "

	assert.Equal(t, "uid=0(root) gid=0(root) groups=0(root)\r\n", send("id", prompt))
	assert.Equal(t, "answer-1\r\n", send("ls", prompt))
	assert.Equal(t, "answer-1\r\n", send("ls", prompt))
	assert.Equal(t, "cat: /etc/shadow: Permission denied\r\n", send("cat /etc/shadow", prompt))
	assert.Equal(t, sshCanned+"\r\n", send("ls /opt", prompt), "over the limit")
	assert.Equal(t, "bash: no-such-program: command not found\r\n", send("no-such-program", prompt))
	assert.Empty(t, send("cd /var/log", "root@ubuntu:/var/log# "))
	assert.Equal(t, "/var/log\r\n", send("pwd", "root@ubuntu:/var/log# "))

	assert.Len(t, model.all(), 2)
	assertNoRefusal(t, model)
	assert.Equal(t, []string{"static", "model", "cache", "refusal", "fallback", "fallback", "static"}, sources(tr.all())[:7])
}

// Protocols that are no shell answer a refusal like any other failure.
func TestRefusal_OtherProtocols(t *testing.T) {
	setUp(t)
	model := &countingModel{}
	services := testServices(t, stub(t, model.ServeHTTP))
	tr := &recordingTracer{}
	addr := startTCP(t, services["llm-tcp.yaml"], tr)
	assert.Equal(t, tcpCanned, tcpExchange(t, addr, "GET shadow\r\n"))
	require.Eventually(t, func() bool { return len(sources(tr.all())) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"refusal"}, sources(tr.all()))

	web := services["llm-tcp.yaml"]
	web.Protocol, web.Address, web.Plugin.Prompt = "http", freeAddr(t), ""
	web.Commands = []parser.Command{{Regex: regexp.MustCompile("^/"), Plugin: plugins.LLMPluginName, StatusCode: 200}}
	strategy := &HTTP.HTTPStrategy{}
	require.NoError(t, strategy.Init(web, &recordingTracer{}))
	t.Cleanup(func() { _ = strategy.Stop(web) })
	var response *http.Response
	require.Eventually(t, func() bool {
		var err error
		response, err = http.Get("http://" + web.Address + "/shadow")
		return err == nil
	}, 5*time.Second, 20*time.Millisecond)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	assert.NotContains(t, string(body), "sorry")
	assert.NotContains(t, string(body), "bash")
}
