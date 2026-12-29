package TELNET

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/shell/shelltest"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What the client types while a reply waits is not lost.
func TestPatientConn(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	conn := &patientConn{Conn: server}
	go io.WriteString(client, "whoami\n")
	started := time.Now()
	conn.wait(200 * time.Millisecond)
	assert.GreaterOrEqual(t, time.Since(started), 200*time.Millisecond)
	line, err := readLine(conn)
	require.NoError(t, err)
	assert.Equal(t, "whoami", line)

	client.Close()
	started = time.Now()
	conn.wait(10 * time.Second)
	assert.Less(t, time.Since(started), 5*time.Second, "the client is gone")
}

// A client that sends without an end cannot fill the memory.
func TestPatientConn_Bounded(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() {
		for {
			if _, err := client.Write(make([]byte, 1024)); err != nil {
				return
			}
		}
	}()
	conn := &patientConn{Conn: server}
	conn.wait(10 * time.Second)
	assert.LessOrEqual(t, len(conn.typed), maxTypedBytes+512)
	server.Close()
}

// A session ends when it is over, whatever set another deadline in between.
func TestHandleTelnetConnection_Deadline(t *testing.T) {
	svc := parser.GideonServiceConfiguration{
		Protocol: "telnet", Address: "127.0.0.1:2323", PasswordRegex: ".*", ServerName: "web01", DeadlineTimeoutSeconds: 3,
		Commands: []parser.Command{{Regex: regexp.MustCompile("^(.+)$"), Plugin: plugins.LLMPluginName}},
		Plugin:   parser.Plugin{LLMProvider: "ollama", LLMModel: "synthetic", Host: "http://127.0.0.1:1/api/chat"},
	}
	for _, typed := range []string{"", "admin\npass\n", "admin\npass\nwget -q " + shelltest.URL + "\n", "admin\npass\nsleep 60\n"} {
		client, server := net.Pipe()
		go io.Copy(io.Discard, client)
		started, done := time.Now(), make(chan struct{})
		go func() {
			defer close(done)
			handleTelnetConnection(server, svc, &mockTracer{}, newTelnetStrategy())
		}()
		time.Sleep(300 * time.Millisecond) // the negotiation drops what comes first
		if typed != "" {
			_, err := io.WriteString(client, typed)
			require.NoError(t, err)
		}
		select {
		case <-done:
			assert.GreaterOrEqual(t, time.Since(started), 2900*time.Millisecond, "%q", typed)
		case <-time.After(15 * time.Second):
			t.Errorf("the session after %q goes on", typed)
		}
		client.Close()
	}
}

// However long the history is, the model gets a small part of it. All of it stays
// in the store.
func TestHistory_Bounded(t *testing.T) {
	original := pause
	defer func() { pause = original }()
	pause = func(*patientConn, time.Duration) {}
	requests := make(chan []plugins.Message, 8)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request plugins.Request
		_ = json.NewDecoder(r.Body).Decode(&request)
		requests <- request.Messages
		_ = json.NewEncoder(w).Encode(plugins.Response{Message: plugins.Message{Role: "assistant", Content: "model-answer"}})
	}))
	defer model.Close()
	svc := parser.GideonServiceConfiguration{
		Protocol: "telnet", Address: "127.0.0.1:2323", PasswordRegex: ".*", ServerName: "web01",
		Commands: []parser.Command{{Regex: regexp.MustCompile("^(.+)$"), Plugin: plugins.LLMPluginName}},
		Plugin:   parser.Plugin{LLMProvider: "ollama", LLMModel: "synthetic", Host: model.URL + "/api/chat"},
	}

	const key, entries = "TELNET127.0.0.1 admin", 9000
	strategy := newTelnetStrategy()
	for i := range entries / 2 {
		command := fmt.Sprintf("wget http://192.0.2.10/%d http://192.0.2.11/%d http://192.0.2.12/%d", i, i, i)
		if i%2 == 0 {
			command = "echo " + strings.Repeat("long ", 500)
		}
		strategy.Sessions.Append(key, plugins.Message{Role: "user", Content: command}, plugins.Message{Role: "assistant", Content: "done"})
	}
	started := time.Now()
	handleTelnetConnection(newScriptedConn("admin\npass\ncd /tmp && wget http://192.0.2.10/a.sh\nls -la\n"), svc, &mockTracer{}, strategy)
	assert.Less(t, time.Since(started), 15*time.Second)
	require.Len(t, requests, 1)
	got, size := <-requests, 0
	for _, m := range got[1:] {
		size += len(m.Content)
		assert.NotContains(t, m.Content, "wget")
		assert.NotContains(t, m.Content, "192.0.2.")
	}
	assert.LessOrEqual(t, len(got), 104, "with the start of the conversation and the command")
	assert.LessOrEqual(t, size, 65<<10)
	assert.Equal(t, "cd /tmp\nls -la", got[len(got)-1].Content)
	assert.Len(t, strategy.Sessions.Query(key), entries+4)
}

// Only the download waits, and it is recorded after the client left.
func TestHandleTelnetConnection_Download(t *testing.T) {
	var waited []time.Duration
	original := pause
	defer func() { pause = original }()
	pause = func(_ *patientConn, delay time.Duration) { waited = append(waited, delay) }

	svc := parser.GideonServiceConfiguration{
		Protocol: "telnet", Address: "127.0.0.1:2323", PasswordRegex: ".*", ServerName: "web01",
		Commands: []parser.Command{{Regex: regexp.MustCompile("^(.+)$"), Plugin: plugins.LLMPluginName}},
		Plugin:   parser.Plugin{LLMProvider: "ollama", LLMModel: "synthetic", Host: "http://127.0.0.1:1/api/chat"},
	}
	mt := &mockTracer{}
	conn := newScriptedConn("admin\npass\nwhoami\ncd /tmp && wget " + shelltest.URL + "\nls -l loader.sh\n")
	handleTelnetConnection(conn, svc, mt, newTelnetStrategy())
	require.Len(t, waited, 1)
	assert.Positive(t, waited[0])

	output := conn.output()
	assert.Contains(t, output, "admin@web01:/tmp$ ")
	assert.NotRegexp(t, `[^\r]\n`, output, "a terminal needs both characters")
	assert.Regexp(t, `-rw-r--r-- 1 admin admin [0-9]+ .* loader\.sh\r\n`, output)
	var commands []tracer.Event
	for _, event := range mt.events {
		if event.Command != "" {
			commands = append(commands, event)
		}
	}
	require.Len(t, commands, 3)
	for _, event := range commands {
		assert.Equal(t, tracer.ReplyStatic, event.ReplySource)
		assert.False(t, event.ReceivedAt.IsZero())
	}

	// The connection fails when the output is written.
	mt = &mockTracer{}
	broken := &telnetFailWriteConn{Conn: newScriptedConn("admin\npass\nwget " + shelltest.URL + "\n"), failAt: 6}
	handleTelnetConnection(broken, svc, mt, newTelnetStrategy())
	require.Len(t, waited, 2)
	assert.Equal(t, "wget "+shelltest.URL, mt.events[len(mt.events)-2].Command)
}
