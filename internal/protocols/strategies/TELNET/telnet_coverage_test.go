package TELNET

import (
	"bytes"
	"context"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scriptedConn is an in-memory net.Conn: the first Read (telnet negotiation)
// times out, later Reads serve input and then io.EOF. Writes are recorded.
type scriptedConn struct {
	mu         sync.Mutex
	input      *bytes.Reader
	negotiated bool
	written    bytes.Buffer
}

func newScriptedConn(input string) *scriptedConn {
	return &scriptedConn{input: bytes.NewReader([]byte(input))}
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.negotiated {
		c.negotiated = true
		return 0, os.ErrDeadlineExceeded
	}
	return c.input.Read(p)
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.Write(p)
}

func (c *scriptedConn) output() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.String()
}

func (c *scriptedConn) Close() error                     { return nil }
func (c *scriptedConn) LocalAddr() net.Addr              { return telnetScriptedAddr("127.0.0.1:23") }
func (c *scriptedConn) RemoteAddr() net.Addr             { return telnetScriptedAddr("127.0.0.1:40000") }
func (c *scriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

type panicTracer struct{}

func (panicTracer) TraceEvent(tracer.Event) { panic("tracer panic") }

func TestHandleTelnetConnection_WrongPasswordIsRejected(t *testing.T) {
	conn := newScriptedConn("user\nwrong\n")
	mt := &mockTracer{}
	handleTelnetConnection(conn, parser.GideonServiceConfiguration{PasswordRegex: "^secret$"}, mt, newTelnetStrategy())

	assert.Contains(t, conn.output(), "Login incorrect")
	for _, e := range mt.events {
		assert.NotEqual(t, "New TELNET Terminal Session", e.Msg)
	}
}

func TestHandleTelnetConnection_ReadErrorEndsCommandLoop(t *testing.T) {
	conn := newScriptedConn("user\npass\n")
	mt := &mockTracer{}
	handleTelnetConnection(conn, parser.GideonServiceConfiguration{PasswordRegex: ".*", ServerName: "srv"}, mt, newTelnetStrategy())

	assert.True(t, strings.HasSuffix(conn.output(), "user@srv:~$ "), "the loop must stop after the prompt when the read fails")
	require.NotEmpty(t, mt.events)
	assert.Equal(t, "End TELNET Session", mt.events[len(mt.events)-1].Msg)
}

// failingLLMPlugin has its own name, because a name can be registered once.
type failingLLMPlugin struct{ telnetErrorCommandPlugin }

func (*failingLLMPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{Name: "telnet-test-llm-down"}
}

// A program that is not there gets the answer of bash, also when a language
// model that should have answered fails.
func TestHandleTelnetConnection_CommandNotFound(t *testing.T) {
	plugin.Register(&failingLLMPlugin{})
	p, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	conn := newScriptedConn("user\npass\nfrob --all\nls -x\nuptime\n")
	handleTelnetConnection(conn, parser.GideonServiceConfiguration{
		PasswordRegex: ".*",
		ServerName:    "srv",
		Live:          p.Live(),
		Commands: []parser.Command{
			{Regex: regexp.MustCompile("^ls"), Plugin: "telnet-test-llm-down", Handler: "fallback"},
			{Regex: regexp.MustCompile("^uptime$"), Handler: "up {{.Clock.UptimeSeconds}} s"},
		},
	}, &mockTracer{}, newTelnetStrategy())

	output := conn.output()
	assert.Contains(t, output, "bash: frob: command not found\r\n")
	assert.Contains(t, output, "bash: ls: command not found")
	assert.Equal(t, 2, strings.Count(output, "command not found"))
	assert.NotContains(t, output, "fallback")
	assert.Regexp(t, `up [1-9][0-9]+ s`, output)
}

func TestTelnetStrategy_Init_RecoversTracerPanic(t *testing.T) {
	oldListen := listenTCP
	listenTCP = func(string, string) (net.Listener, error) {
		return &telnetScriptedListener{accepted: newScriptedConn("user\npass\n")}, nil
	}
	t.Cleanup(func() { listenTCP = oldListen })
	wait := expectLog(t, "panic in TELNET handler")

	strategy := &TelnetStrategy{}
	require.NoError(t, strategy.Init(parser.GideonServiceConfiguration{Address: "panic-tracer", PasswordRegex: ".*"}, panicTracer{}))
	wait()
	require.NoError(t, strategy.StopAll(context.Background()))
}
