package FTP

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/require"
)

const testTimeout = 10 * time.Second

type recordingTracer struct {
	mu     sync.Mutex
	events []tracer.Event
}

func (r *recordingTracer) TraceEvent(event tracer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recordingTracer) all() []tracer.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tracer.Event(nil), r.events...)
}

// find waits for the first event that matches.
func (r *recordingTracer) find(t *testing.T, matches func(tracer.Event) bool) tracer.Event {
	t.Helper()
	var found tracer.Event
	require.Eventually(t, func() bool {
		for _, event := range r.all() {
			if matches(event) {
				found = event
				return true
			}
		}
		return false
	}, testTimeout, 5*time.Millisecond, "event not traced")
	return found
}

func (r *recordingTracer) command(t *testing.T, prefix string) tracer.Event {
	t.Helper()
	return r.find(t, func(e tracer.Event) bool {
		return e.Status == tracer.Interaction.String() && strings.HasPrefix(e.Command, prefix)
	})
}

// fakeCapturer records samples in memory.
type fakeCapturer struct {
	limit int64

	mu       sync.Mutex
	samples  []artifacts.Sample
	released int
}

func (f *fakeCapturer) ReadLimit(int64) (int64, func()) {
	return f.limit, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.released++
	}
}

func (f *fakeCapturer) Capture(sample artifacts.Sample) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.samples = append(f.samples, sample)
	return true
}

func (f *fakeCapturer) all() []artifacts.Sample {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]artifacts.Sample(nil), f.samples...)
}

func testConfig() parser.GideonServiceConfiguration {
	return parser.GideonServiceConfiguration{
		Protocol:               "ftp",
		Address:                "127.0.0.1:0",
		Description:            "test ftp",
		PasswordRegex:          "^secret$",
		DeadlineTimeoutSeconds: 60,
		FTP: &parser.FTP{
			Anonymous: true,
			Files: []parser.FTPFile{
				{Path: "/readme.txt", Content: "synthetic readme\n", Modified: "2020-01-02"},
				{Path: "/backups/db.sql.gz", Size: 10000, Modified: "2020-03-14T02:10:00Z"},
				{Path: "/www/index.html", Content: "<html></html>"},
				{Path: "/empty", Directory: true},
			},
		},
	}
}

// start runs a service and returns its strategy and address.
func start(t *testing.T, conf parser.GideonServiceConfiguration, capture uploadCapturer) (*FTPStrategy, string, *recordingTracer) {
	t.Helper()
	tr := &recordingTracer{}
	strategy := &FTPStrategy{capture: capture}
	require.NoError(t, strategy.Init(conf, tr))
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = strategy.StopAll(ctx)
	})
	return strategy, strategy.servers[conf.Address].listener.Addr().String(), tr
}

func compileRules(conf *parser.GideonServiceConfiguration, rules ...parser.Command) {
	for _, rule := range rules {
		rule.Regex = regexp.MustCompile(rule.RegexStr)
		conf.Commands = append(conf.Commands, rule)
	}
}

// client is a minimal FTP client.
type client struct {
	t      *testing.T
	conn   net.Conn
	reader *bufio.Reader
}

func connect(t *testing.T, address string) *client {
	t.Helper()
	c := dial(t, address)
	c.expect(220)
	return c
}

func dial(t *testing.T, address string) *client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, testTimeout)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(testTimeout)))
	return &client{t: t, conn: conn, reader: bufio.NewReader(conn)}
}

func login(t *testing.T, address string) *client {
	t.Helper()
	c := connect(t, address)
	c.cmd(331, "USER admin")
	c.cmd(230, "PASS secret")
	return c
}

// expect reads one reply, including multi-line ones.
func (c *client) expect(code int) string {
	c.t.Helper()
	var reply strings.Builder
	for {
		line, err := c.reader.ReadString('\n')
		require.NoError(c.t, err, "after %q", reply.String())
		reply.WriteString(line)
		if len(line) >= 4 && line[3] == ' ' && line[0] >= '1' && line[0] <= '5' {
			break
		}
	}
	require.True(c.t, strings.HasPrefix(reply.String(), fmt.Sprint(code)), "want %d, got %q", code, reply.String())
	return reply.String()
}

func (c *client) send(line string) {
	c.t.Helper()
	_, err := io.WriteString(c.conn, line+"\r\n")
	require.NoError(c.t, err)
}

func (c *client) cmd(code int, line string) string {
	c.t.Helper()
	c.send(line)
	return c.expect(code)
}

// passive asks for a data connection and returns its address.
func (c *client) passive() string {
	c.t.Helper()
	reply := c.cmd(227, "PASV")
	fields := regexp.MustCompile(`\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)`).FindStringSubmatch(reply)
	require.NotNil(c.t, fields, reply)
	var high, low int
	_, err := fmt.Sscan(fields[5]+" "+fields[6], &high, &low)
	require.NoError(c.t, err)
	return fmt.Sprintf("%s:%d", strings.Join(fields[1:5], "."), high<<8|low)
}

func (c *client) data() net.Conn {
	c.t.Helper()
	conn, err := net.DialTimeout("tcp", c.passive(), testTimeout)
	require.NoError(c.t, err)
	c.t.Cleanup(func() { conn.Close() })
	require.NoError(c.t, conn.SetDeadline(time.Now().Add(testTimeout)))
	return conn
}

// download runs a command that sends data and returns the data.
func (c *client) download(code int, line string) string {
	c.t.Helper()
	conn := c.data()
	c.cmd(150, line)
	content, err := io.ReadAll(conn)
	require.NoError(c.t, err)
	c.expect(code)
	return string(content)
}

func (c *client) upload(code int, line, content string) string {
	c.t.Helper()
	conn := c.data()
	opening := c.cmd(150, line)
	_, _ = io.WriteString(conn, content)
	require.NoError(c.t, conn.(*net.TCPConn).CloseWrite())
	c.expect(code)
	return opening
}

func (c *client) expectClosed() {
	c.t.Helper()
	_, err := c.reader.ReadByte()
	require.Error(c.t, err)
	require.NotErrorIs(c.t, err, os.ErrDeadlineExceeded, "connection still open")
}
