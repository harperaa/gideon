package failclosed

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/FTP"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type ftpClient struct {
	t      *testing.T
	conn   net.Conn
	reader *bufio.Reader
	seen   strings.Builder
}

func startFTP(t *testing.T, svc parser.GideonServiceConfiguration, tr tracer.Tracer) *ftpClient {
	t.Helper()
	svc.Address = freeAddr(t)
	strategy := &FTP.FTPStrategy{}
	require.NoError(t, strategy.Init(svc, tr))
	t.Cleanup(func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = strategy.StopAll(ctx)
	})
	conn, err := net.DialTimeout("tcp", svc.Address, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
	c := &ftpClient{t: t, conn: conn, reader: bufio.NewReader(conn)}
	c.expect("220")
	c.command("331", "USER root")
	c.command("230", "PASS root")
	return c
}

func (c *ftpClient) expect(code string) string {
	c.t.Helper()
	line, err := c.reader.ReadString('\n')
	require.NoError(c.t, err)
	require.True(c.t, strings.HasPrefix(line, code+" "), "want %s, got %q", code, line)
	// A random port could contain an HTTP status that must not leak.
	if code != "229" {
		c.seen.WriteString(line)
	}
	return line
}

func (c *ftpClient) command(code, line string) string {
	c.t.Helper()
	_, err := io.WriteString(c.conn, line+"\r\n")
	require.NoError(c.t, err)
	return c.expect(code)
}

func (c *ftpClient) download(line string) string {
	c.t.Helper()
	reply := c.command("229", "EPSV")
	port := strings.Trim(reply[strings.Index(reply, "("):], "(|)\r\n")
	data, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 2*time.Second)
	require.NoError(c.t, err)
	defer data.Close()
	require.NoError(c.t, data.SetDeadline(time.Now().Add(10*time.Second)))
	c.command("150", line)
	content, err := io.ReadAll(data)
	require.NoError(c.t, err)
	c.expect("226")
	c.seen.Write(content)
	return string(content)
}

func TestFTPDecoyFallsBackToStaticFiles(t *testing.T) {
	for _, sc := range failureScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			logs := setUp(t)
			host := sc.host(t)
			svc := testServices(t, host)["llm-ftp.yaml"]
			svc.Plugin.RateLimitEnabled = false
			c := startFTP(t, svc, &recordingTracer{})
			assert.Contains(t, c.download("LIST"), " notes.txt\r\n")
			assert.Equal(t, "static notes", c.download("RETR notes.txt"))
			assertNothingLeaks(t, c.seen.String(), host)
			assert.Contains(t, logs.String(), sc.logWant)
			assert.NotContains(t, logs.String(), stubKey)
		})
	}
}

func TestFTPDecoyUsesTheModel(t *testing.T) {
	setUp(t)
	host := stub(t, status(200, `{"choices":[{"message":{"role":"assistant","content":"-rw-r--r-- 1 1000 1000 64 Mar 14 2021 generated.txt"}}]}`))
	svc := testServices(t, host)["llm-ftp.yaml"]
	// The limiter is shared by the process and tested in its own test.
	svc.Plugin.RateLimitEnabled = false
	c := startFTP(t, svc, &recordingTracer{})
	listing := c.download("LIST")
	assert.Contains(t, listing, " generated.txt\r\n")
	assert.Contains(t, listing, " notes.txt\r\n")
}
