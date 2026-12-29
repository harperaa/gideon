package failclosed

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/SSH"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/TCP"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

const (
	stubKey   = "stub-key-e2e-4d7c9a-not-real"
	stubModel = "stub-model-e2e-81b2"
	// Canned reply configured in testdata/services/llm-tcp.yaml.
	tcpCanned = "-ERR max number of clients reached\r\n"
	// What a program that every host has answers when the LLM call fails.
	sshCanned = "bash: fork: Resource temporarily unavailable"
)

type recordingTracer struct {
	mu     sync.Mutex
	events []tracer.Event
}

func (r *recordingTracer) TraceEvent(e tracer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recordingTracer) all() []tracer.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tracer.Event(nil), r.events...)
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testServices loads testdata/services with the LLM gateway pointed at host
// through the environment.
func testServices(t *testing.T, host string) map[string]parser.GideonServiceConfiguration {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	t.Setenv("OPEN_AI_SECRET_KEY", "")
	t.Setenv(parser.LLMHostEnvVar, host)
	t.Setenv(parser.LLMModelEnvVar, stubModel)
	t.Setenv("GIDEON_LLM_API_KEY", stubKey)
	dir := filepath.Join("testdata", "services")
	services, err := parser.Init("", dir).ReadConfigurationsServices()
	require.NoError(t, err)
	byName := map[string]parser.GideonServiceConfiguration{}
	for _, svc := range services {
		byName[svc.Filename] = svc
	}
	return byName
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

func startSSH(t *testing.T, svc parser.GideonServiceConfiguration, tr tracer.Tracer) string {
	t.Helper()
	svc.Address = freeAddr(t)
	strategy := &SSH.SSHStrategy{}
	require.NoError(t, strategy.Init(svc, tr))
	t.Cleanup(func() { _ = strategy.Stop(svc) })
	return svc.Address
}

func startTCP(t *testing.T, svc parser.GideonServiceConfiguration, tr tracer.Tracer) string {
	t.Helper()
	svc.Address = freeAddr(t)
	strategy := &TCP.TCPStrategy{}
	require.NoError(t, strategy.Init(svc, tr))
	t.Cleanup(func() { _ = strategy.Stop(svc) })
	return svc.Address
}

func sshClient(t *testing.T, addr string) *gossh.Client {
	t.Helper()
	return sshClientAs(t, addr, "root")
}

func sshClientAs(t *testing.T, addr, user string) *gossh.Client {
	t.Helper()
	var client *gossh.Client
	var err error
	for i := 0; i < 50; i++ {
		client, err = gossh.Dial("tcp", addr, &gossh.ClientConfig{
			User:            user,
			Auth:            []gossh.AuthMethod{gossh.Password("root")},
			HostKeyCallback: gossh.InsecureIgnoreHostKey(), //nolint:gosec // test against a local decoy
			Timeout:         2 * time.Second,
		})
		if err == nil {
			t.Cleanup(func() { client.Close() })
			return client
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.NoError(t, err)
	return nil
}

// sshExec returns both streams of a single command. An error of the command
// also has an exit status, as on a real host.
func sshExec(t *testing.T, addr, command string) string {
	t.Helper()
	session, err := sshClient(t, addr).NewSession()
	require.NoError(t, err)
	defer session.Close()
	out, err := session.CombinedOutput(command)
	if err != nil {
		var exit *gossh.ExitError
		require.ErrorAs(t, err, &exit)
		assert.NotEmpty(t, out, "%s: %v", command, err)
	}
	return string(out)
}

// sshInteractive runs command in a shell and returns what the terminal printed
// up to the next prompt.
func sshInteractive(t *testing.T, addr, command string) string {
	t.Helper()
	session, err := sshClient(t, addr).NewSession()
	require.NoError(t, err)
	defer session.Close()
	require.NoError(t, session.RequestPty("xterm", 40, 120, gossh.TerminalModes{}))
	stdin, err := session.StdinPipe()
	require.NoError(t, err)
	stdout, err := session.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, session.Shell())

	var out bytes.Buffer
	readUntil := func(marker string, n int) {
		deadline := time.After(10 * time.Second)
		buf := make([]byte, 4096)
		chunks := make(chan []byte)
		go func() {
			for {
				m, err := stdout.Read(buf)
				if m > 0 {
					chunks <- append([]byte(nil), buf[:m]...)
				}
				if err != nil {
					close(chunks)
					return
				}
			}
		}()
		for strings.Count(out.String(), marker) < n {
			select {
			case c, ok := <-chunks:
				if !ok {
					return
				}
				out.Write(c)
			case <-deadline:
				t.Fatalf("no %q after %q in 10s: %q", marker, command, out.String())
			}
		}
	}
	_, err = io.WriteString(stdin, command+"\r")
	require.NoError(t, err)
	readUntil("root@ubuntu:~# ", 2)
	_, _ = io.WriteString(stdin, "exit\r")
	return out.String()
}

func tcpExchange(t *testing.T, addr, payload string) string {
	t.Helper()
	return tcpExchangeLen(t, addr, payload, len(tcpCanned))
}

// tcpExchangeLen sends payload and returns the reply once it has at least want
// bytes.
func tcpExchangeLen(t *testing.T, addr, payload string, want int) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = io.WriteString(conn, payload)
	require.NoError(t, err)
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for len(buf) < want {
		n, err := conn.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return string(buf)
}

type scenario struct {
	name    string
	host    func(t *testing.T) string
	logWant string
}

func stub(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL + "/v1/chat/completions"
}

func status(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

func failureScenarios() []scenario {
	return []scenario{
		{"gateway unreachable", func(t *testing.T) string {
			return "http://" + freeAddr(t) + "/v1/chat/completions"
		}, "llm gateway request failed: unreachable"},
		{"HTTP 500", func(t *testing.T) string {
			return stub(t, status(500, `{"error":"`+stubModel+` overloaded"}`))
		}, "llm gateway request failed: HTTP 500"},
		{"HTTP 401", func(t *testing.T) string {
			return stub(t, status(401, `{"error":"bad key `+stubKey+`"}`))
		}, "llm gateway request failed: HTTP 401"},
		{"malformed JSON", func(t *testing.T) string {
			return stub(t, status(200, `{"choices":[{"message":`))
		}, "llm gateway request failed: invalid response body"},
		{"timeout", func(t *testing.T) string {
			release := make(chan struct{})
			host := stub(t, func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-release:
				}
			})
			t.Cleanup(func() { close(release) }) // runs before the server closes
			return host
		}, "llm gateway request failed: timeout"},
		{"gateway rate limiting (HTTP 429)", func(t *testing.T) string {
			return stub(t, status(429, `{"error":"rate limit for `+stubModel+`"}`))
		}, "llm gateway request failed: rate limited (HTTP 429)"},
	}
}

func setUp(t *testing.T) *syncBuffer {
	t.Helper()
	prevTimeout := plugins.LLMRequestTimeout
	plugins.LLMRequestTimeout = 500 * time.Millisecond
	logs := &syncBuffer{}
	prevOut, prevLevel := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(logs)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() {
		plugins.LLMRequestTimeout = prevTimeout
		log.SetOutput(prevOut)
		log.SetLevel(prevLevel)
	})
	return logs
}

// assertNothingLeaks checks attacker-visible text for the gateway's details
// and any trace of the failure.
func assertNothingLeaks(t *testing.T, seen, host string) {
	t.Helper()
	hostPort := strings.TrimPrefix(strings.SplitN(host, "/v1", 2)[0], "http://")
	for _, secret := range []string{stubKey, stubModel, host, hostPort, "llm", "gateway", "HTTP", "error", "500", "401", "429", "timeout", "busy"} {
		assert.NotContains(t, strings.ToLower(seen), strings.ToLower(secret), "attacker saw %q", secret)
	}
}

func TestLLMDecoysFailClosed(t *testing.T) {
	for _, sc := range failureScenarios() {
		t.Run(sc.name, func(t *testing.T) {
			logs := setUp(t)
			host := sc.host(t)
			services := testServices(t, host)
			sshSvc := services["llm-ssh.yaml"]
			tcpSvc := services["llm-tcp.yaml"]
			require.Equal(t, host, sshSvc.Plugin.Host)
			// The local per-IP limiter is covered by its own test.
			sshSvc.Plugin.RateLimitEnabled = false
			tcpSvc.Plugin.RateLimitEnabled = false

			tr := &recordingTracer{}
			sshAddr := startSSH(t, sshSvc, tr)
			tcpAddr := startTCP(t, tcpSvc, tr)

			start := time.Now()
			out := sshExec(t, sshAddr, "cat /etc/shadow")
			assert.Equal(t, sshCanned+"\n", out)
			assertNothingLeaks(t, out, host)

			out = sshInteractive(t, sshAddr, "ls -la")
			assert.Contains(t, out, sshCanned)
			assertNothingLeaks(t, out, host)
			out = sshInteractive(t, sshAddr, "uname -a")
			assert.Contains(t, out, "Linux ubuntu ", "a fixed answer needs no gateway")
			assertNothingLeaks(t, out, host)

			out = tcpExchange(t, tcpAddr, "INFO server\r\n")
			assert.Equal(t, tcpCanned, out)
			assertNothingLeaks(t, out, host)
			assert.Less(t, time.Since(start), 8*time.Second, "failures must not hang sessions")

			for _, ev := range tr.all() {
				assertNothingLeaks(t, ev.CommandOutput, host)
			}
			// The operator log says what failed, without key or gateway URL,
			// at every level (debug included).
			text := logs.String()
			assert.Contains(t, text, sc.logWant)
			assert.NotContains(t, text, stubKey)
			assert.NotContains(t, text, host)
		})
	}
}

// Each decoy has limits of its own, and answers with its canned reply once
// either of them is hit.
func TestLLMDecoysLocalRateLimit(t *testing.T) {
	for _, tt := range []struct {
		name  string
		limit func(t *testing.T, p *parser.Plugin)
	}{
		{"per-IP limit", func(t *testing.T, p *parser.Plugin) {
			require.True(t, p.RateLimitEnabled, "the LLM decoys rate limit LLM calls")
			p.RateLimitRequests = 1
			p.RateLimitWindowSeconds = 3600
		}},
		{"global limit", func(_ *testing.T, p *parser.Plugin) {
			p.RateLimitEnabled = false
			p.GlobalRateLimitEnabled = true
			p.GlobalRateLimitRequests = 1
			p.GlobalRateLimitWindowSeconds = 3600
		}},
	} {
		t.Run(tt.name, func(t *testing.T) { testLLMDecoysLocalRateLimit(t, tt.limit) })
	}
}

func testLLMDecoysLocalRateLimit(t *testing.T, limit func(t *testing.T, p *parser.Plugin)) {
	t.Helper()
	logs := setUp(t)
	host := stub(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer "+stubKey, r.Header.Get("Authorization"))
		var req plugins.Request
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		assert.Equal(t, stubModel, req.Model)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(plugins.Response{Choices: []plugins.Choice{{Message: plugins.Message{Role: "assistant", Content: "llm-answer"}}}})
	})
	services := testServices(t, host)
	sshSvc := services["llm-ssh.yaml"]
	tcpSvc := services["llm-tcp.yaml"]
	// One request per hour for each decoy.
	limit(t, &sshSvc.Plugin)
	limit(t, &tcpSvc.Plugin)
	tr := &recordingTracer{}
	sshAddr := startSSH(t, sshSvc, tr)
	tcpAddr := startTCP(t, tcpSvc, tr)

	assert.Equal(t, "llm-answer\n", sshExec(t, sshAddr, "ls /srv"), "gateway up: LLM answers")
	assert.Equal(t, "llm-answer\n", sshExec(t, sshAddr, "ls /srv"), "over the limit: the same answer")
	out := sshExec(t, sshAddr, "ls /opt")
	assert.Equal(t, sshCanned+"\n", out, "over the limit: canned reply")
	assertNothingLeaks(t, out, host)
	out = sshExec(t, sshAddr, "no-such-program")
	assert.Equal(t, "bash: no-such-program: command not found\n", out)

	out = tcpExchangeLen(t, tcpAddr, "PING\r\n", len("llm-answer"))
	assert.Equal(t, "llm-answer", out, "the other decoy's limit is untouched")
	out = tcpExchange(t, tcpAddr, "PING\r\n")
	assert.Equal(t, tcpCanned, out)
	assertNothingLeaks(t, out, host)
	assert.NotContains(t, logs.String(), stubKey)
	assert.NotContains(t, logs.String(), host)
}

// A static SSH decoy has no LLM dependency at all.
func TestStaticSSHWorksWithGatewayDown(t *testing.T) {
	setUp(t)
	services := testServices(t, "http://"+freeAddr(t)+"/v1/chat/completions")
	svc := services["static-ssh.yaml"]
	require.Empty(t, svc.Plugin.LLMProvider)
	addr := startSSH(t, svc, &recordingTracer{})
	assert.Equal(t, "x86_64\n", sshExec(t, addr, "uname -m"))
}
