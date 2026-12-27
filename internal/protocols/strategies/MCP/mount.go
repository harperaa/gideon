package MCP

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"
)

// Limits of a Mount, which shares its port with a public web decoy.
const (
	// mountTimeout is how long one request may take, with its body and reply. It
	// also ends the streams that newer clients open with a POST.
	mountTimeout = 20 * time.Second
	// maxMountBody is the size of the largest message.
	maxMountBody = 256 << 10
	// These are requests at the same time.
	maxMountRequests       = 64
	maxMountSourceRequests = 8
	// A new session replaces the oldest one at either limit.
	maxMountSessions       = 1000
	maxMountSourceSessions = 20
	mountSessionTTL        = 30 * time.Minute
)

const sessionHeader = "Mcp-Session-Id"

// IsDeployTool reports whether name is that of the operator-only deploy tool,
// in any spelling.
func IsDeployTool(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), deployDeployToolName)
}

// MountPaths are the paths that a web service passes to its Mount.
func MountPaths() []string {
	return []string{"/mcp", "/mcp/", "/api/mcp", streamPath}
}

// Mount serves the MCP decoy of a web service on the port of that service. It
// opens no listener, and never has the deploy tool.
type Mount struct {
	server  *server.MCPServer
	current http.Handler // streamable HTTP
	// These two look for canaries as well.
	watched  http.Handler // current
	messages http.Handler // serveMessage

	chain    *toolChain // nil without one
	sessions *mountSessions
	gate     *gate
	timeout  time.Duration

	streams        sync.Map // *messageStream by its ID
	streamGate     *gate
	streamLifetime time.Duration
	// running ends with Close.
	running context.Context
	stop    context.CancelFunc
}

// Origin tells a Mount where a request comes from. The web service knows its
// proxies and sessions.
type Origin struct {
	// RequestID is the ID of the events about the request.
	RequestID string
	// SessionID is the session of the web service that the request belongs to,
	// for the events. See Mount.SessionOf.
	SessionID  string
	RemoteAddr string
}

// NewMount returns the MCP decoy that settings describe, for the web service
// servConf. It fails only when the problems of the tool chain are not valid.
func NewMount(servConf parser.GideonServiceConfiguration, settings parser.MCPMount, tr tracer.Tracer, canaries *canary.Detector, install *identity.Install) (*Mount, error) {
	conf := servConf
	conf.ServerName = settings.ServerName
	conf.ToolChain = settings.ToolChain
	conf.Tools = slices.DeleteFunc(slices.Clone(settings.Tools), func(tool parser.Tool) bool {
		if IsDeployTool(tool.Name) {
			log.Errorf("Tool %s is not available on a web service and was left out", deployDeployToolName)
			return true
		}
		return false
	})

	chain, err := newToolChain(conf, install.ToolSeed(), time.Now)
	if err != nil {
		return nil, err
	}

	// A strategy of its own, so EnableDeploy of the MCP services cannot reach it.
	strategy := New()
	strategy.SetCanaries(canaries)
	sessions := newMountSessions(time.Now)
	mcpServer := strategy.newServer(conf, tr, chain)
	current := server.NewStreamableHTTPServer(
		mcpServer,
		server.WithSessionIdManager(sessions),
		server.WithDisableStreaming(true),
		// Any host name leads to a decoy, also behind a proxy on this machine.
		server.WithDisableLocalhostProtection(true),
		server.WithStreamableHTTPLogger(slog.New(slog.DiscardHandler)),
		server.WithHTTPContextFunc(withRemoteAddr),
	)
	m := &Mount{
		server:         mcpServer,
		current:        current,
		watched:        strategy.watchCanaries(conf, current),
		chain:          chain,
		sessions:       sessions,
		gate:           newGate(maxMountRequests, maxMountSourceRequests),
		timeout:        mountTimeout,
		streamGate:     newGate(maxMountStreams, maxMountSourceStreams),
		streamLifetime: streamLifetime,
	}
	m.messages = strategy.watchCanaries(conf, http.HandlerFunc(m.serveMessage))
	m.running, m.stop = context.WithCancel(context.Background())
	return m, nil
}

// Conceals reports whether one of the texts has something that the tool chain
// expects from the client, and that must not get into an event.
func (m *Mount) Conceals(remoteAddr string, texts ...string) bool {
	source, _ := splitAddr(remoteAddr)
	return m.chain.conceals(source, texts...)
}

// Close ends the open streams, and those that clients still open.
func (m *Mount) Close() { m.stop() }

// exchange is what a Mount keeps about one request while it is answered.
type exchange struct {
	request  *http.Request
	reply    http.Header
	sessions *mountSessions
	source   string
	// stream is set for a message of the older transport.
	stream *messageStream
	// session is the session of the web service.
	session  string
	recorded atomic.Bool
}

type exchangeCtxKey struct{}

// exchangeOf returns nil for requests to an MCP service.
func exchangeOf(ctx context.Context) *exchange {
	x, _ := ctx.Value(exchangeCtxKey{}).(*exchange)
	return x
}

// start gives the client a session. The library writes the reply later.
func (x *exchange) start() {
	// A stream is a session already.
	if x != nil && x.stream == nil {
		x.reply.Set(sessionHeader, x.sessions.issue(x.source, x.session))
	}
}

// SessionOf returns the session of the web service in which the client opened
// the MCP session or stream of a request, and nothing when it has none. MCP
// clients keep no cookies, so this is what ties their connections together.
func (m *Mount) SessionOf(r *http.Request) string {
	if isStreamMessage(r) {
		if stream := m.streamOf(r); stream != nil {
			return stream.session
		}
		return ""
	}
	return m.sessions.webSession(r.Header.Get(sessionHeader))
}

// describe adds what the events of a web service have as well.
func (x *exchange) describe(event *tracer.Event) {
	if x != nil {
		x.recorded.Store(true)
		event.HTTPMethod = x.request.Method
		event.RequestURI = x.request.RequestURI
		event.HostHTTPRequest = x.request.Host
		event.UserAgent = x.request.UserAgent()
	}
}

// Serve answers a request. It reports whether it recorded an event, and returns
// what it read of the body.
func (m *Mount) Serve(w http.ResponseWriter, r *http.Request, from Origin) (body []byte, recorded bool) {
	if m.OpensStream(r) {
		m.serveStream(w, r, from)
		return nil, false
	}
	source, _ := splitAddr(from.RemoteAddr)
	if !m.gate.enter(source) {
		refuseBusy(w)
		return nil, false
	}
	defer m.gate.leave(source)

	deadline := time.Now().Add(m.timeout)
	control := http.NewResponseController(w)
	// Test recorders have no deadlines.
	_ = control.SetReadDeadline(deadline)
	_ = control.SetWriteDeadline(deadline)

	if r.Method != http.MethodPost && r.Method != http.MethodDelete {
		// Servers without a stream for notifications answer a GET like this.
		w.Header().Set("Allow", "POST, DELETE")
		refuse(w, http.StatusMethodNotAllowed, "Method not allowed.")
		return nil, false
	}

	// The errors of the library would name the address of the decoy.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMountBody))
	if err != nil {
		status := http.StatusBadRequest
		if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		w.Header().Set("Connection", "close")
		refuse(w, status, http.StatusText(status))
		return body, false
	}

	x := &exchange{request: r, reply: w.Header(), sessions: m.sessions, source: source, session: from.SessionID}
	if isStreamMessage(r) {
		if x.stream = m.streamOf(r); x.stream == nil {
			refuse(w, http.StatusNotFound, "Session not found")
			return body, false
		}
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	ctx = context.WithValue(ctx, exchangeCtxKey{}, x)
	ctx = context.WithValue(ctx, connectionIDCtxKey{}, from.SessionID)
	ctx = context.WithValue(ctx, requestIDCtxKey{}, from.RequestID)
	inner := r.WithContext(ctx)
	inner.RemoteAddr = from.RemoteAddr
	inner.Body = io.NopCloser(bytes.NewReader(body))
	inner.ContentLength = int64(len(body))
	switch {
	case x.stream != nil:
		m.messages.ServeHTTP(w, inner)
	case r.Method == http.MethodPost:
		m.watched.ServeHTTP(w, inner)
	default:
		m.current.ServeHTTP(w, inner)
	}
	return body, x.recorded.Load()
}

func refuseBusy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	refuse(w, http.StatusServiceUnavailable, "Server busy")
}

// refuse writes an error as MCP servers do for a message that they did not read.
func refuse(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"jsonrpc":"2.0","error":{"code":-32000,"message":%q},"id":null}`, message)
}

// gate limits the requests that are answered at the same time.
type gate struct {
	limit, sourceLimit int

	mu      sync.Mutex
	total   int
	sources map[string]int
}

func newGate(limit, sourceLimit int) *gate {
	return &gate{limit: limit, sourceLimit: sourceLimit, sources: make(map[string]int)}
}

func (g *gate) enter(source string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= g.limit || g.sources[source] >= g.sourceLimit {
		return false
	}
	g.total++
	g.sources[source]++
	return true
}

func (g *gate) leave(source string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.total--
	if g.sources[source]--; g.sources[source] <= 0 {
		delete(g.sources, source)
	}
}

// mountSessions holds the sessions of a Mount. It is the session manager of the
// library, but hands out the IDs itself: the library keeps a session that it
// knows of until the client ends it.
type mountSessions struct {
	mu sync.Mutex
	// live has the session of the web service for each MCP session.
	live     *ttlcache.Cache[string, string]
	bySource *ttlcache.Cache[string, []string]
}

func newMountSessions(now func() time.Time) *mountSessions {
	return &mountSessions{
		live:     ttlcache.New[string, string](maxMountSessions, mountSessionTTL, now),
		bySource: ttlcache.New[string, []string](maxMountSessions, mountSessionTTL, now),
	}
}

func (s *mountSessions) webSession(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, _ := s.live.Get(id)
	return session
}

func (s *mountSessions) issue(source, webSession string) string {
	id := "mcp-session-" + uuid.New().String()
	s.mu.Lock()
	defer s.mu.Unlock()
	own, _ := s.bySource.Get(source)
	if len(own) >= maxMountSourceSessions {
		s.live.Delete(own[0])
		own = own[1:]
	}
	s.bySource.Set(source, append(slices.Clone(own), id))
	s.live.Set(id, webSession)
	return id
}

// Generate implements server.SessionIdManager. An empty ID keeps the library
// from storing anything.
func (s *mountSessions) Generate() string { return "" }

// Validate implements server.SessionIdManager.
func (s *mountSessions) Validate(id string) (isTerminated bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	webSession, ok := s.live.Get(id)
	if !ok {
		return false, errors.New("unknown session")
	}
	s.live.Set(id, webSession) // it is in use
	return false, nil
}

// Terminate implements server.SessionIdManager.
func (s *mountSessions) Terminate(id string) (isNotAllowed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live.Delete(id)
	return false, nil
}
