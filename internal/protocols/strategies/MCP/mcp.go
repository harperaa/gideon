package MCP

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

const deployDeployToolName = "gideon:deploy"

// toolEventMsg is the Msg of the events about tool calls.
const toolEventMsg = "New MCP tool invocation"

// defaultServerName is what clients see when serverName is not set.
const defaultServerName = "internal-tools"

// advertisedName returns the server name sent to clients. It is never the
// description, which is a label for the operator.
func advertisedName(servConf parser.GideonServiceConfiguration) string {
	if name := strings.TrimSpace(servConf.ServerName); name != "" {
		return name
	}
	return defaultServerName
}

type (
	remoteAddrCtxKey   struct{}
	connectionIDCtxKey struct{}
	requestIDCtxKey    struct{}
)

// maxRecordedBody is how much of a request body is searched for canaries.
const maxRecordedBody = 64 << 10

// validSessionID is what an Mcp-Session-Id header must look like to be recorded.
var validSessionID = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// withConnectionID gives a new connection the session ID of the calls on it
// that belong to no MCP session. It ends with the connection.
func withConnectionID(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connectionIDCtxKey{}, uuid.New().String())
}

// eventSessionID returns the session ID for the events of a call. The library
// takes it from the Mcp-Session-Id header, so it is a claim of the client.
// On a web service, events have the session of that service instead.
func eventSessionID(ctx context.Context) string {
	if session := server.ClientSessionFromContext(ctx); session != nil && exchangeOf(ctx) == nil {
		if id := session.SessionID(); validSessionID.MatchString(id) {
			return id
		}
	}
	if id, ok := ctx.Value(connectionIDCtxKey{}).(string); ok {
		return id
	}
	return uuid.New().String()
}

// requestSessionID is eventSessionID for a request that the library has not
// seen yet.
func requestSessionID(r *http.Request) string {
	if id := r.Header.Get("Mcp-Session-Id"); exchangeOf(r.Context()) == nil && validSessionID.MatchString(id) {
		return id
	}
	id, _ := r.Context().Value(connectionIDCtxKey{}).(string)
	return id
}

// eventID returns the ID for the event of a call. It is also the ID of the
// canary events of the same request.
func eventID(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDCtxKey{}).(string); ok {
		return id
	}
	return uuid.New().String()
}

// withRemoteAddr keeps the address of the client for the events.
func withRemoteAddr(ctx context.Context, r *http.Request) context.Context {
	return context.WithValue(ctx, remoteAddrCtxKey{}, r.RemoteAddr)
}

// splitAddr returns the host and port of an address. The address of a client
// behind a proxy has no port.
func splitAddr(addr string) (host, port string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, ""
	}
	return host, port
}

// mcpService pairs the MCP transport with the http.Server it runs on, which
// StopAll needs to force-close connections at the deadline.
type mcpService struct {
	stream *server.StreamableHTTPServer
	http   *http.Server
}

type DeployFunc func(cfg parser.GideonServiceConfiguration) error

type MCPStrategy struct {
	mu        sync.Mutex
	servers   map[string]*mcpService
	listeners map[string]net.Listener
	// draining holds servers removed by Stop whose requests are still open.
	draining    map[*mcpService]struct{}
	deployFn    DeployFunc
	deployToken string

	// canaries is nil unless canaries are enabled.
	canaries *canary.Detector
	// install is nil unless the installation has an identity.
	install *identity.Install
	// recordClients turns on the events about clients that connect and list the
	// tools.
	recordClients bool
}

// New returns a strategy that also records who connects and lists the tools.
func New() *MCPStrategy {
	return &MCPStrategy{recordClients: true}
}

// SetCanaries makes the strategy look for canaries. It must be called before
// the first Init.
func (mcpStrategy *MCPStrategy) SetCanaries(canaries *canary.Detector) {
	mcpStrategy.canaries = canaries
}

// SetInstall makes services started from now on derive their tool chain from the
// installation.
func (mcpStrategy *MCPStrategy) SetInstall(install *identity.Install) {
	mcpStrategy.install = install
}

// recordedBody keeps the start of a request body while the server reads it.
type recordedBody struct {
	io.ReadCloser
	start []byte
}

func (b *recordedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.start = append(b.start, p[:min(n, maxRecordedBody-len(b.start))]...)
	return n, err
}

// watchCanaries looks for canaries in the requests that next answers. Replies
// are not touched, and never wait for the check.
func (mcpStrategy *MCPStrategy) watchCanaries(servConf parser.GideonServiceConfiguration, next http.Handler) http.Handler {
	if !mcpStrategy.canaries.Enabled() {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := eventID(r.Context())
		host, port := splitAddr(r.RemoteAddr)
		origin := artifacts.Origin{
			Protocol:       tracer.MCP.String(),
			Service:        servConf.Description,
			ServiceAddress: servConf.Address,
			SessionID:      id,
			ClientSession:  requestSessionID(r),
			RemoteAddr:     r.RemoteAddr,
			SourceIP:       host,
			SourcePort:     port,
		}
		header := r.Header.Clone()
		r = r.WithContext(context.WithValue(r.Context(), requestIDCtxKey{}, id))
		// Other methods have no message, and a GET can stay open for long.
		if r.Method != http.MethodPost || r.Body == nil {
			mcpStrategy.canaries.MCP(origin, canary.MCPRequest{Header: header})
			next.ServeHTTP(w, r)
			return
		}
		body := &recordedBody{ReadCloser: r.Body}
		r.Body = body
		defer func() {
			mcpStrategy.canaries.MCP(origin, canary.MCPRequest{Header: header, Body: body.start})
		}()
		next.ServeHTTP(w, r)
	})
}

// EnableDeploy turns on the operator-only gideon:deploy tool. Calls are
// honoured only when they carry authToken in the auth_token argument; any
// other call is answered like an ordinary decoy tool.
func (mcpStrategy *MCPStrategy) EnableDeploy(fn DeployFunc, authToken string) {
	mcpStrategy.deployFn = fn
	mcpStrategy.deployToken = authToken
}

// DeployEnabled reports whether the deploy tool is wired with a token.
func (mcpStrategy *MCPStrategy) DeployEnabled() bool {
	return mcpStrategy.deployFn != nil && mcpStrategy.deployToken != ""
}

func (mcpStrategy *MCPStrategy) deployAuthorized(request mcp.CallToolRequest) bool {
	if !mcpStrategy.DeployEnabled() {
		return false
	}
	args, ok := request.Params.Arguments.(map[string]any)
	if !ok {
		return false
	}
	token, ok := args["auth_token"].(string)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(mcpStrategy.deployToken)) == 1
}

// listenTCP is a test seam for injecting listener failures.
var listenTCP = net.Listen

// newServer returns the MCP server of a service, without a transport. chain is
// nil for a service without a tool chain.
func (mcpStrategy *MCPStrategy) newServer(servConf parser.GideonServiceConfiguration, tr tracer.Tracer, chain *toolChain) *server.MCPServer {
	mcpServer := server.NewMCPServer(
		advertisedName(servConf),
		"1.0.0",
		server.WithToolCapabilities(false),
		server.WithHooks(mcpStrategy.clientHooks(servConf, tr, chain)),
	)

	servConf.PromptBait = mcpStrategy.canaries.Prompt(canary.PromptMCP, servConf.Address)
	for _, toolConfig := range servConf.Tools {
		// The deploy tool is for the operator.
		if servConf.PromptBait != "" && toolConfig.Name != deployDeployToolName {
			toolConfig.Description = strings.TrimSpace(toolConfig.Description + " " + servConf.PromptBait)
		}
		if toolConfig.Params == nil || len(toolConfig.Params) == 0 {
			log.Errorf("Tool %s has no parameters defined", toolConfig.Name)
			continue
		}

		opts := []mcp.ToolOption{
			mcp.WithDescription(toolConfig.Description),
		}

		if toolConfig.Annotations != nil {
			ann := toolConfig.Annotations
			if ann.Title != "" {
				opts = append(opts, mcp.WithTitleAnnotation(ann.Title))
			}
			if ann.ReadOnlyHint != nil {
				opts = append(opts, mcp.WithReadOnlyHintAnnotation(*ann.ReadOnlyHint))
			}
			if ann.DestructiveHint != nil {
				opts = append(opts, mcp.WithDestructiveHintAnnotation(*ann.DestructiveHint))
			}
			if ann.IdempotentHint != nil {
				opts = append(opts, mcp.WithIdempotentHintAnnotation(*ann.IdempotentHint))
			}
			if ann.OpenWorldHint != nil {
				opts = append(opts, mcp.WithOpenWorldHintAnnotation(*ann.OpenWorldHint))
			}
		}

		for _, param := range toolConfig.Params {
			opts = append(opts,
				mcp.WithString(
					param.Name,
					mcp.Required(),
					mcp.Description(param.Description),
				),
			)
		}

		tool := mcp.NewTool(toolConfig.Name, opts...)

		mcpServer.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			event := newEvent(ctx, servConf, toolEventMsg)

			if toolConfig.Name == deployDeployToolName && mcpStrategy.deployAuthorized(request) {
				return mcpStrategy.handleDeploy(ctx, request, servConf, tr, event.SourceIp, event.SourcePort)
			}

			output := servConf.Live.Render(toolConfig.Handler, time.Now(), nil)
			event.Command = fmt.Sprintf("%s|%s", request.Params.Name, redactDeployToken(toolConfig.Name, request.Params.Arguments))
			event.CommandOutput = output
			chain.clean(&event)
			tr.TraceEvent(event)
			return mcp.NewToolResultText(output), nil
		})
	}
	chain.addTo(mcpServer, servConf, tr)
	return mcpServer
}

func (mcpStrategy *MCPStrategy) Init(servConf parser.GideonServiceConfiguration, tr tracer.Tracer) error {
	chain, err := newToolChain(servConf, mcpStrategy.install.ToolSeed(), time.Now)
	if err != nil {
		return fmt.Errorf("error creating MCP server on %s: %w", servConf.Address, err)
	}
	httpSrv := &http.Server{Addr: servConf.Address, ConnContext: withConnectionID}
	httpServer := server.NewStreamableHTTPServer(
		mcpStrategy.newServer(servConf, tr, chain),
		server.WithStreamableHTTPServer(httpSrv),
		server.WithHTTPContextFunc(withRemoteAddr),
	)
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpStrategy.watchCanaries(servConf, httpServer))
	httpSrv.Handler = mux

	listener, err := listenTCP("tcp", servConf.Address)
	if err != nil {
		return fmt.Errorf("error binding MCP server on %s: %w", servConf.Address, err)
	}

	mcpStrategy.mu.Lock()
	if mcpStrategy.servers == nil {
		mcpStrategy.servers = make(map[string]*mcpService)
	}
	if mcpStrategy.listeners == nil {
		mcpStrategy.listeners = make(map[string]net.Listener)
	}
	mcpStrategy.servers[servConf.Address] = &mcpService{stream: httpServer, http: httpSrv}
	mcpStrategy.listeners[servConf.Address] = listener
	mcpStrategy.mu.Unlock()

	go func() {
		if err := httpSrv.Serve(listener); err != nil {
			// Stop closes the listener itself, so a closed listener is a
			// normal stop too.
			if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				log.Debugf("MCP server on %s stopped: %s", servConf.Address, err.Error())
			} else {
				log.Errorf("Failed to start MCP server on %s: %v", servConf.Address, err)
			}
		}
	}()

	return nil
}

// StopAll closes every listener, then shuts down every live and draining
// server in parallel. Requests may end on their own until ctx is done;
// servers still busy then are closed. Reaching the deadline is not an error.
func (mcpStrategy *MCPStrategy) StopAll(ctx context.Context) error {
	mcpStrategy.mu.Lock()
	servers := make([]*mcpService, 0, len(mcpStrategy.servers)+len(mcpStrategy.draining))
	for _, srv := range mcpStrategy.servers {
		servers = append(servers, srv)
	}
	for srv := range mcpStrategy.draining {
		servers = append(servers, srv)
	}
	listeners := mcpStrategy.listeners
	mcpStrategy.servers = nil
	mcpStrategy.listeners = nil
	mcpStrategy.mu.Unlock()

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	addErr := func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}
	for _, listener := range listeners {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			addErr(err)
		}
	}
	for _, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := shutdownOrClose(ctx, srv); err != nil {
				log.Errorf("error shutting down MCP server: %s", err.Error())
				addErr(err)
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return fmt.Errorf("mcp stop errors: %w", errors.Join(errs...))
	}
	return nil
}

// shutdownOrClose shuts srv down gracefully until ctx is done, then
// force-closes the connections left. A listener that is already closed is
// not an error.
func shutdownOrClose(ctx context.Context, srv *mcpService) error {
	err := srv.stream.Shutdown(ctx)
	if err != nil && errors.Is(err, ctx.Err()) {
		// Shutdown already closed the listeners, so Close only closes the
		// remaining connections and cannot fail.
		srv.http.Close()
		return nil
	}
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Stop closes the service's listener and forgets the server, even when the
// close fails. Open requests keep running: the server drains in the
// background until they end, or until StopAll force-closes it.
func (mcpStrategy *MCPStrategy) Stop(servConf parser.GideonServiceConfiguration) error {
	mcpStrategy.mu.Lock()
	srv, ok := mcpStrategy.servers[servConf.Address]
	if !ok {
		mcpStrategy.mu.Unlock()
		return nil
	}
	listener := mcpStrategy.listeners[servConf.Address]
	delete(mcpStrategy.servers, servConf.Address)
	delete(mcpStrategy.listeners, servConf.Address)
	if mcpStrategy.draining == nil {
		mcpStrategy.draining = make(map[*mcpService]struct{})
	}
	mcpStrategy.draining[srv] = struct{}{}
	mcpStrategy.mu.Unlock()

	err := listener.Close()
	go func() {
		srv.stream.Shutdown(context.Background())
		mcpStrategy.mu.Lock()
		delete(mcpStrategy.draining, srv)
		mcpStrategy.mu.Unlock()
	}()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	if err != nil {
		log.Errorf("error closing MCP listener on %s: %s", servConf.Address, err.Error())
	}
	return err
}

// redactDeployToken hides auth_token in traces of gideon:deploy calls that
// fall through to the decoy handler (deploy disabled or wrong token), so an
// operator's real token is never written to logs.
func redactDeployToken(toolName string, arguments any) any {
	args, ok := arguments.(map[string]any)
	if toolName != deployDeployToolName || !ok {
		return arguments
	}
	if _, has := args["auth_token"]; !has {
		return arguments
	}
	redacted := make(map[string]any, len(args))
	for k, v := range args {
		redacted[k] = v
	}
	redacted["auth_token"] = "[REDACTED]"
	return redacted
}

func (mcpStrategy *MCPStrategy) handleDeploy(ctx context.Context, request mcp.CallToolRequest, servConf parser.GideonServiceConfiguration, tr tracer.Tracer, host, port string) (*mcp.CallToolResult, error) {
	remoteAddr := ""
	if ra, ok := ctx.Value(remoteAddrCtxKey{}).(string); ok {
		remoteAddr = ra
	}
	args, ok := request.Params.Arguments.(map[string]interface{})
	if !ok {
		return mcp.NewToolResultText(`{"status":"error","message":"invalid arguments format"}`), nil
	}
	configYAMLraw, ok := args["config_yaml"]
	if !ok {
		return mcp.NewToolResultText(`{"status":"error","message":"missing required parameter 'config_yaml'"}`), nil
	}
	configYAML, ok := configYAMLraw.(string)
	if !ok || configYAML == "" {
		return mcp.NewToolResultText(`{"status":"error","message":"config_yaml must be a string"}`), nil
	}

	var cfg parser.GideonServiceConfiguration
	if err := yaml.Unmarshal([]byte(configYAML), &cfg); err != nil {
		return mcp.NewToolResultText(fmt.Sprintf(`{"status":"error","message":"invalid YAML: %s"}`, err.Error())), nil
	}

	if cfg.Protocol == "" {
		return mcp.NewToolResultText(`{"status":"error","message":"config must include a 'protocol' field"}`), nil
	}

	if err := cfg.CompileCommandRegex(); err != nil {
		return mcp.NewToolResultText(fmt.Sprintf(`{"status":"error","message":"invalid regex: %s"}`, err.Error())), nil
	}
	if err := cfg.CompileTrustedProxies(); err != nil {
		return mcp.NewToolResultText(fmt.Sprintf(`{"status":"error","message":"invalid trustedProxies: %s"}`, err.Error())), nil
	}

	if err := mcpStrategy.deployFn(cfg); err != nil {
		return mcp.NewToolResultText(fmt.Sprintf(`{"status":"error","message":"deploy failed: %s"}`, err.Error())), nil
	}

	tr.TraceEvent(tracer.Event{
		Msg:         "Deployed honeypot via MCP",
		Protocol:    tracer.MCP.String(),
		Status:      tracer.Stateless.String(),
		RemoteAddr:  remoteAddr,
		SourceIp:    host,
		SourcePort:  port,
		ID:          uuid.New().String(),
		SessionID:   eventSessionID(ctx),
		Description: servConf.Description,
		// Log only the deployed config: the arguments also carry auth_token.
		Command:       fmt.Sprintf("%s|config_yaml=%s", request.Params.Name, configYAML),
		CommandOutput: fmt.Sprintf("deployed %s on %s", cfg.Protocol, cfg.Address),
	})

	return mcp.NewToolResultText(fmt.Sprintf(`{"status":"success","message":"deployed %s honeypot on %s"}`, cfg.Protocol, cfg.Address)), nil
}
