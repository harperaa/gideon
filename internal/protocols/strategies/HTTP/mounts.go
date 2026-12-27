package HTTP

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// Timeouts of a service with mounts, which hold for its own pages too. Services
// without mounts have none.
const (
	mountHeaderTimeout = 10 * time.Second
	mountIdleTimeout   = 2 * time.Minute
)

// mcpHandlerName is the Handler of the events about requests to the MCP mount
// that have no event of their own.
const mcpHandlerName = "mcp"

// addMounts serves the products in servConf.Mounts. Their paths win over the
// commands of the service, also over a command that matches everything.
func addMounts(serverMux *http.ServeMux, srv *http.Server, sessions *sessionTracker, servConf parser.GideonServiceConfiguration, tr tracer.Tracer, canaries *canary.Detector, install *identity.Install) error {
	if servConf.Mounts == nil || servConf.Mounts.MCP == nil {
		return nil
	}
	limitConnections(srv)

	mount, err := MCP.NewMount(servConf, *servConf.Mounts.MCP, tr, canaries, install)
	if err != nil {
		return err
	}
	srv.RegisterOnShutdown(mount.Close)
	handler := sessions.track(serveMCP(mount, servConf, tr, canaries))
	for _, path := range MCP.MountPaths() {
		if strings.HasSuffix(path, "/") {
			path += "{$}" // only this path, and nothing below it
		}
		serverMux.HandleFunc(path, handler)
	}
	return nil
}

// limitConnections makes the server drop clients that send no request. Mounts
// set the deadlines for the rest of their requests themselves.
func limitConnections(srv *http.Server) {
	srv.ReadHeaderTimeout = mountHeaderTimeout
	srv.IdleTimeout = mountIdleTimeout
	srv.ConnState = func(conn net.Conn, state http.ConnState) {
		if state != http.StateActive {
			return
		}
		// The deadline for the reply of a mount stays until the reply is sent, so
		// it ends only here, before the next request on the connection.
		var deadline time.Time
		if srv.WriteTimeout > 0 {
			deadline = time.Now().Add(srv.WriteTimeout)
		}
		_ = conn.SetWriteDeadline(deadline)
	}
}

// serveMCP passes requests to mount. Its replies have the Server header of the
// web service, but no session cookie: that belongs to the pages of the service.
func serveMCP(mount *MCP.Mount, servConf parser.GideonServiceConfiguration, tr tracer.Tracer, canaries *canary.Detector) http.HandlerFunc {
	server := mountServerHeader(servConf)
	sendsCookies := sessionCookieName(servConf) != ""
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		// All events about the request have the same ID, and the session that
		// other requests of the client have.
		request = withRequestID(inMountSession(request, mount, sendsCookies))
		origin := requestOrigin(request, servConf)
		if server != "" {
			responseWriter.Header().Set("Server", server)
		}
		watched := canary.HTTPRequest{Path: request.URL.Path, RawQuery: request.URL.RawQuery}
		// The mount looks for canaries in the headers and body of a message.
		if request.Method != http.MethodPost {
			watched.Header = request.Header
		}
		canaries.HTTP(origin, watched)

		trace := func(body []byte) {
			traced, text := request, string(body[:min(len(body), maxTracedBody)])
			if mount.Conceals(origin.RemoteAddr, sentTexts(request, body)...) {
				traced, text = withoutContent(request, origin.RemoteAddr), redactedText
			}
			traceRequest(traced, tr, parser.Command{Name: mcpHandlerName}, servConf.Description, text, servConf.TrustedProxiesNets)
		}
		opensStream := mount.OpensStream(request)
		if opensStream {
			trace(nil) // it can stay open for long
		}
		body, recorded := mount.Serve(responseWriter, request, MCP.Origin{
			RequestID:  origin.SessionID,
			SessionID:  origin.ClientSession,
			RemoteAddr: origin.RemoteAddr,
		})
		if !recorded && !opensStream {
			trace(body)
		}
	}
}

// sentTexts returns everything in a request that gets into its event.
func sentTexts(request *http.Request, body []byte) []string {
	texts := []string{request.RequestURI, request.Host, string(body)}
	for name, values := range request.Header {
		texts = append(append(texts, name), values...)
	}
	return texts
}

// withoutContent returns a copy of a request for its event that has only the
// method, the path and the address of the client.
func withoutContent(request *http.Request, remoteAddr string) *http.Request {
	bare := request.Clone(request.Context())
	bare.Header, bare.Host = http.Header{}, ""
	bare.RequestURI, bare.RemoteAddr = request.URL.Path, remoteAddr
	return bare
}

// inMountSession puts a request in the session that the mount knows it by, if
// there is one. A session cookie wins.
func inMountSession(request *http.Request, mount *MCP.Mount, sendsCookies bool) *http.Request {
	session := mount.SessionOf(request)
	// A client without a valid cookie would get one from the pages.
	hasCookie := sendsCookies && sessionOf(request).cookie == nil
	if session == "" || hasCookie {
		return request
	}
	return request.WithContext(context.WithValue(request.Context(), clientSessionKey{}, clientSession{id: session}))
}

// mountServerHeader returns the Server header that the pages of a service have.
func mountServerHeader(servConf parser.GideonServiceConfiguration) string {
	// A service that matches every path has no fallback command.
	for _, command := range append([]parser.Command{servConf.FallbackCommand}, servConf.Commands...) {
		// Live variables are filled only for the pages.
		if server := headerValue(command.Headers, "Server"); server != "" && !strings.Contains(server, "{{") {
			return server
		}
	}
	if servConf.Persona != nil {
		return servConf.ServerVersion
	}
	return ""
}
