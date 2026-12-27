package HTTP

import (
	"cmp"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/reasongate"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// responder answers a request that a command matched, and traces it.
type responder func(parser.GideonServiceConfiguration, tracer.Tracer, parser.Command, *http.Request) (httpResponse, error)

// gatedService is a service with a site behind a reasoning gate. Other rules of
// the service work as in every service. nil stands for a service without one.
type gatedService struct {
	site plugins.GatedSite
	gate *reasongate.Gate
	// headers go on every response of the port that has none of the same name.
	headers []string
}

// newGatedService also returns the configuration to run the service with,
// because what other rules send must fit the site.
func newGatedService(servConf parser.GideonServiceConfiguration) (parser.GideonServiceConfiguration, *gatedService, error) {
	site, gate, err := plugins.NewSiteGate(servConf)
	if err != nil || site == nil {
		return servConf, nil, err
	}
	service := &gatedService{site: site, gate: gate, headers: plugins.PortHeaders(servConf, site)}
	// Otherwise a persona fills in its own web server.
	servConf.ServerVersion = headerValue(service.headers, "Server")
	servConf.SessionCookie = cmp.Or(servConf.SessionCookie, site.SessionCookie())
	return servConf, service, nil
}

func (g *gatedService) responder() responder {
	if g == nil {
		return buildHTTPResponse
	}
	return g.respond
}

// Limits against clients that are slow on purpose. There is no limit for the
// whole response, so that a handler with a stream can share the port. The
// responses of the site are small and do not wait for the client.
const (
	gatedReadTimeout   = 20 * time.Second
	gatedHeaderTimeout = 10 * time.Second
	gatedIdleTimeout   = 2 * time.Minute
	gatedHeaderBytes   = 64 << 10
)

func (g *gatedService) limitServer(server *http.Server) {
	if g == nil {
		return
	}
	server.ReadHeaderTimeout, server.IdleTimeout, server.MaxHeaderBytes = gatedHeaderTimeout, gatedIdleTimeout, gatedHeaderBytes
}

// limitBody gives the client gatedReadTimeout to send its body.
func (g *gatedService) limitBody(next http.HandlerFunc) http.HandlerFunc {
	if g == nil {
		return next
	}
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		// Not every writer supports this, and the size is limited anyway.
		_ = http.NewResponseController(responseWriter).SetReadDeadline(time.Now().Add(gatedReadTimeout))
		next(responseWriter, request)
	}
}

// fillHeaders adds the headers of the port to every response, also to the
// redirects of the mux.
func (g *gatedService) fillHeaders(next http.Handler) http.Handler {
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		filling := &headerFiller{ResponseWriter: responseWriter, headers: g.headers}
		next.ServeHTTP(filling, request)
		filling.fill() // for a response without a status and a body
	})
}

// headerFiller adds the headers that are missing when the response starts.
type headerFiller struct {
	http.ResponseWriter
	headers []string
	started bool
}

func (w *headerFiller) fill() {
	if w.started {
		return
	}
	w.started = true
	for _, header := range w.headers {
		name, value, _ := strings.Cut(header, ":")
		if w.Header().Get(name) == "" {
			w.Header().Set(name, strings.TrimSpace(value))
		}
	}
}

func (w *headerFiller) WriteHeader(status int) {
	w.fill()
	w.ResponseWriter.WriteHeader(status)
}

func (w *headerFiller) Write(data []byte) (int, error) {
	w.fill()
	return w.ResponseWriter.Write(data)
}

// Flush lets handlers with a stream share the port.
func (w *headerFiller) Flush() {
	w.fill()
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *headerFiller) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (g *gatedService) respond(servConf parser.GideonServiceConfiguration, tr tracer.Tracer, command parser.Command, request *http.Request) (httpResponse, error) {
	if !plugins.IsGatedSite(command.Plugin) {
		return buildHTTPResponse(servConf, tr, command, request)
	}
	// All events about the request have the same ID.
	request = withRequestID(request)
	// A body that breaks off is used as far as it came.
	data, _ := io.ReadAll(io.LimitReader(request.Body, reasongate.MaxBody))
	body := string(data)
	visit := plugins.Visit{Request: request, Form: reasongate.ReadForm(request, body), Now: time.Now()}
	origin := requestOrigin(request, servConf)

	// Checked before the gate closes the problem.
	traced := request
	if g.gate.Conceals(origin.SourceIP, visit.Form.Answers()) {
		traced, body = visit.Form.Redact(request, body)
	}

	var reply plugins.SiteReply
	var steps []tracer.Gate
	if action, held, sensitive := g.site.Action(visit); sensitive {
		result := g.gate.Check(reasongate.Attempt{Source: origin.SourceIP, Action: action, Held: held, Answers: visit.Form.Answers()})
		steps = result.Steps
		if result.Passed {
			reply = g.site.Output(visit, result.Action, result.Held)
		} else {
			reply = g.site.Challenge(visit, result)
		}
	} else {
		reply = g.site.Page(visit)
	}

	// The configuration wins over the classification of the site.
	command.Name = cmp.Or(command.Name, reply.Name)
	command.Severity = cmp.Or(command.Severity, reply.Severity)
	command.Stage = cmp.Or(command.Stage, reply.Stage)
	// The steps come first, because the request can be the last one that the
	// analyst takes into a session.
	reasongate.Trace(tr, tracer.Event{
		ID:          origin.SessionID,
		SessionID:   origin.ClientSession,
		Protocol:    origin.Protocol,
		RemoteAddr:  origin.RemoteAddr,
		SourceIp:    origin.SourceIP,
		SourcePort:  origin.SourcePort,
		Description: servConf.Description,
		Handler:     command.Name,
	}, steps)
	traceRequest(traced, tr, command, servConf.Description, body, servConf.TrustedProxiesNets)

	headers := append(slices.Clone(command.Headers), fmt.Sprintf("Content-Type: %s", reply.ContentType))
	headers = append(headers, reply.Headers...)
	_, pages := g.site.Headers()
	for _, header := range pages {
		if name, _, _ := strings.Cut(header, ":"); !hasHeader(headers, name) {
			headers = append(headers, header)
		}
	}
	return httpResponse{StatusCode: reply.Status, Headers: headers, Body: reply.Body}, nil
}
