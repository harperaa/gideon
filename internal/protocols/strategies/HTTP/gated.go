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

// newResponder returns buildHTTPResponse, or one that also serves the site
// behind a reasoning gate that the service uses.
func newResponder(servConf parser.GideonServiceConfiguration) (responder, error) {
	site, gate, err := plugins.NewSiteGate(servConf)
	if err != nil {
		return nil, err
	}
	if site == nil {
		return buildHTTPResponse, nil
	}
	return (&gatedResponder{site: site, gate: gate}).respond, nil
}

// Limits of a server with a gated site, against clients that are slow on
// purpose.
const (
	gatedReadTimeout  = 20 * time.Second
	gatedWriteTimeout = 30 * time.Second
	gatedIdleTimeout  = 2 * time.Minute
	gatedHeaderBytes  = 64 << 10
)

func limitGatedServer(server *http.Server, servConf parser.GideonServiceConfiguration) {
	if plugins.GatedPlugin(servConf) == "" {
		return
	}
	server.ReadTimeout, server.WriteTimeout, server.IdleTimeout = gatedReadTimeout, gatedWriteTimeout, gatedIdleTimeout
	server.MaxHeaderBytes = gatedHeaderBytes
}

type gatedResponder struct {
	site plugins.GatedSite
	gate *reasongate.Gate
}

func (g *gatedResponder) respond(servConf parser.GideonServiceConfiguration, tr tracer.Tracer, command parser.Command, request *http.Request) (httpResponse, error) {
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
	for _, header := range g.site.Headers() {
		if name, _, _ := strings.Cut(header, ":"); !hasHeader(headers, name) {
			headers = append(headers, header)
		}
	}
	return httpResponse{StatusCode: reply.Status, Headers: headers, Body: reply.Body}, nil
}
