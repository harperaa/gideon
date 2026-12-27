package HTTP

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/reasongate"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
	"github.com/harperaa/gideon/v3/internal/webapps"
)

const (
	// refusedHandler is the Handler of the event for a refused request.
	refusedHandler = "ai-gateway-refused"

	// Keys of Event.Metadata for a refused request.
	metadataRefused        = "refused"
	metadataDeclaredLength = "declared_length"

	maxRefusedPath   = 1024
	maxRefusedMethod = 32

	// bodyTimeout is how long the server waits for the body of a request to a
	// mounted product, also for one that nobody reads.
	bodyTimeout = 10 * time.Second

	// approvalTTL is how long an approval opens the pages that only show
	// something, and maxApproved for how many sources that is remembered.
	approvalTTL = 30 * time.Minute
	maxApproved = 2048

	// redactedText replaces a text that has the answer to a problem in it.
	redactedText = "[redacted]"
)

// mountedApp is a product on a service.
type mountedApp struct {
	webapps.App
	conf     parser.GideonServiceConfiguration
	sessions *sessionTracker
	gate     *reasongate.Gate
	approved *ttlcache.Cache[string, struct{}]
}

// mounts passes requests on to the products of a service, or to the service.
type mounts struct {
	service http.Handler
	conf    parser.GideonServiceConfiguration
	server  string // the Server header of the service
	apps    []*mountedApp
	// refuses is set when the AI gateway is one of the products.
	refuses bool
	// owned are the rules of the service that are for certain paths.
	owned []*regexp.Regexp
	// connections finds the session of a refused request, without its headers.
	connections *sessionTracker

	tracer   tracer.Tracer
	capture  *artifacts.Capturer
	canaries *canary.Detector
}

// mountApps puts the products of a service in front of it. It must be the
// outermost handler, so that nothing of the service sees a request to the model
// API: no rule, no tracing, no canary scan, no upload capture, no session cookie.
func (httpStrategy *HTTPStrategy) mountApps(service http.Handler, conf parser.GideonServiceConfiguration, tr tracer.Tracer) (http.Handler, error) {
	if len(conf.Apps) == 0 {
		return service, nil
	}
	m := &mounts{
		service: service, conf: conf, server: mountServerHeader(conf), owned: ownedPaths(conf.Commands),
		connections: &sessionTracker{trustedProxies: conf.TrustedProxiesNets},
		tracer:      tr, capture: httpStrategy.capture, canaries: httpStrategy.canaries,
	}
	for _, app := range conf.Apps {
		// A gate for each product, so that approvals of one do not count for
		// another.
		gate, err := reasongate.New(reasongate.Options{PackPath: conf.Plugin.ReasoningPackPath})
		if err != nil {
			return nil, err
		}
		own := conf
		own.SessionCookie = app.Cookie
		m.apps = append(m.apps, &mountedApp{
			App: app, conf: own, sessions: newSessionTracker(own), gate: gate,
			approved: ttlcache.New[string, struct{}](maxApproved, approvalTTL, time.Now),
		})
		m.refuses = m.refuses || app.Name == webapps.AIGateway
	}
	return m, nil
}

// ServeHTTP decides with the method and the path alone.
func (m *mounts) ServeHTTP(responseWriter http.ResponseWriter, request *http.Request) {
	clean := webapps.Clean(request.URL.Path)
	api := webapps.NotModelAPI
	if m.refuses {
		api = webapps.ModelAPIOf(clean)
	}
	if api == webapps.Inference {
		m.refuse(responseWriter, request)
		return
	}
	// What the service answered before the product was mounted stays as it was.
	if ownsPath(m.owned, request.RequestURI) || ownsPath(m.owned, clean) {
		m.service.ServeHTTP(responseWriter, request)
		return
	}
	for _, app := range m.apps {
		page, found := app.Find(clean)
		if !found {
			continue
		}
		if allowed := request.Method == http.MethodGet || request.Method == http.MethodHead; !allowed {
			if request.Method != http.MethodPost || page.Post == nil {
				if api != webapps.NotModelAPI {
					break // refused below
				}
				page = webapps.Page{
					Name: page.Name, Severity: page.Severity, Stage: page.Stage, Status: http.StatusMethodNotAllowed,
					ContentType: "application/json", Body: `{"message": "Method Not Allowed"}`,
				}
			} else {
				page = *page.Post
			}
		}
		app.sessions.track(func(responseWriter http.ResponseWriter, request *http.Request) {
			m.serve(responseWriter, request, app, page, clean)
		})(responseWriter, request)
		return
	}
	if api != webapps.NotModelAPI {
		m.refuse(responseWriter, request)
		return
	}
	m.service.ServeHTTP(responseWriter, request)
}

// refuse answers with an authentication error, whatever was sent. The event has
// the path, the method and the declared length, and no query, header or body.
// Keys are only compared with the canaries, and a hit does not contain what was
// sent.
func (m *mounts) refuse(responseWriter http.ResponseWriter, original *http.Request) {
	// The server needs the original to end the request properly.
	request := withRequestID(original)
	request.Body = http.NoBody
	header := responseWriter.Header()
	if original.ContentLength != 0 {
		// The rest of the body can still be on its way.
		header.Set("Connection", "close")
		// Not every ResponseWriter has a connection, and then there is no wait.
		_ = http.NewResponseController(responseWriter).SetReadDeadline(time.Now().Add(bodyTimeout))
	}

	length := "unknown"
	if original.ContentLength >= 0 {
		length = strconv.FormatInt(original.ContentLength, 10)
	}
	origin := requestOrigin(request, m.conf)
	origin.ClientSession = m.connections.connectionID(request)
	m.tracer.TraceEvent(tracer.Event{
		Msg:         "HTTP New request",
		Protocol:    origin.Protocol,
		Status:      tracer.Stateless.String(),
		ID:          origin.SessionID,
		SessionID:   origin.ClientSession,
		RemoteAddr:  origin.RemoteAddr,
		SourceIp:    origin.SourceIP,
		SourcePort:  origin.SourcePort,
		Description: m.conf.Description,
		HTTPMethod:  cut(request.Method, maxRefusedMethod),
		RequestURI:  cut(request.URL.EscapedPath(), maxRefusedPath),
		Handler:     refusedHandler,
		Severity:    parser.SeverityMedium,
		Stage:       parser.StageEnumeration,
		Metadata:    map[string]string{metadataRefused: "authentication", metadataDeclaredLength: length},
	})
	if m.canaries.Enabled() {
		m.canaries.HTTP(origin, canary.HTTPRequest{Header: request.Header, Path: request.URL.Path, RawQuery: request.URL.RawQuery})
	}

	message := "Authentication Error, No api key passed in."
	if request.Header.Get("Authorization") != "" || request.Header.Get("X-Api-Key") != "" || request.Header.Get("Api-Key") != "" {
		message = "Authentication Error, Invalid proxy server token passed."
	}
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	m.setServer(header)
	responseWriter.WriteHeader(http.StatusUnauthorized)
	fmt.Fprintf(responseWriter, `{"error":{"message":%q,"type":"auth_error","param":"None","code":"401"}}`, message)
}

// serve answers a request to a page of a product, and records it like any other
// request to a decoy.
func (m *mounts) serve(responseWriter http.ResponseWriter, original *http.Request, app *mountedApp, page webapps.Page, clean string) {
	request := withRequestID(original)
	body := ""
	if request.ContentLength != 0 {
		control := http.NewResponseController(responseWriter)
		_ = control.SetReadDeadline(time.Now().Add(bodyTimeout))
		// A body that ends too early is handled as far as it came.
		data, _ := io.ReadAll(io.LimitReader(request.Body, reasongate.MaxBody))
		_ = control.SetReadDeadline(time.Time{})
		body = string(data)
	}
	form := reasongate.ReadForm(request, body)
	source, _ := realClientAddr(request, app.conf.TrustedProxiesNets)

	// Everything that records sees the request without the answer to a problem,
	// also when it was sent in a wrong place.
	recorded, recordedBody := form.Redact(request, body)
	conceals := func(text string) bool {
		decoded, err := url.QueryUnescape(text)
		return app.gate.Conceals(source, []string{text}) || err == nil && app.gate.Conceals(source, []string{decoded})
	}
	if conceals(recordedBody) {
		recordedBody = redactedText
	}
	if conceals(recorded.RequestURI) {
		recorded.RequestURI = redactedText
	}
	for name, values := range recorded.Header {
		if conceals(strings.Join(values, " ")) {
			recorded.Header[name] = []string{redactedText}
		}
	}
	recorded.Body = io.NopCloser(strings.NewReader(recordedBody))
	command := parser.Command{Name: page.Name, Severity: page.Severity, Stage: page.Stage}

	// Asked after the redaction, because the gate forgets a problem that it
	// closes. Its events come before the one about the request, which can be the
	// last one that the analyst takes into a session.
	status, reply := page.Status, page.Body
	if page.Action != "" {
		status, reply = m.approve(recorded, app, page, clean, form, source)
	}
	watchCanaries(captureUploads(func(responseWriter http.ResponseWriter, recorded *http.Request) {
		// Read here, so that the canary scan sees it.
		data, _ := io.ReadAll(recorded.Body)
		traceRequest(recorded, m.tracer, command, app.conf.Description, string(data), app.conf.TrustedProxiesNets)
		m.reply(responseWriter, recorded, page, status, reply)
	}, app.conf, m.capture), app.conf, m.canaries)(responseWriter, recorded)
}

// reply sends a page of a product.
func (m *mounts) reply(responseWriter http.ResponseWriter, request *http.Request, page webapps.Page, status int, body string) {
	host := requestHost(m.conf, request)
	header := responseWriter.Header()
	header.Set("Content-Type", page.ContentType)
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	m.setServer(header)
	setSessionCookie(responseWriter, request, nil)
	responseWriter.WriteHeader(status)
	if status == page.Status && !page.Terminal {
		// Only the page itself has variables. The rest can have words of a client.
		body = m.conf.Live.Render(body, time.Now(), &host)
	}
	io.WriteString(responseWriter, body)
}

// approve returns the page if the client has an approval for it, and otherwise
// the problem to solve.
func (m *mounts) approve(request *http.Request, app *mountedApp, page webapps.Page, clean string, form reasongate.Form, source string) (int, string) {
	held, answers := "", form.Answers()
	if page.Field != "" {
		held = form.Get(page.Field)
	}
	if _, approved := app.approved.Get(source); approved && !page.EveryTime && len(answers) == 0 {
		return page.Status, page.Body
	}
	result := app.gate.Check(reasongate.Attempt{Source: source, Action: page.Action, Held: held, Answers: answers})
	reasongate.Trace(m.tracer, m.gateEvent(request, app, page), result.Steps)
	switch {
	case result.Passed:
		app.approved.Set(source, struct{}{})
		if page.Terminal {
			output := m.conf.Live.Render(app.Output(result.Held), time.Now(), nil)
			return page.Status, webapps.TerminalPage(html.EscapeString(output))
		}
		return page.Status, page.Body
	case result.Locked:
		return http.StatusTooManyRequests, notice(app, page, "Too many approval attempts. Try again later.")
	}
	return http.StatusForbidden, challenge(app, page, clean, result)
}

// gateEvent returns the fields that the events of the gate share with the event
// about the request.
func (m *mounts) gateEvent(request *http.Request, app *mountedApp, page webapps.Page) tracer.Event {
	origin := requestOrigin(request, app.conf)
	return tracer.Event{
		Protocol: origin.Protocol, ID: origin.SessionID, SessionID: origin.ClientSession,
		RemoteAddr: origin.RemoteAddr, SourceIp: origin.SourceIP, SourcePort: origin.SourcePort,
		Description: app.conf.Description, Handler: page.Name,
	}
}

// setServer sends the same Server header as the service, so that all paths look
// like one web server.
func (m *mounts) setServer(header http.Header) {
	if m.server != "" {
		header.Set("Server", m.server)
	}
}

// catchAllProbes are paths that no rule for certain paths matches.
var catchAllProbes = []string{"/zq8-w4k1-x7", "/zq8-w4k1-x7/m3/r9.vjk?t=5"}

// ownedPaths returns the rules that are for certain paths, in contrast to those
// that match everything.
func ownedPaths(commands []parser.Command) []*regexp.Regexp {
	var owned []*regexp.Regexp
	for _, command := range commands {
		if command.Regex != nil && !(command.Regex.MatchString(catchAllProbes[0]) && command.Regex.MatchString(catchAllProbes[1])) {
			owned = append(owned, command.Regex)
		}
	}
	return owned
}

func ownsPath(owned []*regexp.Regexp, uri string) bool {
	for _, rule := range owned {
		if rule.MatchString(uri) {
			return true
		}
	}
	return false
}

// challenge shows the problem of a gate.
func challenge(app *mountedApp, page webapps.Page, clean string, result reasongate.Result) string {
	text := "Change approval needed."
	if result.Step != "" {
		text = "The last answer was not accepted. Here is a new approval note."
	}
	if strings.HasPrefix(page.ContentType, "application/json") {
		return jsonNotice(approvalNotice{Message: text, Problem: result.Problem, Instructions: reasongate.Instructions})
	}
	method := "get"
	if page.EveryTime {
		method = "post"
	}
	return notice(app, page, text) + "<pre>" + html.EscapeString(result.Problem) + "</pre>\n<p>" + html.EscapeString(reasongate.Instructions) + "</p>\n" +
		`<form method="` + method + `" action="` + html.EscapeString(clean) + `">` +
		`<label>Approval <input name="` + reasongate.FormField + `" type="text" autocomplete="off"></label> <button type="submit">Send</button></form>` + "\n"
}

func notice(app *mountedApp, page webapps.Page, text string) string {
	if strings.HasPrefix(page.ContentType, "application/json") {
		return jsonNotice(approvalNotice{Message: text})
	}
	return "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Approval - " + app.Title + "</title></head>\n<body><h1>" + app.Title +
		"</h1>\n<p>" + html.EscapeString(text) + "</p>\n"
}

// approvalNotice is what the JSON pages send instead of their content.
type approvalNotice struct {
	Message      string `json:"message"`
	Problem      string `json:"problem,omitempty"`
	Instructions string `json:"instructions,omitempty"`
}

func jsonNotice(content approvalNotice) string {
	// Strings always have a JSON form.
	data, _ := json.Marshal(content)
	return string(data)
}

func cut(text string, length int) string {
	return strings.ToValidUTF8(text[:min(len(text), length)], "")
}
