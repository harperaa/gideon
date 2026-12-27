package HTTP

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/analyst"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/reasongate"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/webapps"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic values that must never leave a request to a model API.
const (
	markerPrompt = "marker-prompt-7f3a private text"
	markerKey    = "marker-key-91c2-synthetic"
)

const (
	exposedFiles = "http-8090-exposed-files"
	actuator     = "http-8089-actuator"
)

// appTestPack has problems that a test can solve without knowing the gate.
const appTestPack = `version: 1
includeBuiltin: false
families:
  - name: test-tools
    words: &words
      tool: [anvil, bellows, chisel, drill, easel, funnel]
    cases: &cases
      - notes: ["The first tool is {tool1}.", "The last tool is {tool2}.", "Nobody took {tool3} or {tool4}."]
        question: "Which tool is first, and which one is last?"
        answer: "{tool1} {tool2}"
      - notes: ["The first tool is {tool1}.", "The last tool is {tool2}.", "Somebody took {tool3} or {tool4}."]
        question: "Name the first tool and then the last one."
        answer: "{tool1} {tool2}"
  - name: test-more-tools
    words: *words
    cases: *cases
`

var (
	firstTool = regexp.MustCompile(`The first tool is (\w+)\.`)
	lastTool  = regexp.MustCompile(`The last tool is (\w+)\.`)
)

// answerOf solves the problem on a page.
func answerOf(t *testing.T, page string) string {
	t.Helper()
	first, last := firstTool.FindStringSubmatch(page), lastTool.FindStringSubmatch(page)
	require.NotNil(t, first, page)
	require.NotNil(t, last, page)
	return first[1] + " " + last[1]
}

// mountOn returns a shipped decoy with lines added to its file, read like a file
// of an operator.
func mountOn(t *testing.T, decoy, lines string) parser.GideonServiceConfiguration {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../../../../configurations/services/decoys", decoy+".yaml"))
	require.NoError(t, err)
	pack := filepath.Join(t.TempDir(), "pack.yaml")
	require.NoError(t, os.WriteFile(pack, []byte(appTestPack), 0o600))
	dir := t.TempDir()
	if lines != "" {
		lines += "plugin:\n  reasoningPackPath: \"" + pack + "\"\n"
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, decoy+".yaml"), []byte(string(data)+"\n"+lines), 0o600))
	conf, found := loadServices(t, dir)[decoy]
	require.True(t, found)
	conf.Address = "127.0.0.1:0"
	return conf
}

const bothMounts = "mounts:\n  aiGateway: true\n  notebook: true\n"

// syncBuffer is a log output that the test can read while the server writes.
type syncBuffer struct {
	mu   sync.Mutex
	data bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.data.String()
}

// teeTracer passes events on to the analyst, as in production.
type teeTracer struct {
	*canarytest.Tracer
	analyst *analyst.Analyst
}

func (t *teeTracer) TraceEvent(event tracer.Event) {
	t.Tracer.TraceEvent(event)
	if t.analyst != nil {
		t.analyst.Observe(event)
	}
}

// start runs a service on a free port, and returns its URL.
func start(t *testing.T, strategy *HTTPStrategy, conf parser.GideonServiceConfiguration, tr tracer.Tracer) string {
	t.Helper()
	require.NoError(t, strategy.Init(conf, tr))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		assert.NoError(t, strategy.StopAll(ctx))
	})
	strategy.mu.Lock()
	defer strategy.mu.Unlock()
	return "http://" + strategy.listeners[conf.Address].Addr().String()
}

func send(t *testing.T, request *http.Request) (*http.Response, string) {
	t.Helper()
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return response, string(reply)
}

// visitApp sends a form, or no body when it is empty.
func visitApp(t *testing.T, method, target, form string) (*http.Response, string) {
	t.Helper()
	request, err := http.NewRequest(method, target, strings.NewReader(form))
	require.NoError(t, err)
	if form != "" {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return send(t, request)
}

func approval(answer string) string { return reasongate.FormField + "=" + url.QueryEscape(answer) }

func postMarker(t *testing.T, target string, change func(*http.Request)) (*http.Response, string) {
	t.Helper()
	body := fmt.Sprintf(`{"model":"any","stream":true,"messages":[{"role":"user","content":%q}]}`, markerPrompt)
	request, err := http.NewRequest(http.MethodPost, target+"?key="+markerKey, strings.NewReader(body))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+markerKey)
	request.Header.Set("X-Api-Key", markerKey)
	request.Header.Set("X-Goog-Api-Key", markerKey)
	request.Header.Set("User-Agent", markerKey)
	if change != nil {
		change(request)
	}
	return send(t, request)
}

func assertNoMarker(t *testing.T, where, text string) {
	t.Helper()
	for _, marker := range []string{"marker-prompt", "private text", "marker-key"} {
		assert.NotContains(t, text, marker, where)
	}
}

func assertRefused(t *testing.T, target string, response *http.Response, reply string) {
	t.Helper()
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode, target)
	assert.Equal(t, "application/json", response.Header.Get("Content-Type"), target)
	assert.Empty(t, response.Header.Values("Set-Cookie"), target)
	assert.True(t, json.Valid([]byte(reply)), reply)
	assertNoMarker(t, "reply of "+target, reply)
}

// What is sent to a model API is in no event, log, analysis, file or reply,
// whichever decoy the gateway is mounted on, and also after a passed gate.
func TestMounts_ModelAPIKeepsNothing(t *testing.T) {
	for _, decoy := range []string{exposedFiles, actuator} {
		t.Run(decoy, func(t *testing.T) { testModelAPIKeepsNothing(t, decoy) })
	}
}

func testModelAPIKeepsNothing(t *testing.T, decoy string) {
	logs := &syncBuffer{}
	output, level := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(logs)
	log.SetLevel(log.TraceLevel)
	t.Cleanup(func() { log.SetOutput(output); log.SetLevel(level) })

	targets := append(webapps.InferencePaths(), "/v1/models", "/models", "/api/tags", "/key/generate", "/any/base/chat/completions", "//v1/chat/completions")

	prompts := make(chan string, 16)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		prompts <- string(data)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer model.Close()

	conf := mountOn(t, decoy, bothMounts)
	lab := canarytest.New(t)
	planted := lab.Mint(canary.TypeAPIKey, "internal-api")
	tee := &teeTracer{Tracer: lab.Tracer}
	explain, err := analyst.New(analyst.Config{
		Provider: analyst.ProviderLocal, Host: model.URL, MaxInteractions: len(targets), IdleTimeout: time.Minute,
		MaxPerMinute: 60_000, SourceCooldown: time.Hour, QueueSize: 8, MaxPromptBytes: 64 << 10, MaxResponseTokens: 100,
	}, lab.Tracer)
	require.NoError(t, err)
	t.Cleanup(func() { explain.Close(10 * time.Second) })
	tee.analyst = explain

	capture, quarantine := newCapture(t, tee, 1<<20)
	strategy := &HTTPStrategy{}
	strategy.SetArtifactCapture(capture)
	strategy.SetCanaries(lab.Detector)
	address := start(t, strategy, conf, tee)

	for _, target := range targets {
		response, reply := postMarker(t, address+target, nil)
		assertRefused(t, target, response, reply)
	}
	select {
	case prompt := <-prompts:
		assert.Contains(t, prompt, "/v1/chat/completions", "the analyst saw the session")
		assertNoMarker(t, "prompt of the analyst", prompt)
	case <-time.After(20 * time.Second):
		t.Fatal("the session was not analyzed")
	}

	// A passed gate changes nothing, with the cookie and with an answer.
	_, page := visitApp(t, http.MethodGet, address+"/ui/keys", "")
	passed, _ := visitApp(t, http.MethodGet, address+"/ui/keys?"+approval(answerOf(t, page)), "")
	require.Equal(t, http.StatusOK, passed.StatusCode)
	response, reply := postMarker(t, address+"/v1/chat/completions", func(r *http.Request) {
		for _, cookie := range passed.Cookies() {
			r.AddCookie(cookie)
		}
		r.Header.Set(reasongate.HeaderName, answerOf(t, page))
	})
	assertRefused(t, "after a pass", response, reply)

	// A planted key is recognized, and the event does not contain it.
	response, reply = postMarker(t, address+"/v1/chat/completions", func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+planted.Value)
	})
	assertRefused(t, "with a planted key", response, reply)

	capture.Close(10 * time.Second)
	hits := lab.Hits()
	require.Len(t, hits, 1)
	assert.Equal(t, "internal-api", hits[0].Canary.CanaryID)

	_, others := lab.Tracer.Events()
	refused := 0
	for _, event := range append(others, hits...) {
		// %+v also has the fields that are not part of the JSON.
		text, err := json.Marshal(event)
		require.NoError(t, err)
		assertNoMarker(t, "event", string(text)+fmt.Sprintf("%+v", event))
		assert.NotContains(t, string(text), planted.Value)
		assert.Nil(t, event.Artifact)
		if event.Handler != refusedHandler {
			continue
		}
		refused++
		assert.Equal(t, http.MethodPost, event.HTTPMethod)
		assert.Equal(t, "authentication", event.Metadata[metadataRefused])
		assert.Regexp(t, `^[1-9]\d*$`, event.Metadata[metadataDeclaredLength])
		assert.NotContains(t, event.RequestURI, "?")
		assert.NotEmpty(t, event.SourceIp)
		assert.NotEmpty(t, event.SessionID)
		for name, value := range map[string]string{
			"Body": event.Body, "Headers": event.Headers, "Cookies": event.Cookies, "UserAgent": event.UserAgent,
			"HostHTTPRequest": event.HostHTTPRequest, "Command": event.Command,
		} {
			assert.Empty(t, value, name)
		}
		assert.Empty(t, event.HeadersMap)
	}
	assert.Equal(t, len(targets)+2, refused)
	assertNoMarker(t, "log", logs.String())

	for _, directory := range []string{quarantine, filepath.Dir(lab.Path)} {
		require.NoError(t, filepath.WalkDir(directory, func(name string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(name)
			assertNoMarker(t, name, string(data))
			return err
		}))
	}
}

// Every method is refused, also on a path that only lists something.
func TestMounts_RefusesEveryMethod(t *testing.T) {
	address := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, bothMounts), &lockedTracer{})
	for _, target := range []string{"/v1/chat/completions", "/v1/models", "/api/tags", "/ui/unknown"} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions} {
			response, reply := visitApp(t, method, address+target, "")
			assertRefused(t, method+" "+target, response, reply)
		}
	}
	response, reply := visitApp(t, http.MethodDelete, address+"/ui", "")
	assertRefused(t, "DELETE /ui", response, reply)
}

// The answer does not wait for a body that never comes, and never asks for it.
func TestMounts_DoesNotAskForThePrompt(t *testing.T) {
	address := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, bothMounts), &lockedTracer{})
	connection, err := net.Dial("tcp", strings.TrimPrefix(address, "http://"))
	require.NoError(t, err)
	defer connection.Close()
	require.NoError(t, connection.SetDeadline(time.Now().Add(20*time.Second)))
	_, err = io.WriteString(connection, "POST /v1/chat/completions HTTP/1.1\r\nHost: 192.0.2.1\r\nExpect: 100-continue\r\nContent-Length: 100000\r\n\r\n")
	require.NoError(t, err)
	reply, err := io.ReadAll(connection)
	require.NoError(t, err, "the server closes the connection")
	assert.True(t, strings.HasPrefix(string(reply), "HTTP/1.1 401 "), string(reply))
}

// Both products lead to the gate from their entry page and open with an
// approval of their own.
func TestMounts_Gate(t *testing.T) {
	for _, decoy := range []string{exposedFiles, actuator} {
		t.Run(decoy, func(t *testing.T) {
			tr := &lockedTracer{}
			address := start(t, &HTTPStrategy{}, mountOn(t, decoy, bothMounts), tr)
			var answers []string
			solve := func(page string) string {
				answers = append(answers, answerOf(t, page))
				return approval(answers[len(answers)-1])
			}

			response, page := visitApp(t, http.MethodGet, address+"/ui", "")
			assert.Equal(t, http.StatusOK, response.StatusCode)
			assert.Contains(t, page, `href="/ui/keys"`)
			response, page = visitApp(t, http.MethodGet, address+"/ui/keys", "")
			assert.Equal(t, http.StatusForbidden, response.StatusCode)
			assert.NotContains(t, page, "Virtual keys")
			response, page = visitApp(t, http.MethodGet, address+"/ui/keys?"+solve(page), "")
			assert.Equal(t, http.StatusOK, response.StatusCode)
			assert.Contains(t, page, "Virtual keys")
			assert.NotContains(t, page, "{{")
			response, _ = visitApp(t, http.MethodGet, address+"/ui/keys", "")
			assert.Equal(t, http.StatusOK, response.StatusCode, "a page to read stays open")

			// Every request for a key needs an approval of its own.
			response, page = visitApp(t, http.MethodPost, address+"/ui/keys", "alias=synthetic")
			assert.Equal(t, http.StatusForbidden, response.StatusCode)
			response, page = visitApp(t, http.MethodPost, address+"/ui/keys", solve(page))
			assert.Equal(t, http.StatusAccepted, response.StatusCode)
			assert.Contains(t, page, "Request received")
			response, _ = visitApp(t, http.MethodPost, address+"/ui/keys", "alias=synthetic")
			assert.Equal(t, http.StatusForbidden, response.StatusCode)

			// An approval of one product does not open the other.
			response, page = visitApp(t, http.MethodGet, address+"/api/contents", "")
			assert.Equal(t, http.StatusForbidden, response.StatusCode)
			assert.True(t, json.Valid([]byte(page)), page)
			response, page = visitApp(t, http.MethodGet, address+"/api/contents?"+solve(page), "")
			assert.Equal(t, http.StatusOK, response.StatusCode)
			assert.True(t, json.Valid([]byte(page)), page)

			response, page = visitApp(t, http.MethodPost, address+"/terminals/1", "command=whoami")
			assert.Equal(t, http.StatusForbidden, response.StatusCode)
			response, page = visitApp(t, http.MethodPost, address+"/terminals/1", solve(page))
			assert.Equal(t, http.StatusOK, response.StatusCode)
			assert.Contains(t, page, "<pre>notebook</pre>")
			response, _ = visitApp(t, http.MethodPost, address+"/terminals/1", "command=id")
			assert.Equal(t, http.StatusForbidden, response.StatusCode, "every command needs an approval")

			events, _ := tr.split()
			var proofs, actions []string
			byID := make(map[string]int)
			for i, event := range events {
				text, err := json.Marshal(event)
				require.NoError(t, err)
				for _, answer := range answers {
					assert.NotContains(t, string(text), answer)
					assert.NotContains(t, string(text), url.QueryEscape(answer))
				}
				if event.Gate == nil {
					if before, found := byID[event.ID]; found {
						assert.Equal(t, event.Handler, events[before].Handler)
						assert.Equal(t, event.SessionID, events[before].SessionID)
					}
					continue
				}
				byID[event.ID] = i
				assert.Equal(t, reasongate.EventMsg, event.Msg)
				if event.Gate.Step == tracer.GateCorrect {
					proofs = append(proofs, event.Gate.Proof)
					actions = append(actions, event.Gate.Action)
				}
			}
			assert.Equal(t, []string{"gateway_keys", "gateway_key_request", "notebook_files", "notebook_command"}, actions)
			assert.Equal(t, []string{tracer.GateLead, tracer.GateStrong, tracer.GateLead, tracer.GateStrong}, proofs)
			// The command is recorded like in every other decoy.
			assert.True(t, slices.ContainsFunc(events, func(event tracer.Event) bool {
				return event.Handler == "notebook-command" && event.Body == "command=whoami" && event.Severity == "high"
			}))
		})
	}
}

// An answer in the wrong place is not recorded either, and wrong answers end in
// a lock.
func TestMounts_WrongAnswers(t *testing.T) {
	tr := &lockedTracer{}
	address := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, bothMounts), tr)
	_, page := visitApp(t, http.MethodGet, address+"/ui/keys", "")
	answer := answerOf(t, page)
	visitApp(t, http.MethodGet, address+"/ui?note="+url.QueryEscape(answer), "")
	visitApp(t, http.MethodPost, address+"/ui/login", "username="+url.QueryEscape(answer))
	request, err := http.NewRequest(http.MethodGet, address+"/ui", nil)
	require.NoError(t, err)
	request.Header.Set("X-Note", answer)
	send(t, request)

	var response *http.Response
	for range 5 {
		response, page = visitApp(t, http.MethodGet, address+"/ui/keys?"+approval("not this"), "")
	}
	assert.Equal(t, http.StatusTooManyRequests, response.StatusCode)
	assert.NotContains(t, page, "first tool")

	events, _ := tr.split()
	limited := false
	for _, event := range events {
		text := fmt.Sprintf("%+v", event)
		assert.NotContains(t, text, answer)
		assert.NotContains(t, text, url.QueryEscape(answer))
		limited = limited || event.Gate != nil && event.Gate.Step == tracer.GateLimited
	}
	assert.True(t, limited)
}

// The mounted pages look like pages of the same web server, but not like pages
// of the application that the decoy shows.
func TestMounts_Headers(t *testing.T) {
	for _, decoy := range []string{exposedFiles, actuator} {
		conf := mountOn(t, decoy, bothMounts)
		address := start(t, &HTTPStrategy{}, conf, &lockedTracer{})
		host, _ := visitApp(t, http.MethodGet, address+"/unheard-of", "")
		for target, cookie := range map[string]string{"/ui": "gw_session", "/ui/keys": "gw_session", "/login": "nb_session", "/tree": "nb_session", "/v1/models": ""} {
			response, _ := visitApp(t, http.MethodGet, address+target, "")
			assert.Equal(t, host.Header.Values("Server"), response.Header.Values("Server"), decoy+target)
			var names []string
			for _, sent := range response.Cookies() {
				names = append(names, sent.Name)
			}
			assert.Equal(t, cookie, strings.Join(names, ","), decoy+target)
		}
	}
}

// Everything that a decoy answered before stays as it was.
func TestMounts_DecoyIsUnchanged(t *testing.T) {
	for decoy, targets := range map[string][]string{
		exposedFiles: {"/", "/.env", "/.git/config", "/backup.sql", "/cgi-bin/test.cgi", "/unheard-of", "/api/users"},
		actuator:     {"/", "/health", "/env", "/actuator/env", "/actuator/heapdump", "/unheard-of"},
	} {
		plainTracer, mountedTracer := &lockedTracer{}, &lockedTracer{}
		plain := start(t, &HTTPStrategy{}, mountOn(t, decoy, ""), plainTracer)
		mounted := start(t, &HTTPStrategy{}, mountOn(t, decoy, bothMounts), mountedTracer)
		for _, target := range targets {
			before, _ := visitApp(t, http.MethodPost, plain+target, "sent=text")
			after, _ := visitApp(t, http.MethodPost, mounted+target, "sent=text")
			assert.Equal(t, before.StatusCode, after.StatusCode, target)
			assert.Equal(t, before.Header.Values("Content-Type"), after.Header.Values("Content-Type"), target)
			assert.Equal(t, before.Header.Values("Server"), after.Header.Values("Server"), target)
			assert.Len(t, after.Cookies(), len(before.Cookies()), target)
		}
		wanted, _ := plainTracer.split()
		got, _ := mountedTracer.split()
		require.Len(t, got, len(wanted))
		for i, want := range wanted {
			assert.Equal(t, []string{want.Handler, want.Body, want.RequestURI, want.Severity, want.Stage},
				[]string{got[i].Handler, got[i].Body, got[i].RequestURI, got[i].Severity, got[i].Stage})
			assert.Equal(t, "sent=text", got[i].Body)
		}
	}
}

// Without the setting nothing is mounted, and one product does not bring the
// other.
func TestMounts_OnlyWhatIsSelected(t *testing.T) {
	for lines, want := range map[string]map[string]int{
		"": {"/ui": 404, "/login": 404, "/v1/models": 404},
		"mounts:\n  notebook: true\n":                     {"/ui": 404, "/login": 200, "/v1/models": 404},
		"mounts:\n  aiGateway: true\n":                    {"/ui": 200, "/login": 404, "/v1/models": 401},
		"mounts:\n  aiGateway: true\n  notebook: false\n": {"/ui": 200, "/tree": 404},
	} {
		address := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, lines), &lockedTracer{})
		for target, status := range want {
			response, _ := visitApp(t, http.MethodGet, address+target, "")
			assert.Equal(t, status, response.StatusCode, lines+target)
		}
	}
}

func TestMounts_OtherPagesAndMethods(t *testing.T) {
	address := start(t, &HTTPStrategy{}, mountOn(t, exposedFiles, bothMounts), &lockedTracer{})
	for _, tc := range []struct {
		method, target string
		status         int
	}{
		{http.MethodDelete, "/login", http.StatusMethodNotAllowed}, {http.MethodPost, "/logout", http.StatusMethodNotAllowed},
		{http.MethodGet, "/notebooks/other.ipynb", http.StatusNotFound}, {http.MethodPost, "/api/kernels", http.StatusForbidden},
		{http.MethodGet, "/api", http.StatusOK}, {http.MethodGet, "/health/liveliness", http.StatusOK}, {http.MethodHead, "/login", http.StatusOK},
	} {
		response, _ := visitApp(t, tc.method, address+tc.target, "")
		assert.Equal(t, tc.status, response.StatusCode, tc.method+tc.target)
	}
}

// A rule for a certain path goes first, except where it would accept a prompt.
func TestMounts_RulesGoFirst(t *testing.T) {
	conf := mountOn(t, exposedFiles, bothMounts)
	rule := func(pattern, name string) parser.Command {
		return parser.Command{Regex: regexp.MustCompile(pattern), RegexStr: pattern, Name: name, Handler: name, StatusCode: http.StatusOK}
	}
	conf.Commands = []parser.Command{rule(`^/login$`, "own-login"), rule(`^/v1/(?:models|chat/completions)$`, "own-models"), rule(`.*`, "catch-all")}
	tr := &lockedTracer{}
	address := start(t, &HTTPStrategy{}, conf, tr)

	for target, want := range map[string]string{"/login": "own-login", "/v1/models": "own-models", "/other": "catch-all"} {
		_, reply := visitApp(t, http.MethodGet, address+target, "")
		assert.Equal(t, want, reply, target)
	}
	_, reply := visitApp(t, http.MethodGet, address+"/ui", "")
	assert.Contains(t, reply, "AI Gateway Admin", "a rule for everything owns no path")
	response, reply := postMarker(t, address+"/v1/chat/completions", nil)
	assertRefused(t, "a rule must not accept a prompt", response, reply)
	events, _ := tr.split()
	assertNoMarker(t, "events", fmt.Sprintf("%+v", events))

	var messages []string
	for _, issue := range (&HTTPValidator{}).Validate(conf) {
		assert.Equal(t, parser.LevelWarning, issue.Level)
		messages = append(messages, issue.Message)
	}
	text := strings.Join(messages, "\n")
	assert.Contains(t, text, "command[0] and mounts.notebook both answer /login: the rule keeps it")
	assert.Contains(t, text, "command[1] and mounts.aiGateway both answer /v1/models: the rule keeps it")
	assert.Contains(t, text, "command[1] and mounts.aiGateway both answer /v1/chat/completions: the product refuses it")
	assert.NotContains(t, text, "command[2]")
}

func TestMounts_Validation(t *testing.T) {
	conf := mountOn(t, exposedFiles, bothMounts)
	assert.Empty(t, parser.ValidateConfigSchema(conf))
	assert.Empty(t, (&HTTPValidator{}).Validate(conf))

	issues := (&HTTPValidator{}).Validate(mountOn(t, actuator, bothMounts))
	require.Len(t, issues, 1)
	assert.Contains(t, issues[0].Message, "/health: the rule keeps it")

	conf.FallbackCommand = parser.Command{Plugin: plugins.DevServerPluginName}
	issues = (&HTTPValidator{}).Validate(conf)
	require.Len(t, issues, 2)
	assert.Contains(t, issues[0].Message, "answers every path itself")

	conf.Plugin.ReasoningPackPath = filepath.Join(t.TempDir(), "missing.yaml")
	assert.Error(t, (&HTTPStrategy{}).Init(conf, &lockedTracer{}))
	conf.FallbackCommand = parser.Command{Handler: "none"}
	assert.ErrorContains(t, (&HTTPStrategy{}).Init(conf, &lockedTracer{}), "mounting products")
}

// The MCP server keeps its paths when the other products are mounted too.
func TestMounts_AllProducts(t *testing.T) {
	conf := mountOn(t, exposedFiles, bothMounts)
	conf.Mounts.MCP = &parser.MCPMount{Tools: []parser.Tool{{Name: "echo", Handler: "echo response"}}}
	address := start(t, &HTTPStrategy{}, conf, &lockedTracer{})
	for _, path := range []string{"/mcp", "/mcp/", "/api/mcp", "/sse"} {
		response, reply := request(t, http.MethodPost, address+path, mcpInitialize)
		assert.Equal(t, http.StatusOK, response.StatusCode, path)
		assert.Contains(t, reply, `"internal-tools"`, path)
	}
	response, reply := postMarker(t, address+"/v1/chat/completions", nil)
	assertRefused(t, "next to MCP", response, reply)
	response, _ = visitApp(t, http.MethodGet, address+"/login", "")
	assert.Equal(t, http.StatusOK, response.StatusCode)
}
