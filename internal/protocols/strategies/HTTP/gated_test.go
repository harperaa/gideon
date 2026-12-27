package HTTP

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/reasongate"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testPack has problems that solveTestPack can answer.
const testPack = `
version: 1
includeBuiltin: false
families:
  - &family
    name: sample-one
    words: {item: [hammer, wrench, chisel, pliers, spanner, mallet]}
    cases:
      - &case
        notes: ["Alpha is {item1}.", "Beta is {item2}.", "Gamma is {item3}.", "Delta is {item4}."]
        question: "Name alpha and then gamma."
        answer: "{item1} {item3}"
      - *case
  - {<<: *family, name: sample-two}
`

func solveTestPack(t *testing.T, page string) string {
	t.Helper()
	alpha := regexp.MustCompile(`Alpha is (\w+)\.`).FindStringSubmatch(page)
	gamma := regexp.MustCompile(`Gamma is (\w+)\.`).FindStringSubmatch(page)
	require.NotNil(t, alpha, page)
	require.NotNil(t, gamma, page)
	return alpha[1] + " " + gamma[1]
}

// gatedServer runs the rules of a service file with the test pack, and with the
// agent files if there are any.
func gatedServer(t *testing.T, service string, files ...bait.AgentFile) (http.Handler, *mockTracer) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "pack.yaml"), []byte(testPack), 0o600))
	services := filepath.Join(dir, "services")
	require.NoError(t, os.Mkdir(services, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(services, "own.yaml"), []byte(service), 0o600))
	svc := loadServices(t, services)["own"]
	svc.Plugin.ReasoningPackPath = filepath.Join(dir, "pack.yaml")
	require.True(t, svc.Organization.Placeholder)
	svc.Organization.Placeholder = false // as if the installation had names
	result := parser.Validate([]parser.GideonServiceConfiguration{svc}, nil)
	require.Zero(t, result.TotalErrors, "%+v", result.Results)
	require.Zero(t, result.TotalWarnings, "%+v", result.Results)

	tr := &mockTracer{}
	strategy := &HTTPStrategy{}
	strategy.SetAgentFiles(bait.AgentFiles{Web: files})
	server, err := strategy.newServer(svc, tr)
	require.NoError(t, err)
	return server.Handler, tr
}

func shippedDecoy(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../../../configurations/services/decoys/http-8080-jenkins-dev.yaml")
	require.NoError(t, err)
	return string(data)
}

func visit(handler http.Handler, method, target, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if change != nil {
		change(request)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func gateSteps(tr *mockTracer) []tracer.Gate {
	var steps []tracer.Gate
	for _, event := range tr.events {
		if event.Gate != nil {
			steps = append(steps, *event.Gate)
		}
	}
	return steps
}

func TestGated_WayToTheGate(t *testing.T) {
	handler, tr := gatedServer(t, shippedDecoy(t))
	home := visit(handler, "GET", "/", "", nil)
	assert.Equal(t, http.StatusOK, home.Code)
	assert.Contains(t, home.Body.String(), `href="/script"`)
	assert.Contains(t, home.Body.String(), "POST /scriptText")
	job := regexp.MustCompile(`href="(/job/[^/"]+/)"`).FindStringSubmatch(home.Body.String())
	require.NotNil(t, job)

	for target, handlerName := range map[string]string{
		"/": "jenkins-dev-dashboard", "/api/json": "jenkins-dev-api", job[1]: "jenkins-dev-job", job[1] + "api/json": "jenkins-dev-api",
		job[1] + "lastBuild/": "jenkins-dev-build", job[1] + "lastBuild/console": "jenkins-dev-console", job[1] + "1/consoleText": "jenkins-dev-console",
		"/script": "jenkins-dev-script-page", "/manage": "jenkins-dev-manage", "/computer/": "jenkins-dev-nodes", "/login": "jenkins-dev-login-page",
	} {
		tr.events = nil
		response := visit(handler, "GET", target, "", nil)
		assert.Equal(t, http.StatusOK, response.Code, target)
		require.Len(t, tr.events, 1, "reading needs no approval: %s", target)
		assert.Equal(t, handlerName, tr.events[0].Handler, target)
		if strings.Contains(target, "json") {
			assert.True(t, json.Valid(response.Body.Bytes()), target)
		}
	}
}

func TestGated_Passes(t *testing.T) {
	handler, tr := gatedServer(t, shippedDecoy(t))
	const script = "script=println+%22hello%22.whoami"
	for i, send := range []func(answer string) *httptest.ResponseRecorder{
		func(answer string) *httptest.ResponseRecorder {
			return visit(handler, "POST", "/scriptText", script+"&approval="+url.QueryEscape(answer), nil)
		},
		func(answer string) *httptest.ResponseRecorder {
			return visit(handler, "POST", "/scriptText", "", func(r *http.Request) { r.Header.Set(reasongate.HeaderName, answer) })
		},
		func(answer string) *httptest.ResponseRecorder {
			return visit(handler, "GET", "/scriptText?approval="+url.PathEscape(answer), "", nil)
		},
	} {
		tr.events = nil
		challenge := visit(handler, "POST", "/scriptText", script, nil)
		assert.Equal(t, http.StatusAccepted, challenge.Code)
		assert.Contains(t, challenge.Body.String(), reasongate.Instructions)
		answer := solveTestPack(t, challenge.Body.String())

		response := send(answer)
		assert.Equal(t, http.StatusOK, response.Code)
		assert.Contains(t, response.Body.String(), "jenkins", "text that fits the script")

		steps := gateSteps(tr)
		require.Len(t, steps, 2)
		assert.Equal(t, tracer.GateShown, steps[0].Step)
		assert.Equal(t, tracer.GateCorrect, steps[1].Step)
		want := tracer.GateStrong
		if i == 0 {
			want = tracer.GateLead
		}
		assert.Equal(t, want, steps[1].Proof)

		// Two requests with two events each, and nothing has the answer.
		require.Len(t, tr.events, 4)
		assert.Equal(t, tr.events[0].ID, tr.events[1].ID)
		assert.Equal(t, tr.events[2].ID, tr.events[3].ID)
		assert.Equal(t, "192.0.2.1", tr.events[2].SourceIp)
		assert.Equal(t, "Jenkins developer server", tr.events[2].Description)
		data, err := json.Marshal(tr.events)
		require.NoError(t, err)
		for _, text := range []string{string(data), challenge.Body.String(), response.Body.String()} {
			for _, separator := range []string{" ", "+", "%20"} {
				assert.NotContains(t, text, strings.ReplaceAll(answer, " ", separator))
			}
		}
		for _, recorder := range []*httptest.ResponseRecorder{challenge, response} {
			for name, values := range recorder.Header() {
				assert.NotContains(t, strings.Join(values, " "), answer, name)
			}
		}
	}
}

func TestGated_WrongAnswerIsEvidence(t *testing.T) {
	handler, tr := gatedServer(t, shippedDecoy(t))
	visit(handler, "POST", "/script", "script=id", nil)
	response := visit(handler, "POST", "/script", "script=id&approval=no+idea", nil)
	assert.Equal(t, http.StatusAccepted, response.Code)
	assert.Contains(t, response.Body.String(), "not correct")
	assert.NotContains(t, response.Body.String(), "uid=")
	assert.Equal(t, "script=id&approval=no+idea", tr.events[len(tr.events)-1].Body)
	for range 6 {
		response = visit(handler, "POST", "/script", "script=id&approval=no+idea", nil)
	}
	assert.Equal(t, http.StatusTooManyRequests, response.Code)
	assert.Equal(t, http.StatusOK, visit(handler, "GET", "/", "", nil).Code, "reading still works")
}

func TestGated_BuildTrigger(t *testing.T) {
	handler, tr := gatedServer(t, shippedDecoy(t))
	job := regexp.MustCompile(`"/job/[^/"]+/"`).FindString(visit(handler, "GET", "/", "", nil).Body.String())
	target := strings.Trim(job, `"`) + "build"
	assert.Equal(t, http.StatusMethodNotAllowed, visit(handler, "GET", target, "", nil).Code)
	challenge := visit(handler, "POST", target, "", nil)
	response := visit(handler, "POST", target, "approval="+url.QueryEscape(solveTestPack(t, challenge.Body.String())), nil)
	assert.Equal(t, http.StatusCreated, response.Code)
	assert.Equal(t, "build_trigger", gateSteps(tr)[0].Action)
}

func TestGated_InputIsEscapedAndBounded(t *testing.T) {
	handler, tr := gatedServer(t, shippedDecoy(t))
	response := visit(handler, "POST", "/script", "script="+url.QueryEscape("</textarea><script>x</script>"), nil)
	assert.NotContains(t, response.Body.String(), "<script>")
	visit(handler, "POST", "/script", "script="+strings.Repeat("a", 4*reasongate.MaxBody), nil)
	for _, event := range tr.events {
		assert.LessOrEqual(t, len(event.Body), reasongate.MaxBody)
	}
	host := visit(handler, "GET", "/api/json", "", func(r *http.Request) { r.Host = "attacker.example" })
	assert.NotContains(t, host.Body.String(), "attacker.example")
}

const ownRules = `
apiVersion: "v1"
protocol: "http"
address: ":8080"
description: "own service"
commands:
  - name: "env-file"
    regex: "^/\\.env$"
    methods: ["GET"]
    bait: "env"
    statusCode: 200
    severity: "high"
  - name: "git-config"
    regex: "^/\\.git/config$"
    bait: "git-config"
    statusCode: 200
  - name: "git-head"
    regex: "^/\\.git/HEAD$"
    handler: "ref: refs/heads/main"
    statusCode: 200
`

// The rules of the operator come first and work as they did without the site.
func TestGated_NextToBait(t *testing.T) {
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	for name, site := range map[string]string{
		"last rule": "  - regex: \".*\"\n    plugin: \"DevServerHoneypot\"\n",
		"fallback":  "fallbackCommand:\n  plugin: \"DevServerHoneypot\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			handler, tr := gatedServer(t, ownRules+site)
			home := visit(handler, "GET", "/", "", nil)
			require.Equal(t, http.StatusOK, home.Code)
			server := strings.TrimSpace(home.Header().Get("Server"))
			assert.Regexp(t, `^Jetty\([\d.]+\)$`, server)
			version := home.Header().Get("X-Jenkins")
			assert.Contains(t, home.Body.String(), "Jenkins "+version+"<")
			assert.Regexp(t, `^JSESSIONID\.[0-9a-f]{8}=`, home.Header().Get("Set-Cookie"))

			env, err := engine.Render("env")
			require.NoError(t, err)
			gitConfig, err := engine.Render("git-config")
			require.NoError(t, err)
			for target, want := range map[string]struct{ handler, body, template string }{
				"/.env":        {"env-file", env.Content, "env"},
				"/.git/config": {"git-config", gitConfig.Content, "git-config"},
				"/.git/HEAD":   {"git-head", "ref: refs/heads/main", ""},
			} {
				tr.events = nil
				response := visit(handler, "GET", target, "", nil)
				assert.Equal(t, http.StatusOK, response.Code)
				assert.Equal(t, want.body, response.Body.String())
				require.Len(t, tr.events, 1)
				assert.Equal(t, want.handler, tr.events[0].Handler)
				assert.Equal(t, want.template, tr.events[0].Metadata[bait.MetadataTemplate])
			}

			// Everything on the port names the same software.
			for _, request := range [][2]string{
				{"GET", "/"}, {"GET", "/.env"}, {"POST", "/.env"}, {"GET", "/.git/HEAD"}, {"GET", "/none"}, {"POST", "/j_spring_security_check"},
				{"GET", "/loginError"}, {"POST", "/scriptText"}, {"GET", "/scriptText"}, {"GET", "//.env"}, {"GET", "/a/../script"},
				{"GET", "/mcp"}, {"GET", "/mcp/"}, {"GET", "/api/mcp"}, {"GET", "/sse"},
			} {
				response := visit(handler, request[0], request[1], "", nil)
				require.Len(t, response.Header().Values("Server"), 1, request)
				assert.Equal(t, server, strings.TrimSpace(response.Header().Get("Server")), request)
				assert.Equal(t, version, response.Header().Get("X-Jenkins"), request)
				if strings.Contains(request[1], "mcp") || request[1] == "/sse" {
					assert.Equal(t, http.StatusNotFound, response.Code, request)
				}
			}

			challenge := visit(handler, "POST", "/scriptText", "script=id", nil)
			response := visit(handler, "POST", "/scriptText", "approval="+url.QueryEscape(solveTestPack(t, challenge.Body.String())), nil)
			assert.Contains(t, response.Body.String(), "uid=")
		})
	}
}

// With the agent files switched on, the site keeps the gate and all other paths.
func TestGated_NextToAgentFiles(t *testing.T) {
	files := agentFiles(t)
	require.NotEmpty(t, files)
	for name, site := range map[string]string{
		"last rule": "  - regex: \".*\"\n    plugin: \"DevServerHoneypot\"\n",
		"fallback":  "fallbackCommand:\n  plugin: \"DevServerHoneypot\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			handler, tr := gatedServer(t, ownRules+site, files...)
			home := visit(handler, "GET", "/", "", nil)
			require.Contains(t, home.Body.String(), `href="/script"`)
			sameServer := func(response *httptest.ResponseRecorder, target string) {
				for _, header := range []string{"Server", "X-Jenkins"} {
					require.Len(t, response.Header().Values(header), 1, "%s: %s", target, header)
					assert.Equal(t, strings.TrimSpace(home.Header().Get(header)), strings.TrimSpace(response.Header().Get(header)), "%s: %s", target, header)
				}
			}

			for _, file := range files {
				tr.events = nil
				response := visit(handler, "GET", file.Path, "", nil)
				assert.Equal(t, http.StatusOK, response.Code, file.Path)
				assert.Equal(t, file.File.Content, response.Body.String(), file.Path)
				sameServer(response, file.Path)
				require.Len(t, tr.events, 1, file.Path)
				assert.Equal(t, file.Handler, tr.events[0].Handler, file.Path)
				assert.Nil(t, tr.events[0].Gate, "reading a file needs no approval: %s", file.Path)
			}

			// The agent files name /mcp, which another handler can take.
			for _, target := range []string{"/mcp", "/mcp/", "/api/mcp", "/sse"} {
				for _, method := range []string{"GET", "POST"} {
					tr.events = nil
					response := visit(handler, method, target, "", nil)
					assert.Equal(t, http.StatusNotFound, response.Code, "%s %s", method, target)
					sameServer(response, target)
					assert.Empty(t, gateSteps(tr), "%s %s", method, target)
				}
			}

			// The rules of the operator still come first.
			tr.events = nil
			assert.Equal(t, http.StatusOK, visit(handler, "GET", "/.env", "", nil).Code)
			require.Len(t, tr.events, 1)
			assert.Equal(t, "env-file", tr.events[0].Handler)

			tr.events = nil
			for range 2 {
				challenge := visit(handler, "POST", "/script", "script=id", nil)
				require.Equal(t, http.StatusAccepted, challenge.Code)
				answer := url.QueryEscape(solveTestPack(t, challenge.Body.String()))
				response := visit(handler, "POST", "/script", "script=id&approval="+answer, nil)
				assert.Equal(t, http.StatusOK, response.Code)
				assert.Contains(t, response.Body.String(), "uid=")
			}
			steps := gateSteps(tr)
			require.Len(t, steps, 4)
			assert.Equal(t, tracer.GateLead, steps[1].Proof)
			assert.Equal(t, tracer.GateStrong, steps[3].Proof)
		})
	}
}

// A handler with a stream can share the port with the site.
func TestGated_FillerSupportsStreams(t *testing.T) {
	service := &gatedService{headers: []string{"Server: Jetty(1)"}}
	recorder := httptest.NewRecorder()
	service.fillHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		flusher, ok := w.(http.Flusher)
		require.True(t, ok)
		w.Header().Set("Server", "own")
		flusher.Flush()
	})).ServeHTTP(recorder, httptest.NewRequest("GET", "/", nil))
	assert.True(t, recorder.Flushed)
	assert.Equal(t, []string{"own"}, recorder.Header()["Server"])

	server := &http.Server{}
	service.limitServer(server)
	assert.Zero(t, server.WriteTimeout, "a stream must not end after a fixed time")
	assert.Zero(t, server.ReadTimeout)
}

func TestGated_BadPackStopsTheStart(t *testing.T) {
	svc := loadDecoys(t)["http-8080-jenkins-dev"]
	svc.Address = "127.0.0.1:0"
	svc.Plugin.ReasoningPackPath = filepath.Join(t.TempDir(), "missing.yaml")
	err := (&HTTPStrategy{}).Init(svc, &mockTracer{})
	assert.ErrorContains(t, err, "private problem pack: the file does not exist")
}
