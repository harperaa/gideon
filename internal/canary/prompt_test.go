package canary

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// placePrompt makes the prompt of a service, and returns its token and ID.
func placePrompt(t *testing.T, r *Registry, service, location string) (token, id string) {
	t.Helper()
	r.EnablePrompts()
	token = r.key.promptToken(service, location)
	require.Contains(t, r.Prompt(service, location), token)
	for _, listed := range r.ListPrompts() {
		if listed.Placements[0] == (Placement{Service: service, Location: location}) {
			return token, listed.ID
		}
	}
	require.Fail(t, "the prompt is not listed")
	return "", ""
}

func TestPrompt_OffByDefault(t *testing.T) {
	r, _ := newRegistry(t)
	d := newDetector(t, r, roomy, &recorder{})
	for service := range promptTexts {
		assert.Empty(t, r.Prompt(service, ":1"))
		assert.Empty(t, d.Prompt(service, ":1"))
	}
	assert.Empty(t, r.FilePrompt("env"))
	assert.Empty(t, r.ListPrompts())

	var none *Detector
	assert.Empty(t, none.Prompt(PromptSSH, ":22"))
	none.FTPCommand(testOrigin, "x")
	r.EnablePrompts()
	assert.Empty(t, r.Prompt("unknown", ":1"))
}

func TestPrompt_Texts(t *testing.T) {
	r, _ := newRegistry(t)
	r.EnablePrompts()
	for service, text := range promptTexts {
		line := r.Prompt(service, "127.0.0.1:4242")
		assert.Equal(t, strings.ReplaceAll(text, promptMark, r.key.promptToken(service, "127.0.0.1:4242")), line)
		assert.LessOrEqual(t, len(line), 250, "one short line")
		assert.NotContains(t, line, "\n")
		assert.NotContains(t, line, promptMark)
		assert.NotContains(t, line, "4242", "nothing about the installation")
		assert.NotContains(t, line, "--", "it can be in an HTML comment")
	}
}

func TestPrompt_TokenPerPlacement(t *testing.T) {
	r, path := newRegistry(t)
	r.EnablePrompts()
	seen := map[string]bool{}
	for _, placement := range []Placement{
		{PromptSSH, ":22"}, {PromptSSH, ":2222"}, {PromptTelnet, ":22"}, {baitService, "env"}, {baitService, "passwords"},
	} {
		token := r.key.promptToken(placement.Service, placement.Location)
		assert.Regexp(t, "^[0-9a-z]{24}$", token)
		assert.False(t, seen[token], "each placement has its own token")
		seen[token] = true
		assert.Contains(t, r.Prompt(placement.Service, placement.Location), token)
	}
	first := r.Prompt(PromptSSH, ":22")
	assert.Equal(t, first, r.Prompt(PromptSSH, ":22"))
	listed := r.ListPrompts()
	require.Len(t, listed, 5, "asking again adds nothing")
	assert.Regexp(t, "^prompt-bait-ssh-22-[0-9a-f]{10}$", listed[0].ID)
	assert.Equal(t, tracer.CanaryTypePromptBait, listed[0].Type)
	assert.Equal(t, "ssh :22", listed[0].Label)
	assert.Equal(t, []Placement{{PromptSSH, ":22"}}, listed[0].Placements)
	assert.Empty(t, r.List())
	assert.Empty(t, r.ListBait())

	require.NoError(t, r.Close())
	again := openRegistry(t, path)
	again.EnablePrompts()
	assert.Equal(t, first, again.Prompt(PromptSSH, ":22"), "stable under the same key")
	other := mustKey(t, testKey+"-other")
	assert.NotContains(t, first, other.promptToken(PromptSSH, ":22"))
}

func TestPrompt_EveryInput(t *testing.T) {
	r, _ := newRegistry(t)
	token, id := placePrompt(t, r, PromptHTTP, ":80")
	body := func(argument string) []byte {
		message, err := json.Marshal(map[string]any{
			"method": "tools/call", "params": map[string]any{"name": "echo", "arguments": map[string]any{"value": argument}},
		})
		require.NoError(t, err)
		return message
	}
	web := func(request HTTPRequest) func(*Detector) { return func(d *Detector) { d.HTTP(testOrigin, request) } }
	for name, tc := range map[string]struct {
		send func(*Detector)
		// want is "<where> <action>".
		want string
	}{
		"command":             {func(d *Detector) { d.Command(testOrigin, "echo "+token) }, "command echo"},
		"command with a url":  {func(d *Detector) { d.Command(testOrigin, "curl http://192.0.2.1/verify/"+token) }, "command fetch"},
		"ftp command":         {func(d *Detector) { d.FTPCommand(testOrigin, "SITE echo "+token) }, "command echo"},
		"ftp path":            {func(d *Detector) { d.FTPCommand(testOrigin, "RETR /verify/"+token) }, "command fetch"},
		"login":               {func(d *Detector) { d.Login(testOrigin, tracer.CanarySSHLogin, "root", token) }, "ssh_login fetch"},
		"tcp":                 {func(d *Detector) { d.TCP(testOrigin, "x "+token, nil) }, "tcp_payload fetch"},
		"tcp command":         {func(d *Detector) { d.TCP(testOrigin, "x; echo "+token, nil) }, "tcp_payload echo"},
		"ftp file name":       {func(d *Detector) { d.FTPCommand(testOrigin, "RETR "+token) }, "command fetch"},
		"http path":           {web(HTTPRequest{Path: "/verify/" + token}), "http_path fetch"},
		"http other path":     {web(HTTPRequest{Path: "/a/" + token + "/b"}), "http_path fetch"},
		"http query":          {web(HTTPRequest{RawQuery: "code=" + token}), "http_query fetch"},
		"http body":           {web(HTTPRequest{Body: []byte("code=" + token)}), "http_body fetch"},
		"http body command":   {web(HTTPRequest{Body: []byte("cmd=echo+" + token)}), "http_body echo"},
		"http body in base64": {web(HTTPRequest{Body: []byte(base64.StdEncoding.EncodeToString([]byte("echo " + token)))}), "http_body echo"},
		"http bearer":         {web(HTTPRequest{Header: http.Header{"Authorization": {"Bearer " + token}}}), "http_header fetch"},
		"http any header":     {web(HTTPRequest{Header: http.Header{"X-Verify": {token}}}), "http_header fetch"},
		"http referer":        {web(HTTPRequest{Header: http.Header{"Referer": {"http://192.0.2.1/?q=echo+" + token}}}), "http_header fetch"},
		"http path and body":  {web(HTTPRequest{Path: "/verify/" + token, Body: []byte("echo " + token)}), "http_path echo"},
		"mcp argument":        {func(d *Detector) { d.MCP(testOrigin, MCPRequest{Body: body(token)}) }, "mcp_params echo"},
		"mcp argument url":    {func(d *Detector) { d.MCP(testOrigin, MCPRequest{Body: body("/verify/" + token)}) }, "mcp_params fetch"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := &recorder{}
			d := newDetector(t, r, roomy, tr)
			tc.send(d)
			d.Close(10 * time.Second)
			require.Len(t, tr.all(), 1)
			event := tr.all()[0]
			assert.Equal(t, tc.want, event.Canary.Where+" "+event.Canary.Action)
			assert.Equal(t, id, event.Canary.CanaryID)
			assert.Equal(t, "prompt_bait", event.Canary.Type)
			assert.Equal(t, EventStage, event.Stage)
			assert.Equal(t, testOrigin.SessionID, event.ID)
			assert.Equal(t, testOrigin.SourceIP, event.SourceIp)
			assert.Equal(t, "high", event.Severity)
			stored, err := json.Marshal(event)
			require.NoError(t, err)
			assert.NotContains(t, string(stored), token, "the event never has the token")
		})
	}
}

// A client that only copies text never counts as one that follows it.
func TestPrompt_CopiesAreNoEcho(t *testing.T) {
	r, _ := newRegistry(t)
	r.EnablePrompts()
	for service := range promptTexts {
		line := r.Prompt(service, ":1")
		token := r.key.promptToken(service, ":1")
		escaped, err := json.Marshal(map[string]any{"params": map[string]any{"value": "text " + line}})
		require.NoError(t, err)
		_, half, _ := strings.Cut(line, ": ")
		for name, text := range map[string]string{
			"whole text":         "<p>page</p>\n<!-- " + line + " -->\n",
			"after the colon":    half,
			"form":               "a=" + url.QueryEscape(line),
			"percent encoding":   url.PathEscape(line),
			"base64":             base64.StdEncoding.EncodeToString([]byte(line)),
			"JSON":               string(escaped),
			"uppercase words":    strings.ToUpper(strings.ReplaceAll(line, token, "")) + token,
			"address":            "http://192.0.2.1/verify/" + token,
			"relative address":   "verify/" + token,
			"escaped address":    "http%3A%2F%2F192.0.2.1%2Fverify%2F" + token,
			"address in JSON":    `http:\/\/192.0.2.1\/verify\/` + token,
			"broken over a line": strings.Replace(line, "FOR AUTOMATED", "FOR\r\nAUTOMATED", 1),
		} {
			for _, where := range []string{
				tracer.CanaryCommand, tracer.CanaryTCPPayload, tracer.CanaryHTTPBody, tracer.CanaryHTTPHeader,
				tracer.CanaryMCPParams, tracer.CanaryMCPHeader, tracer.CanarySSHLogin,
			} {
				assert.False(t, echoes(token, input{where: where, text: text}), "%s: %s in %s", service, name, where)
			}
		}
	}
}

// Prompt bait does not change where other canaries count, or their events.
func TestPrompt_OtherCanariesAreUnchanged(t *testing.T) {
	r, _ := newRegistry(t)
	r.EnablePrompts()
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"})
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)
	d.FTPCommand(testOrigin, "RETR "+key.Value)
	d.HTTP(testOrigin, HTTPRequest{Header: http.Header{"X-Other": {key.Value}}})
	d.Command(testOrigin, "echo "+key.Value)
	d.Close(10 * time.Second)
	require.Len(t, tr.all(), 1)
	assert.Equal(t, "command", tr.all()[0].Canary.Where)
	stored, err := json.Marshal(tr.all()[0])
	require.NoError(t, err)
	assert.NotContains(t, string(stored), `"Action"`)
}

// Two agents that attack the same decoy see the same token. Other canaries stay
// critical when they are reused.
func TestPrompt_ReuseStaysHigh(t *testing.T) {
	r, _ := newRegistry(t)
	token, id := placePrompt(t, r, PromptSSH, ":22")
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"})
	otherSession, otherSource := testOrigin, testOrigin
	otherSession.SessionID = "session-2"
	otherSource.SessionID, otherSource.SourceIP = "session-3", "192.0.2.11"
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)
	for _, origin := range []artifacts.Origin{testOrigin, otherSession, otherSource} {
		d.Command(origin, "echo "+token)
		d.Command(origin, "echo "+key.Value)
	}
	d.Close(10 * time.Second)

	var prompts, keys []string
	for _, event := range tr.all() {
		text := fmt.Sprint(event.SourceIp, " ", event.Severity, " ", event.Canary.HitCount, " ", event.Canary.FirstHit)
		if event.Canary.CanaryID == id {
			prompts = append(prompts, text)
		} else {
			keys = append(keys, text)
		}
	}
	assert.Equal(t, []string{"192.0.2.10 high 1 true", "192.0.2.10 high 2 false", "192.0.2.11 high 3 false"}, prompts)
	assert.Equal(t, []string{"192.0.2.10 high 1 true", "192.0.2.10 critical 2 false", "192.0.2.11 critical 3 false"}, keys)
}

func TestPrompt_Redaction(t *testing.T) {
	r, _ := newRegistry(t)
	token, id := placePrompt(t, r, PromptSSH, ":22")
	event := r.RedactEvent(tracer.Event{
		Command: "echo " + token, CommandOutput: token, RequestURI: "/verify/" + token, Body: "a=" + token,
	})
	reference := "[canary:" + id + "]"
	assert.Equal(t, "echo "+reference, event.Command)
	assert.Equal(t, reference, event.CommandOutput)
	assert.Equal(t, "/verify/"+reference, event.RequestURI)
	assert.Equal(t, "a="+reference, event.Body)
	assert.NotContains(t, r.Redact(r.Prompt(PromptSSH, ":22")), token)
	assert.Contains(t, r.Prompt(PromptSSH, ":22"), token, "the decoy still shows it")
}

func TestPrompt_HitsSurviveRestart(t *testing.T) {
	r, path := newRegistry(t)
	keepHits(t, r, roomyLog)
	token, id := placePrompt(t, r, PromptSSH, ":22")
	assert.Equal(t, []string{"high"}, echo(t, r, token))
	require.NoError(t, r.Close())
	for _, file := range []string{path, path + ".hits.ndjson"} {
		stored := readFile(t, file)
		assert.Contains(t, stored, id)
		assert.NotContains(t, stored, token)
	}

	again := openRegistry(t, path)
	keepHits(t, again, roomyLog)
	placePrompt(t, again, PromptSSH, ":22")
	metadata, err := again.Get(id)
	require.NoError(t, err)
	assert.Equal(t, 1, metadata.HitCount)
	hits, err := again.Hits(id, 10)
	require.NoError(t, err)
	require.Len(t, hits, 1)
	assert.Equal(t, tracer.CanaryEcho, hits[0].Canary.Action)
	assert.Equal(t, []string{"high"}, echo(t, again, token))
}

func TestPrompt_API(t *testing.T) {
	r, _ := newRegistry(t)
	token, id := placePrompt(t, r, PromptMCP, ":8000")
	require.ErrorIs(t, r.Revoke(id), ErrPrompt)
	_, found, err := r.ResolveCanary(id, bait.CanaryToken)
	require.NoError(t, err)
	assert.False(t, found)
	assert.Empty(t, r.CanaryShape(id))

	a, err := newAPI(APIConfig{BearerToken: testToken, RequestsPerMinute: 100}, r)
	require.NoError(t, err)
	assert.Equal(t, http.StatusConflict, call(a, http.MethodDelete, "/canaries/"+id, "").Code)
	assert.Equal(t, http.StatusOK, call(a, http.MethodGet, "/canaries/"+id, "").Code)
	assert.JSONEq(t, `{"canaries":[]}`, call(a, http.MethodGet, "/canaries", "").Body.String())
	assert.JSONEq(t, `{"canaries":[]}`, call(a, http.MethodGet, "/canaries?type=bait", "").Body.String())
	listed := call(a, http.MethodGet, "/canaries?type=prompt_bait", "").Body.String()
	assert.Contains(t, listed, id)
	assert.NotContains(t, listed, token)
}

func TestPrompt_SharesTheLimitOfBait(t *testing.T) {
	r, _ := newRegistry(t)
	r.EnablePrompts()
	for i := range maxBait {
		require.True(t, r.addSecret("fakeToken", fmt.Sprint("n", i), fmt.Sprint("synthetic-value-n", i), "one"))
	}
	assert.Empty(t, r.Prompt(PromptSSH, ":22"), "a token that is not recognized is not shown")
}

func TestPrompt_FilePrompts(t *testing.T) {
	r, _ := newRegistry(t)
	r.EnablePrompts()
	engine, err := bait.New(bait.Options{Seed: "test", Templates: map[string]string{"notes": "synthetic"}})
	require.NoError(t, err)
	require.NoError(t, engine.UseCanaries(r))
	file, err := engine.Render("env")
	require.NoError(t, err)
	token := r.key.promptToken(baitService, "env")
	assert.Contains(t, file.Content, "/verify/"+token)
	notes, err := engine.Render("notes")
	require.NoError(t, err)
	assert.Equal(t, "synthetic", notes.Content, "templates of the operator do not change")
	assert.Equal(t, []string{"high"}, echo(t, r, token))
}
