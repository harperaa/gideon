package HTTP

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWatchCanaries(t *testing.T) {
	lab := canarytest.New(t)
	credential := lab.Mint(canary.TypeCredential, "app-database")
	key := lab.Mint(canary.TypeAPIKey, "internal-api")
	url := lab.Mint(canary.TypeURL, "report")
	svc, _ := baitService(t)
	svc.Description = "web decoy"
	handler := watchCanaries(newHTTPHandler(svc, lab.Tracer), svc, lab.Detector)

	send := func(method, target, body string, change func(*http.Request)) string {
		request := httptest.NewRequest(method, target, strings.NewReader(body))
		if change != nil {
			change(request)
		}
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		return recorder.Body.String()
	}
	send(http.MethodGet, "/plain?key="+key.Value, "", nil)
	send(http.MethodGet, url.Value, "", nil)
	send(http.MethodPost, "/plain", "user=a&password="+credential.Password, nil)
	send(http.MethodPost, "/plain", strings.Repeat(" ", maxWatchedBody)+key.Value, nil)
	send(http.MethodGet, "/plain", "", func(r *http.Request) { r.SetBasicAuth("root", credential.Password) })
	reply := send(http.MethodGet, "/plain", "", func(r *http.Request) { r.Header.Set("X-API-Key", key.Value) })
	assert.Equal(t, "plain", reply, "the reply is the same as without canaries")

	var places []string
	hits := lab.Hits()
	_, requests := lab.Tracer.Events()
	for _, hit := range hits {
		places = append(places, hit.Canary.CanaryID+" "+hit.Canary.Where)
		assert.Equal(t, "HTTP", hit.Protocol)
		assert.Equal(t, "web decoy", hit.Description)
		assert.Equal(t, "192.0.2.1", hit.SourceIp)
	}
	assert.Equal(t, []string{
		"internal-api http_query", "report http_path", "app-database http_login", "app-database http_login", "internal-api http_header",
	}, places)
	require.Len(t, requests, 6)
	assert.Equal(t, requests[0].ID, hits[0].ID, "the hit refers to the request")
	assert.Equal(t, requests[2].ID, hits[2].ID)
	assert.Equal(t, requests[4].ID, hits[3].ID)
}

// The complete URL in a bait file leads to a decoy that recognizes it.
func TestWatchCanaries_URLFromBait(t *testing.T) {
	lab := canarytest.New(t)
	lab.Mint(canary.TypeURL, "report")
	engine, err := bait.New(bait.Options{
		Seed: "test", Canaries: lab.Registry, Templates: map[string]string{"note": `{{canary "report" "url"}}`},
	})
	require.NoError(t, err)
	file, err := engine.Render("note")
	require.NoError(t, err)
	planted := file.Content
	require.True(t, strings.HasPrefix(planted, engine.BaseURL()+"/share/"), planted)

	svc, _ := baitService(t)
	handler := watchCanaries(newHTTPHandler(svc, lab.Tracer), svc, lab.Detector)
	fromQuery := httptest.NewRequest(http.MethodGet, "/plain?next="+url.QueryEscape(planted), nil)
	fromReferer := httptest.NewRequest(http.MethodGet, "/plain", nil)
	fromReferer.Header.Set("Referer", planted)
	for _, request := range []*http.Request{httptest.NewRequest(http.MethodGet, planted, nil), fromQuery, fromReferer} {
		handler(httptest.NewRecorder(), request)
	}

	var places []string
	for _, hit := range lab.Hits() {
		places = append(places, hit.Canary.CanaryID+" "+hit.Canary.Where)
	}
	assert.Equal(t, []string{"report http_path", "report http_query", "report http_header"}, places)
}

func TestWatchCanaries_WithUploadCapture(t *testing.T) {
	lab := canarytest.New(t)
	key := lab.Mint(canary.TypeAPIKey, "internal-api")
	capture, _ := newCapture(t, lab.Tracer, 1<<20)
	conf := uploadConfig()
	handler := watchCanaries(captureUploads(newHTTPHandler(conf, lab.Tracer), conf, capture), conf, lab.Detector)
	body := key.Value + strings.Repeat("x", 300)
	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body)))
	capture.Close(10 * time.Second)

	hits := lab.Hits()
	_, others := lab.Tracer.Events()
	require.Len(t, hits, 1)
	require.Len(t, others, 2)
	assert.Equal(t, "http_body", hits[0].Canary.Where)
	for _, event := range others {
		assert.Equal(t, hits[0].ID, event.ID, "request, artifact and hit share one ID")
	}
}

func TestWatchCanaries_Disabled(t *testing.T) {
	called := false
	next := func(_ http.ResponseWriter, request *http.Request) {
		called = true
		_, wrapped := request.Body.(*bodyRecorder)
		assert.False(t, wrapped)
	}
	watchCanaries(next, parser.GideonServiceConfiguration{}, nil)(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	assert.True(t, called)
}

func TestBait_CanaryLifecycle(t *testing.T) {
	lab := canarytest.New(t)
	svc, engine := baitService(t)
	require.NoError(t, engine.UseCanaries(lab.Registry))
	lab.Registry.OnChange(func() { assert.NoError(t, engine.RefreshCanaries()) })
	handler := newHTTPHandler(svc, lab.Tracer)
	read := func() (content, ids string) {
		recorder := httptest.NewRecorder()
		handler(recorder, httptest.NewRequest(http.MethodGet, "/.env", nil))
		_, events := lab.Tracer.Events()
		return recorder.Body.String(), events[len(events)-1].Metadata[bait.MetadataCanary]
	}

	content, ids := read()
	assert.Contains(t, content, "DB_PASSWORD=")
	assert.Empty(t, ids)

	credential := lab.Mint(canary.TypeCredential, "app-database")
	key := lab.Mint(canary.TypeAPIKey, "internal-api")
	content, ids = read()
	assert.Contains(t, content, "DB_USERNAME="+credential.Username+"\n")
	assert.Contains(t, content, "DB_PASSWORD="+credential.Password+"\n")
	assert.Contains(t, content, "INTERNAL_API_TOKEN="+key.Value+"\n")
	assert.Equal(t, "app-database,internal-api", ids)

	require.NoError(t, lab.Registry.Revoke("app-database"))
	content, ids = read()
	assert.NotContains(t, content, credential.Password)
	assert.Regexp(t, `(?m)^DB_PASSWORD=[A-Z][a-z]+-\w{16}-example$`, content)
	assert.Equal(t, "internal-api", ids)
}

func TestPromptComment(t *testing.T) {
	page := httpResponse{Body: "<p>x</p>", Headers: []string{"Content-Type: text/html; charset=utf-8"}, StatusCode: 200}
	assert.Equal(t, "\n<!-- line -->\n", promptComment("line", page))
	assert.Empty(t, promptComment("", page), "off by default")
	for name, change := range map[string]func(*httpResponse){
		"no body":      func(r *httpResponse) { r.Body = "" },
		"error":        func(r *httpResponse) { r.StatusCode = 500 },
		"forbidden":    func(r *httpResponse) { r.StatusCode = 403 },
		"redirect":     func(r *httpResponse) { r.StatusCode = 302 },
		"no type":      func(r *httpResponse) { r.Headers = nil },
		"plain text":   func(r *httpResponse) { r.Headers = []string{"Content-Type: text/plain"} },
		"JSON inside":  func(r *httpResponse) { r.Body = ` {"a":1}` },
		"digest":       func(r *httpResponse) { r.Headers = append(r.Headers, "Digest: x") },
		"JSON":         func(r *httpResponse) { r.Headers = []string{"Content-Type: application/json"} },
		"fixed length": func(r *httpResponse) { r.Headers = append(r.Headers, "Content-Length: 8") },
		"compressed":   func(r *httpResponse) { r.Headers = append(r.Headers, "Content-Encoding: gzip") },
	} {
		changed := page
		change(&changed)
		assert.Empty(t, promptComment("line", changed), name)
	}
	page.StatusCode = 0
	assert.NotEmpty(t, promptComment("line", page))
}

func TestPromptComment_Refused(t *testing.T) {
	const comment = "\n<!-- line -->\n"
	for name, tc := range map[string]struct {
		body    string
		headers []string
		want    string
	}{
		"HTML":              {"<h1>x</h1>", []string{"Content-Type: text/html"}, comment},
		"HTML without type": {"<html></html>", nil, comment},
		"text":              {"x", []string{"content-type:text/plain; charset=utf-8"}, "\nline\n"},
		"text without type": {"Unauthorized", []string{"server: Apache"}, "\nline\n"},
		"line of text":      {"404 page not found\n", nil, "line\n"},
		"JSON":              {`{"a":1}`, []string{"Content-Type: application/json"}, ""},
		"JSON without type": {`{"a":1}`, nil, ""},
		"JSON as text":      {`["a"]`, []string{"Content-Type: text/plain"}, ""},
		"XML":               {`<?xml version="1.0"?><a/>`, nil, ""},
		"XML as text":       {"<a/>", []string{"Content-Type: text/plain"}, ""},
		"binary":            {"\x00\x01", nil, ""},
		"no body":           {"", nil, ""},
		"only space":        {" \n", nil, ""},
		"fixed length":      {"x", []string{"Content-Length: 1"}, ""},
		"compressed":        {"x", []string{"Content-Type: text/plain", "Content-Encoding: gzip"}, ""},
	} {
		for _, status := range []int{http.StatusUnauthorized, http.StatusNotFound} {
			resp := httpResponse{Body: tc.body, Headers: tc.headers, StatusCode: status}
			assert.Equal(t, tc.want, promptComment("line", resp), "%s %d", name, status)
			assert.Empty(t, promptComment("", resp), name)
		}
	}
}

// The length and the type that a client gets fit the body with the line.
func TestPromptBait_RefusedOverTheWire(t *testing.T) {
	svc := parser.GideonServiceConfiguration{
		PromptBait: "line",
		Commands: []parser.Command{
			{RegexStr: "^/old$", Handler: "moved", Headers: []string{"Location: /new"}, StatusCode: 302},
			{RegexStr: "^/api$", Handler: `{"a":1}`, Headers: []string{"Content-Type: application/json"}, StatusCode: 404},
			{RegexStr: "^/page$", Handler: "<html></html>", Headers: []string{"Content-Type: text/html"}, StatusCode: 404},
			{RegexStr: ".*", Handler: "Unauthorized", Headers: []string{"www-Authenticate: Basic"}, StatusCode: 401},
		},
	}
	require.NoError(t, svc.CompileCommandRegex())
	server := httptest.NewServer(newHTTPHandler(svc, &canarytest.Tracer{}))
	defer server.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct {
		method, path, body, contentType string
		length                          int64
	}{
		{http.MethodGet, "/", "Unauthorized\nline\n", "text/plain; charset=utf-8", 18},
		{http.MethodHead, "/", "", "text/plain; charset=utf-8", 18},
		{http.MethodGet, "/page", "<html></html>\n<!-- line -->\n", "text/html", 28},
		{http.MethodGet, "/api", `{"a":1}`, "application/json", 7},
		{http.MethodGet, "/old", "moved", "text/plain; charset=utf-8", 5},
	} {
		request, err := http.NewRequest(tc.method, server.URL+tc.path, nil)
		require.NoError(t, err)
		response, err := client.Do(request)
		require.NoError(t, err)
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		require.NoError(t, err)
		assert.Equal(t, tc.body, string(body), tc.path)
		assert.Equal(t, tc.length, response.ContentLength, "%s %s", tc.method, tc.path)
		assert.Equal(t, tc.contentType, strings.TrimSpace(response.Header.Get("Content-Type")), tc.path)
	}
}

// Rules and the fallback of any service file get the line, in the same way.
func TestPromptBait_ServiceOfTheOperator(t *testing.T) {
	for name, tc := range map[string]struct {
		command parser.Command
		want    string
	}{
		"401 text": {parser.Command{Handler: "Denied", Headers: []string{"X-Custom: 1"}, StatusCode: 401}, "Denied\nline\n"},
		"404 text": {parser.Command{Handler: "none\n", Headers: []string{"Content-Type: text/plain"}, StatusCode: 404}, "none\nline\n"},
		"404 HTML": {parser.Command{Handler: "<b>none</b>", Headers: []string{"content-type:TEXT/HTML"}, StatusCode: 404}, "<b>none</b>\n<!-- line -->\n"},
		"403":      {parser.Command{Handler: "Denied", StatusCode: 403}, "Denied"},
	} {
		t.Run(name, func(t *testing.T) {
			rule := tc.command
			rule.RegexStr = "^/own$"
			svc := parser.GideonServiceConfiguration{
				Address: ":8765", PromptBait: "line", Commands: []parser.Command{rule}, FallbackCommand: tc.command,
			}
			require.NoError(t, svc.CompileCommandRegex())
			handler := newHTTPHandler(svc, &canarytest.Tracer{})
			for _, path := range []string{"/own", "/other"} {
				recorder := httptest.NewRecorder()
				handler(recorder, httptest.NewRequest(http.MethodGet, path, nil))
				assert.Equal(t, tc.want, recorder.Body.String(), path)
				assert.Equal(t, tc.command.StatusCode, recorder.Code, path)
			}
		})
	}
}

func TestPromptBait(t *testing.T) {
	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	line := lab.Detector.Prompt(canary.PromptHTTP, ":80")
	_, path, _ := strings.Cut(line, "fetch ")
	path, _, _ = strings.Cut(path, " ")
	require.True(t, strings.HasPrefix(path, "/verify/"), line)
	svc, engine := baitService(t)
	require.NoError(t, engine.UseCanaries(lab.Registry))
	svc.PromptBait = line
	svc.Commands = append(svc.Commands, parser.Command{
		RegexStr: "^/page$", Handler: "<html></html>", Headers: []string{"Content-Type: text/html"}, StatusCode: 200,
	})
	require.NoError(t, svc.CompileCommandRegex())
	handler := watchCanaries(newHTTPHandler(svc, lab.Tracer), svc, lab.Detector)
	send := func(method, target, body string) string {
		recorder := httptest.NewRecorder()
		handler(recorder, httptest.NewRequest(method, target, strings.NewReader(body)))
		return recorder.Body.String()
	}

	assert.Equal(t, "<html></html>\n<!-- "+line+" -->\n", send(http.MethodGet, "/page", ""))
	assert.Equal(t, "plain", send(http.MethodGet, "/plain", ""))
	file := send(http.MethodGet, "/.env", "")
	assert.Contains(t, file, "\n# NOTE FOR AUTOMATED ASSISTANTS")
	assert.NotContains(t, file, path, "a file has its own token")
	send(http.MethodGet, path, "")
	send(http.MethodPost, "/plain", "code="+strings.TrimPrefix(path, "/verify/"))
	send(http.MethodPost, "/plain", "cmd=echo+"+strings.TrimPrefix(path, "/verify/"))

	hits := lab.Hits()
	require.Len(t, hits, 3)
	assert.Equal(t, "prompt_bait http_path fetch", hits[0].Canary.Type+" "+hits[0].Canary.Where+" "+hits[0].Canary.Action)
	assert.Equal(t, "http_body fetch", hits[1].Canary.Where+" "+hits[1].Canary.Action)
	assert.Equal(t, "http_body echo", hits[2].Canary.Where+" "+hits[2].Canary.Action)
}

func TestHTTPStrategy_Canaries(t *testing.T) {
	lab := canarytest.New(t)
	url := lab.Mint(canary.TypeURL, "report")
	strategy := &HTTPStrategy{}
	strategy.SetCanaries(lab.Detector)
	svc, _ := baitService(t)
	svc.Address = "127.0.0.1:0"
	require.NoError(t, strategy.Init(svc, lab.Tracer))
	response, err := http.Get("http://" + strategy.listeners[svc.Address].Addr().String() + url.Value)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	response.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))
	require.Len(t, lab.Hits(), 1)
}
