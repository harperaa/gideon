package HTTP

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baitService(t *testing.T) (parser.GideonServiceConfiguration, *bait.Engine) {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	svc := parser.GideonServiceConfiguration{
		Protocol: "http",
		Address:  ":80",
		Commands: []parser.Command{
			{RegexStr: `^/\.env$`, Bait: "env", StatusCode: 200, Name: "env-file", Severity: "high"},
			{RegexStr: `^/dump\.sql$`, Bait: "database-dump", Headers: []string{"content-type: application/octet-stream", "X-Test: 1"}},
			{RegexStr: `^/plain$`, Handler: "plain", StatusCode: 200},
		},
		FallbackCommand: parser.Command{Bait: "backup-manifest", StatusCode: 404},
	}
	require.NoError(t, svc.ApplyBait(engine))
	require.NoError(t, svc.CompileCommandRegex())
	return svc, engine
}

func TestBait_Response(t *testing.T) {
	svc, engine := baitService(t)
	content := func(name string) string {
		file, err := engine.Render(name)
		require.NoError(t, err)
		return file.Content
	}
	get := func(path string) (*httptest.ResponseRecorder, tracer.Event) {
		tr := &mockTracer{}
		recorder := httptest.NewRecorder()
		newHTTPHandler(svc, tr)(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		require.Len(t, tr.events, 1)
		return recorder, tr.events[0]
	}

	response, event := get("/.env")
	assert.Equal(t, http.StatusOK, response.Code)
	assert.Equal(t, content("env"), response.Body.String())
	assert.Equal(t, []string{"text/plain; charset=utf-8"}, response.Header()["Content-Type"])
	assert.Equal(t, map[string]string{"bait_template": "env"}, event.Metadata)
	assert.Equal(t, "env-file", event.Handler)
	assert.Equal(t, "high", event.Severity)

	response, event = get("/dump.sql")
	assert.Equal(t, content("database-dump"), response.Body.String())
	assert.Equal(t, "1", strings.TrimSpace(response.Header().Get("X-Test")))
	// The configured header is kept, and no second one is added.
	assert.Equal(t, []string{" application/octet-stream"}, response.Header()["Content-Type"])
	assert.Equal(t, "database-dump", event.Metadata["bait_template"])

	response, event = get("/other")
	assert.Equal(t, http.StatusNotFound, response.Code)
	assert.Equal(t, content("backup-manifest"), response.Body.String())
	assert.Equal(t, "application/json", response.Header().Get("Content-Type"))
	assert.Equal(t, "backup-manifest", event.Metadata["bait_template"])

	response, event = get("/plain")
	assert.Equal(t, "plain", response.Body.String())
	assert.NotContains(t, response.Header(), "Content-Type")
	assert.Nil(t, event.Metadata, "events without bait stay as they were")
}

// A request cannot reach the template engine: actions in it are plain text, and
// the response is the same for every request.
func TestBait_RequestIsNotRendered(t *testing.T) {
	svc, _ := baitService(t)
	const action = `{{fakePassword "x"}}{{.Persona.Company}}`
	tr := &mockTracer{}
	request := httptest.NewRequest(http.MethodPost, "/.env", strings.NewReader(action))
	request.Header.Set("User-Agent", action)
	recorder := httptest.NewRecorder()
	newHTTPHandler(svc, tr)(recorder, request)
	assert.Equal(t, svc.Commands[0].BaitFile.Content, recorder.Body.String())
	require.Len(t, tr.events, 1)
	assert.Equal(t, action, tr.events[0].UserAgent)
	assert.Equal(t, action, tr.events[0].Body)
}

type discardTracer struct{}

func (discardTracer) TraceEvent(tracer.Event) {}

func TestBait_ConcurrentRequests(t *testing.T) {
	svc, _ := baitService(t)
	// Spare capacity would let an append write to the shared configuration.
	svc.Commands[0].Headers = append(make([]string, 0, 8), "X-Test: 1")
	handler := newHTTPHandler(svc, discardTracer{})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			recorder := httptest.NewRecorder()
			handler(recorder, httptest.NewRequest(http.MethodGet, "/.env", nil))
			assert.Equal(t, svc.Commands[0].BaitFile.Content, recorder.Body.String())
		})
	}
	wg.Wait()
	assert.Equal(t, []string{"X-Test: 1"}, svc.Commands[0].Headers)
}

func TestBait_FallbackIsNotReportedAsMissing(t *testing.T) {
	svc, _ := baitService(t)
	assert.Empty(t, (&HTTPValidator{}).Validate(svc))
}
