package analyst

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/analysis"
	"github.com/harperaa/gideon/v3/internal/staticreport"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	aliveFile     = ".worker-alive"
	requestFile   = ".request-" + testSHA256
	reanalyzePath = ArtifactsPath + testSHA256 + "/reanalyze"
	analysisPath  = ArtifactsPath + testSHA256 + "/analysis"
)

func staticReport() *analysis.Report {
	report := testReport()
	report.AnalyzedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	report.Static = &staticreport.Report{
		FileType: "shell script", SHA256: testSHA256, SHA1: "synthetic-sha1", Size: 42, RiskScore: 15,
		RiskReasons: []string{"contains URL (+10)", "is a shell script (+5)"}, Strings: []string{"bad \x1b[31m\xff bytes"},
	}
	return report
}

// reanalyzeConfig has one artifact with a report, and a worker that runs.
func reanalyzeConfig(t *testing.T) Config {
	t.Helper()
	config := testConfig()
	config.ReportsDirectory = reportsDir(t)
	config.QuarantineDirectory = filepath.Join(t.TempDir(), "quarantine")
	require.NoError(t, os.Mkdir(config.QuarantineDirectory, 0o700))
	metadata := fmt.Sprintf(`{"schemaVersion":1,"sha256":%q}`, testSHA256)
	require.NoError(t, os.WriteFile(filepath.Join(config.QuarantineDirectory, testSHA256+".json"), []byte(metadata), 0o400))
	require.NoError(t, os.WriteFile(filepath.Join(config.ReportsDirectory, aliveFile), nil, 0o600))
	writeReport(t, config.ReportsDirectory, staticReport())
	return config
}

func artifactRequest(chat *chatServer, method, path, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+chatToken)
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	chat.routes().ServeHTTP(w, r)
	return w
}

func assertOperatorHeaders(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
	for name := range w.Header() {
		assert.False(t, strings.HasPrefix(name, "Access-Control-"), name)
	}
}

func TestReanalyze_QueuesOnce(t *testing.T) {
	config := reanalyzeConfig(t)
	chat, fake := testChat(t, config, 1)
	w := artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil)
	assert.Equal(t, http.StatusAccepted, w.Code, w.Body.String())
	assert.JSONEq(t, `{"queued":true}`, w.Body.String())
	assertOperatorHeaders(t, w)
	assert.FileExists(t, filepath.Join(config.ReportsDirectory, requestFile))

	w = artifactRequest(chat, http.MethodPost, reanalyzePath, "{}", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.JSONEq(t, `{"error":"in_progress"}`, w.Body.String())

	// The worker is done, but the event is not out yet.
	require.NoError(t, os.Remove(filepath.Join(config.ReportsDirectory, requestFile)))
	w = artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil)
	assert.Equal(t, http.StatusConflict, w.Code)
	assert.Zero(t, fake.calls(), "a request alone asks no model")
}

func TestArtifacts_Rejects(t *testing.T) {
	jsonType := func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }
	for name, tc := range map[string]struct {
		method, path, body string
		change             func(*http.Request)
		status             int
		code               string
	}{
		"no token":          {http.MethodPost, reanalyzePath, "", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized, ""},
		"wrong token":       {http.MethodPost, reanalyzePath, "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, http.StatusUnauthorized, ""},
		"no token to read":  {http.MethodGet, analysisPath, "", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized, ""},
		"no token, no path": {http.MethodGet, ArtifactsPath + "x", "", func(r *http.Request) { r.Header.Del("Authorization") }, http.StatusUnauthorized, ""},
		"no action":         {http.MethodPost, ArtifactsPath + testSHA256, "", nil, http.StatusNotFound, codeNotFound},
		"unknown action":    {http.MethodPost, reanalyzePath + "/x", "", nil, http.StatusNotFound, codeNotFound},
		"method":            {http.MethodGet, reanalyzePath, "", nil, http.StatusMethodNotAllowed, codeMethodNotAllowed},
		"preflight":         {http.MethodOptions, reanalyzePath, "", nil, http.StatusMethodNotAllowed, codeMethodNotAllowed},
		"method to read":    {http.MethodPost, analysisPath, "", nil, http.StatusMethodNotAllowed, codeMethodNotAllowed},
		"short SHA-256":     {http.MethodPost, ArtifactsPath + "abc/reanalyze", "", nil, http.StatusBadRequest, codeInvalidSHA256},
		"upper case":        {http.MethodPost, ArtifactsPath + strings.ToUpper(testSHA256) + "/reanalyze", "", nil, http.StatusBadRequest, codeInvalidSHA256},
		"content type":      {http.MethodPost, reanalyzePath, "{}", nil, http.StatusUnsupportedMediaType, codeUnsupportedType},
		"not JSON":          {http.MethodPost, reanalyzePath, "x", jsonType, http.StatusBadRequest, codeInvalidRequest},
		"field":             {http.MethodPost, reanalyzePath, `{"force":true}`, jsonType, http.StatusBadRequest, codeInvalidRequest},
		"large body":        {http.MethodPost, reanalyzePath, strings.Repeat(" ", maxReanalyzeBodyBytes+1), jsonType, http.StatusRequestEntityTooLarge, codeTooLarge},
		"unknown artifact":  {http.MethodPost, ArtifactsPath + strings.Repeat("f", 64) + "/reanalyze", "", nil, http.StatusNotFound, codeUnknownArtifact},
		"no report":         {http.MethodGet, ArtifactsPath + strings.Repeat("f", 64) + "/analysis", "", nil, http.StatusNotFound, codeNoReport},
	} {
		t.Run(name, func(t *testing.T) {
			config := reanalyzeConfig(t)
			chat, _ := testChat(t, config, 1)
			w := artifactRequest(chat, tc.method, tc.path, tc.body, tc.change)
			assert.Equal(t, tc.status, w.Code, w.Body.String())
			assertOperatorHeaders(t, w)
			if tc.code != "" {
				assert.JSONEq(t, `{"error":"`+tc.code+`"}`, w.Body.String())
			}
			if tc.status == http.StatusMethodNotAllowed {
				assert.NotEmpty(t, w.Header().Get("Allow"))
			}
			assert.NoFileExists(t, filepath.Join(config.ReportsDirectory, requestFile))
		})
	}
}

func TestReanalyze_Unavailable(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, c *Config){
		"no report directory":      func(_ *testing.T, c *Config) { c.ReportsDirectory = "" },
		"no quarantine directory":  func(_ *testing.T, c *Config) { c.QuarantineDirectory = "" },
		"missing report directory": func(_ *testing.T, c *Config) { c.ReportsDirectory += "-none" },
		"missing quarantine":       func(_ *testing.T, c *Config) { c.QuarantineDirectory += "-none" },
		"no worker": func(t *testing.T, c *Config) {
			require.NoError(t, os.Remove(filepath.Join(c.ReportsDirectory, aliveFile)))
		},
		"damaged metadata": func(t *testing.T, c *Config) {
			path := filepath.Join(c.QuarantineDirectory, testSHA256+".json")
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.WriteFile(path, []byte("x"), 0o400))
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := reanalyzeConfig(t)
			change(t, &config)
			chat, _ := testChat(t, config, 1)
			w := artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil)
			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			assert.JSONEq(t, `{"error":"analysis_unavailable"}`, w.Body.String())
		})
	}
	t.Run("queue is full", func(t *testing.T) {
		config := reanalyzeConfig(t)
		for i := range 32 {
			name := fmt.Sprintf(".request-%064x", i)
			require.NoError(t, os.WriteFile(filepath.Join(config.ReportsDirectory, name), nil, 0o600))
		}
		chat, _ := testChat(t, config, 1)
		w := artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
		assert.JSONEq(t, `{"error":"queue_full"}`, w.Body.String())
		assert.NotEmpty(t, w.Header().Get("Retry-After"))
	})
}

func TestReanalyze_RateLimit(t *testing.T) {
	chat, _ := testChat(t, reanalyzeConfig(t), 1)
	for range 2 * DefaultReanalyzesPerMinute {
		// Without the token, requests do not use up the limit.
		artifactRequest(chat, http.MethodPost, reanalyzePath, "", func(r *http.Request) { r.Header.Del("Authorization") })
	}
	for range DefaultReanalyzesPerMinute {
		assert.NotEqual(t, http.StatusTooManyRequests, artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil).Code)
	}
	w := artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil)
	assert.Equal(t, http.StatusTooManyRequests, w.Code)
	assert.Equal(t, "10", w.Header().Get("Retry-After"))
	assert.JSONEq(t, `{"error":"rate_limited"}`, w.Body.String())
	assert.Equal(t, http.StatusOK, artifactRequest(chat, http.MethodGet, analysisPath, "", nil).Code, "reading has its own limit")

	a, _, _ := testAnalyst(t, testConfig(), answerReply)
	chat, err := newChat(ChatConfig{BearerToken: chatToken, RequestsPerMinute: 1, ReanalyzesPerMinute: 1}, a)
	require.NoError(t, err)
	artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil)
	assert.Equal(t, "60", artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil).Header().Get("Retry-After"))
}

func TestAnalysis_ReturnsTheStaticReport(t *testing.T) {
	config := reanalyzeConfig(t)
	chat, _ := testChat(t, config, 1)
	w := artifactRequest(chat, http.MethodGet, analysisPath, "", nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assertOperatorHeaders(t, w)
	var got map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
	for _, name := range []string{
		"fileType", "mimeType", "size", "sha256", "sha1", "md5", "ssdeep", "entropy", "strings", "stringsTotal", "iocs",
		"riskScore", "riskReasons", "truncated",
	} {
		assert.Contains(t, got, name)
	}
	assert.NotContains(t, w.Body.String(), `\u001b`)

	// A report of an earlier version.
	writeReportAgain(t, config.ReportsDirectory, testReport())
	w = artifactRequest(chat, http.MethodGet, analysisPath, "", nil)
	assert.Equal(t, http.StatusNotFound, w.Code)

	for name, directory := range map[string]string{"none": "", "missing": config.ReportsDirectory + "-none"} {
		config.ReportsDirectory = directory
		chat, _ = testChat(t, config, 1)
		w = artifactRequest(chat, http.MethodGet, analysisPath, "", nil)
		assert.Equal(t, http.StatusServiceUnavailable, w.Code, name)
	}
}

// writeReportAgain replaces a report.
func writeReportAgain(t *testing.T, dir string, report *analysis.Report) {
	t.Helper()
	require.NoError(t, os.Remove(filepath.Join(dir, report.SHA256+".json")))
	writeReport(t, dir, report)
}

func TestReanalyze_TracesOneNewEvent(t *testing.T) {
	config := reanalyzeConfig(t)
	a, fake, sink := testAnalyst(t, config, validReply)
	watcher := reportWatcher{directory: config.ReportsDirectory}
	watcher.start()
	require.NoError(t, a.reanalyze(testSHA256))
	a.pollReports(&watcher)
	assert.Empty(t, a.queue, "the worker is not done")

	report := staticReport()
	report.AnalyzedAt = report.AnalyzedAt.Add(time.Hour)
	report.Static.RiskScore = 77
	writeReportAgain(t, config.ReportsDirectory, report)
	require.NoError(t, os.Remove(filepath.Join(config.ReportsDirectory, requestFile)))
	a.pollReports(&watcher)
	a.pollReports(&watcher)
	assert.Len(t, a.queue, 1, "queued once")
	assert.ErrorIs(t, a.reanalyze(testSHA256), analysis.ErrPending)

	a.workers.Go(a.run)
	event := receive(t, sink)
	assert.Equal(t, ArtifactEventMsg, event.Msg)
	require.NotNil(t, event.Static)
	assert.Equal(t, 77, event.Static.RiskScore)
	assert.NotContains(t, event.Static.Strings[0], "\x1b")
	assert.Equal(t, tracer.AnalysisOK, event.Analysis.Status)
	assert.Equal(t, 1, fake.calls())
	assert.NotContains(t, fake.lastUser(), "synthetic-sha1", "the prompt did not grow")
	assert.NotContains(t, fake.lastUser(), "riskScore")
	assert.NoError(t, a.reanalyze(testSHA256), "the next request is possible")
}

// The first report of an artifact that was requested before it had one.
func TestReanalyze_FirstReportIsTracedOnce(t *testing.T) {
	config := reanalyzeConfig(t)
	require.NoError(t, os.Remove(filepath.Join(config.ReportsDirectory, testSHA256+".json")))
	a, _, _ := testAnalyst(t, config, validReply)
	watcher := reportWatcher{directory: config.ReportsDirectory}
	watcher.start()
	require.NoError(t, a.reanalyze(testSHA256))
	writeReport(t, config.ReportsDirectory, staticReport())
	a.pollReports(&watcher)
	assert.Empty(t, a.queue)
	require.NoError(t, os.Remove(filepath.Join(config.ReportsDirectory, requestFile)))
	a.pollReports(&watcher)
	require.Len(t, a.queue, 1)
	<-a.queue
	a.finishReanalysis(testSHA256)
	a.pollReports(&watcher)
	assert.Empty(t, a.queue)
}

func TestReanalyze_FailedAnalysisCanBeRequestedAgain(t *testing.T) {
	config := reanalyzeConfig(t)
	a, _, _ := testAnalyst(t, config, validReply)
	watcher := reportWatcher{directory: config.ReportsDirectory}
	watcher.start()
	require.NoError(t, a.reanalyze(testSHA256))
	require.NoError(t, os.Remove(filepath.Join(config.ReportsDirectory, requestFile)))
	a.pollReports(&watcher)
	assert.Empty(t, a.queue, "the old report is not explained again")
	assert.NoError(t, a.reanalyze(testSHA256))
}

func TestReanalyze_RequestsSurviveARestart(t *testing.T) {
	config := reanalyzeConfig(t)
	require.NoError(t, os.WriteFile(filepath.Join(config.ReportsDirectory, requestFile), nil, 0o600))
	a, err := New(config, make(eventSink, 1))
	require.NoError(t, err)
	defer a.Close(10 * time.Second)
	assert.True(t, a.reanalyzing(testSHA256))
}

func TestProviderNone(t *testing.T) {
	config := reanalyzeConfig(t)
	config.Provider = ProviderNone
	config.MaxPerMinute = 1
	sink := make(eventSink, 4)
	a, err := newAnalyst(config, sink)
	require.NoError(t, err)
	defer a.cancel()
	a.enqueue(&session{sourceIP: "192.0.2.9", entries: []string{"GET /"}})
	assert.Empty(t, a.queue, "without a model, there is nothing to say about HTTP requests")

	a.workers.Go(a.run)
	for range 3 { // no model, so its limit does not matter
		a.queue <- job{sha256: testSHA256}
		event := receive(t, sink)
		require.NotNil(t, event.Static)
		assert.Equal(t, 15, event.Static.RiskScore)
		assert.Equal(t, tracer.AnalysisUnavailable, event.Analysis.Status)
		assert.Equal(t, ProviderNone, event.Analysis.Provider)
	}

	chat, err := newChat(ChatConfig{BearerToken: chatToken, RequestsPerMinute: 1}, a)
	require.NoError(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, ask(chat, `{"question":"q"}`, nil).Code)
	assert.Equal(t, http.StatusAccepted, artifactRequest(chat, http.MethodPost, reanalyzePath, "", nil).Code)
}
