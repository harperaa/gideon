package sampleupload

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testToken = "synthetic-operator-token"
	script    = "#!/bin/sh\necho synthetic\n"
	maxBytes  = 1 << 10
)

type recordingTracer struct {
	mu     sync.Mutex
	events []tracer.Event
}

func (r *recordingTracer) TraceEvent(event tracer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recordingTracer) all() []tracer.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tracer.Event(nil), r.events...)
}

func captureConfig(t *testing.T) artifacts.Config {
	return artifacts.Config{
		Directory:              filepath.Join(t.TempDir(), "quarantine"),
		MinBodyBytes:           256,
		MaxArtifactBytes:       maxBytes,
		MaxTotalBytes:          1 << 20,
		RateLimitRequests:      100,
		RateLimitWindowSeconds: 3600,
		QueueSize:              16,
	}
}

func startCapture(t *testing.T, config artifacts.Config) (*artifacts.Capturer, *recordingTracer) {
	t.Helper()
	tr := &recordingTracer{}
	capture, err := artifacts.New(config, tr)
	require.NoError(t, err)
	t.Cleanup(func() { capture.Close(10 * time.Second) })
	return capture, tr
}

func testServer(t *testing.T, store Store, perMinute int) *Server {
	t.Helper()
	s, err := newServer(Config{BearerToken: testToken, RequestsPerMinute: perMinute, MaxBytes: maxBytes}, store)
	require.NoError(t, err)
	return s
}

func uploadRequest(body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodPost, Path, body)
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Origin", "https://site.example")
	return r
}

func serve(t *testing.T, s *Server, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	assert.Empty(t, w.Header().Get("Access-Control-Allow-Origin"))
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder) response {
	t.Helper()
	var body response
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body
}

// storeFunc is a Store without a quarantine.
type storeFunc func(context.Context, artifacts.Sample) (artifacts.Result, error)

func (f storeFunc) Store(ctx context.Context, sample artifacts.Sample) (artifacts.Result, error) {
	return f(ctx, sample)
}

func neverStore(t *testing.T) Store {
	return storeFunc(func(context.Context, artifacts.Sample) (artifacts.Result, error) {
		t.Error("a refused request reached the quarantine")
		return artifacts.Result{}, nil
	})
}

func TestUpload_StoresOnce(t *testing.T) {
	config := captureConfig(t)
	capture, tr := startCapture(t, config)
	s := testServer(t, capture, 100)

	r := uploadRequest(strings.NewReader(script))
	r.Header.Set(FilenameHeader, "../../etc/sample.sh")
	w := serve(t, s, r)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Equal(t, "application/json", w.Header().Get("Content-Type"))
	first := decode(t, w)
	assert.Len(t, first.SHA256, 64)
	assert.Len(t, first.MD5, 32)
	assert.NotEmpty(t, first.SSDeep)
	assert.Equal(t, int64(len(script)), first.Size)
	assert.Equal(t, "text/x-shellscript", first.MimeType)
	assert.True(t, first.Stored)
	assert.False(t, first.Duplicate)
	assert.Contains(t, first.Next, "gideon analyze")
	assert.Contains(t, first.Next, "POST /detonations")

	w = serve(t, s, uploadRequest(strings.NewReader(script)))
	assert.Equal(t, http.StatusOK, w.Code)
	second := decode(t, w)
	assert.True(t, second.Duplicate)
	second.Duplicate = false
	assert.Equal(t, first, second)

	entries, err := os.ReadDir(config.Directory)
	require.NoError(t, err)
	require.Len(t, entries, 2, "the name of the client is not used")
	assert.Equal(t, first.SHA256, entries[0].Name())
	info, err := entries[0].Info()
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o400), info.Mode())
	sidecar, err := os.ReadFile(filepath.Join(config.Directory, first.SHA256+".json"))
	require.NoError(t, err)
	assert.Contains(t, string(sidecar), `"untrustedName": "../../etc/sample.sh"`)

	events := tr.all()
	require.Len(t, events, 2)
	event := events[0]
	assert.Equal(t, "Artifact captured", event.Msg)
	assert.Equal(t, artifacts.SourceOperatorUpload, event.Artifact.Source)
	assert.Equal(t, first.SHA256, event.Artifact.SHA256)
	assert.Equal(t, ServiceName, event.Description)
	assert.NotEmpty(t, event.ID)
	assert.NotEqual(t, event.ID, events[1].ID)
	assert.Empty(t, event.SourceIp+event.RemoteAddr+event.SourcePort+event.Protocol, "the operator is not a honeypot client")
}

func TestUpload_Authorization(t *testing.T) {
	s := testServer(t, neverStore(t), 1)
	for name, header := range map[string]string{
		"missing":      "",
		"wrong":        "Bearer other",
		"empty":        "Bearer ",
		"no scheme":    testToken,
		"other scheme": "Basic " + testToken,
	} {
		t.Run(name, func(t *testing.T) {
			r := uploadRequest(strings.NewReader(script))
			r.Header.Set("Authorization", header)
			r.URL.RawQuery = "token=" + testToken
			w := serve(t, s, r)
			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Contains(t, w.Header().Get("WWW-Authenticate"), "Bearer")
		})
	}

	r := uploadRequest(strings.NewReader(script))
	r.Header.Del("Authorization")
	r.URL.Path = "/other"
	assert.Equal(t, http.StatusUnauthorized, serve(t, s, r).Code, "paths are not revealed without the token")
}

func TestUpload_RefusesBadRequests(t *testing.T) {
	s := testServer(t, neverStore(t), 100)
	for name, tc := range map[string]struct {
		change func(*http.Request)
		status int
	}{
		"path":   {func(r *http.Request) { r.URL.Path = Path + "/x" }, http.StatusNotFound},
		"method": {func(r *http.Request) { r.Method = http.MethodPut }, http.StatusMethodNotAllowed},
		"no content type": {func(r *http.Request) {
			r.Header.Del("Content-Type")
		}, http.StatusUnsupportedMediaType},
		"multipart": {func(r *http.Request) {
			r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
		}, http.StatusUnsupportedMediaType},
		"content encoding": {func(r *http.Request) {
			r.Header.Set("Content-Encoding", "gzip")
		}, http.StatusUnsupportedMediaType},
		"announced size": {func(r *http.Request) { r.ContentLength = maxBytes + 1 }, http.StatusRequestEntityTooLarge},
		"actual size": {func(r *http.Request) {
			r.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", maxBytes+1)))
			r.ContentLength = -1
		}, http.StatusRequestEntityTooLarge},
		"broken off": {func(r *http.Request) {
			r.Body = io.NopCloser(io.MultiReader(strings.NewReader("part"), iotest.ErrReader(io.ErrUnexpectedEOF)))
		}, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			r := uploadRequest(strings.NewReader(script))
			tc.change(r)
			w := serve(t, s, r)
			assert.Equal(t, tc.status, w.Code)
			assert.NotEmpty(t, decode(t, w).Error)
			if tc.status == http.StatusMethodNotAllowed {
				assert.Equal(t, http.MethodPost, w.Header().Get("Allow"))
			}
		})
	}
}

func TestUpload_SizeLimits(t *testing.T) {
	capture, _ := startCapture(t, captureConfig(t))
	s := testServer(t, capture, 100)
	w := serve(t, s, uploadRequest(strings.NewReader("")))
	assert.Equal(t, http.StatusBadRequest, w.Code)
	assert.Contains(t, decode(t, w).Error, "empty")

	w = serve(t, s, uploadRequest(strings.NewReader(strings.Repeat("a", maxBytes))))
	require.Equal(t, http.StatusCreated, w.Code)
	assert.Equal(t, int64(maxBytes), decode(t, w).Size)
}

func TestUpload_RateLimits(t *testing.T) {
	t.Run("requests", func(t *testing.T) {
		capture, _ := startCapture(t, captureConfig(t))
		s := testServer(t, capture, 1)
		assert.Equal(t, http.StatusCreated, serve(t, s, uploadRequest(strings.NewReader("one"))).Code)
		w := serve(t, s, uploadRequest(strings.NewReader("two")))
		assert.Equal(t, http.StatusTooManyRequests, w.Code)
		assert.NotEmpty(t, w.Header().Get("Retry-After"))
	})
	t.Run("artifact capture", func(t *testing.T) {
		config := captureConfig(t)
		config.RateLimitRequests = 1
		capture, _ := startCapture(t, config)
		s := testServer(t, capture, 100)
		assert.Equal(t, http.StatusCreated, serve(t, s, uploadRequest(strings.NewReader("one"))).Code)
		w := serve(t, s, uploadRequest(strings.NewReader("two")))
		assert.Equal(t, http.StatusTooManyRequests, w.Code)
		assert.NotEmpty(t, w.Header().Get("Retry-After"))
	})
}

func TestUpload_FullQuarantine(t *testing.T) {
	config := captureConfig(t)
	config.MaxTotalBytes = 2 * 4096 // one file and its metadata
	capture, tr := startCapture(t, config)
	s := testServer(t, capture, 100)
	require.Equal(t, http.StatusCreated, serve(t, s, uploadRequest(strings.NewReader("one"))).Code)

	w := serve(t, s, uploadRequest(strings.NewReader("two")))
	assert.Equal(t, http.StatusInsufficientStorage, w.Code)
	body := decode(t, w)
	assert.False(t, body.Stored)
	assert.Len(t, body.SHA256, 64)
	assert.Contains(t, body.Error, "full")
	assert.Empty(t, body.Next)
	require.Len(t, tr.all(), 2)
	assert.False(t, tr.all()[1].Artifact.Stored)

	assert.Equal(t, http.StatusOK, serve(t, s, uploadRequest(strings.NewReader("one"))).Code, "what is there stays available")
}

func TestUpload_LimitsConcurrency(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	s := testServer(t, storeFunc(func(context.Context, artifacts.Sample) (artifacts.Result, error) {
		entered <- struct{}{}
		<-release
		return artifacts.Result{Stored: true}, nil
	}), 100)

	var wg sync.WaitGroup
	for range maxUploadsAtOnce {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.Equal(t, http.StatusCreated, serve(t, s, uploadRequest(strings.NewReader("slow"))).Code)
		}()
	}
	for range maxUploadsAtOnce {
		<-entered
	}
	w := serve(t, s, uploadRequest(strings.NewReader("one more")))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.NotEmpty(t, w.Header().Get("Retry-After"))
	close(release)
	wg.Wait()
}

func TestUpload_StoreErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{artifacts.ErrQueueFull, http.StatusServiceUnavailable},
		{artifacts.ErrClosed, http.StatusServiceUnavailable},
		{context.DeadlineExceeded, http.StatusServiceUnavailable},
		{artifacts.ErrTooLarge, http.StatusRequestEntityTooLarge},
		{errors.New("/private/path is broken"), http.StatusInternalServerError},
	} {
		s := testServer(t, storeFunc(func(context.Context, artifacts.Sample) (artifacts.Result, error) {
			return artifacts.Result{}, tc.err
		}), 100)
		w := serve(t, s, uploadRequest(strings.NewReader("x")))
		assert.Equal(t, tc.status, w.Code, tc.err)
		assert.NotContains(t, w.Body.String(), "/private/path")
	}
}

func TestStart(t *testing.T) {
	config := Config{ListenAddress: "127.0.0.1:0", RequestsPerMinute: 1, MaxBytes: 1}
	for _, token := range []string{"", " "} {
		config.BearerToken = token
		_, err := Start(config, neverStore(t))
		require.ErrorContains(t, err, "bearer token")
	}
	config.BearerToken = testToken
	config.MaxBytes = 0
	_, err := Start(config, neverStore(t))
	require.ErrorContains(t, err, "limits")

	config.MaxBytes = maxBytes
	capture, _ := startCapture(t, captureConfig(t))
	s, err := Start(config, capture)
	require.NoError(t, err)
	r, err := http.NewRequest(http.MethodPost, "http://"+s.Addr()+Path, strings.NewReader(script))
	require.NoError(t, err)
	r.Header.Set("Authorization", "Bearer "+testToken)
	r.Header.Set("Content-Type", contentType)
	answer, err := http.DefaultClient.Do(r)
	require.NoError(t, err)
	answer.Body.Close()
	assert.Equal(t, http.StatusCreated, answer.StatusCode)

	config.ListenAddress = s.Addr()
	_, err = Start(config, capture)
	require.ErrorContains(t, err, "error init sample upload")

	require.NoError(t, s.Close())
	_, err = net.DialTimeout("tcp", s.Addr(), time.Second)
	assert.Error(t, err)
}
