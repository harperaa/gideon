package HTTP

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type lockedTracer struct {
	mu     sync.Mutex
	events []tracer.Event
}

func (l *lockedTracer) TraceEvent(event tracer.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

// split returns the request events and the artifact events.
func (l *lockedTracer) split() (requests, captured []tracer.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, event := range l.events {
		if event.Artifact != nil {
			captured = append(captured, event)
		} else {
			requests = append(requests, event)
		}
	}
	return requests, captured
}

func uploadConfig() parser.GideonServiceConfiguration {
	return parser.GideonServiceConfiguration{
		Description: "upload test",
		Address:     ":8080",
		Commands:    []parser.Command{{Regex: regexp.MustCompile("^/upload$"), Handler: "stored", StatusCode: http.StatusCreated}},
	}
}

func newCapture(t *testing.T, tr tracer.Tracer, maxArtifactBytes int64) (*artifacts.Capturer, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "quarantine")
	capture, err := artifacts.New(artifacts.Config{
		Directory: dir, MinBodyBytes: 8, MaxArtifactBytes: maxArtifactBytes, MaxTotalBytes: 64 << 20,
		RateLimitRequests: 100, RateLimitWindowSeconds: 60, QueueSize: 16,
	}, tr)
	require.NoError(t, err)
	t.Cleanup(func() { capture.Close(10 * time.Second) })
	return capture, dir
}

func TestCaptureUploads_Body(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
		t.Run(method, func(t *testing.T) {
			tr := &lockedTracer{}
			capture, dir := newCapture(t, tr, 1<<20)
			handler := captureUploads(newHTTPHandler(uploadConfig(), tr), uploadConfig(), capture)

			request := httptest.NewRequest(method, "/upload", strings.NewReader("synthetic payload"))
			request.RemoteAddr = "192.0.2.10:4000"
			recorder := httptest.NewRecorder()
			handler(recorder, request)
			capture.Close(10 * time.Second)

			assert.Equal(t, http.StatusCreated, recorder.Code)
			assert.Equal(t, "stored", recorder.Body.String())
			requests, captured := tr.split()
			require.Len(t, requests, 1)
			require.Len(t, captured, 1)
			assert.Equal(t, "synthetic payload", requests[0].Body)
			assert.Equal(t, requests[0].ID, captured[0].ID)
			assert.Equal(t, "192.0.2.10", captured[0].SourceIp)
			assert.Equal(t, artifacts.SourceHTTPBody, captured[0].Artifact.Source)
			assert.FileExists(t, filepath.Join(dir, captured[0].Artifact.SHA256))
		})
	}
}

func TestCaptureUploads_Multipart(t *testing.T) {
	tr := &lockedTracer{}
	capture, dir := newCapture(t, tr, 1<<20)
	handler := captureUploads(newHTTPHandler(uploadConfig(), tr), uploadConfig(), capture)

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for name, content := range map[string]string{"../../one.php": "<?php echo 1;", "two.bin": "\x7fELFsynthetic"} {
		part, err := writer.CreateFormFile("file", name)
		require.NoError(t, err)
		_, err = part.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	request := httptest.NewRequest(http.MethodPost, "/upload", &body)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	handler(httptest.NewRecorder(), request)
	capture.Close(10 * time.Second)

	requests, captured := tr.split()
	require.Len(t, requests, 1)
	require.Len(t, captured, 2)
	types := []string{captured[0].Artifact.MimeType, captured[1].Artifact.MimeType}
	assert.ElementsMatch(t, []string{"text/x-php", "application/x-elf"}, types)
	assert.Equal(t, requests[0].ID, captured[0].ID)
	assert.Equal(t, requests[0].ID, captured[1].ID)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 4)
}

func TestCaptureUploads_IgnoresOtherMethods(t *testing.T) {
	tr := &lockedTracer{}
	capture, _ := newCapture(t, tr, 1<<20)
	handler := captureUploads(newHTTPHandler(uploadConfig(), tr), uploadConfig(), capture)
	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/upload", strings.NewReader("synthetic payload")))
	capture.Close(10 * time.Second)

	requests, captured := tr.split()
	assert.Len(t, requests, 1)
	assert.Empty(t, captured)
}

func TestCaptureUploads_Disabled(t *testing.T) {
	tr := &lockedTracer{}
	handler := captureUploads(newHTTPHandler(uploadConfig(), tr), uploadConfig(), nil)
	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("synthetic payload")))
	requests, captured := tr.split()
	assert.Len(t, requests, 1)
	assert.Empty(t, captured)
}

func TestCaptureUploads_HandlerSeesTheSameBody(t *testing.T) {
	tests := []struct {
		name          string
		size          int
		limit         int64
		wantTraced    int
		wantCaptured  int64
		wantTruncated bool
	}{
		{"shorter than the limit", 100, 1000, 100, 100, false},
		{"exactly the limit", 1000, 1000, 1000, 1000, false},
		{"one byte over the limit", 1001, 1000, 1001, 1000, true},
		{"over a small limit", 5000, 1000, 5000, 1000, true},
		{"over the traced size", 3 << 20, 4 << 20, maxTracedBody, 3 << 20, false},
		{"over a large limit", 3 << 20, 2 << 20, maxTracedBody, 2 << 20, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr := &lockedTracer{}
			capture, _ := newCapture(t, tr, tt.limit)
			handler := captureUploads(newHTTPHandler(uploadConfig(), tr), uploadConfig(), capture)
			handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(strings.Repeat("a", tt.size))))
			capture.Close(10 * time.Second)

			requests, captured := tr.split()
			require.Len(t, requests, 1)
			require.Len(t, captured, 1)
			assert.Len(t, requests[0].Body, tt.wantTraced)
			assert.Equal(t, tt.wantCaptured, captured[0].Artifact.Size)
			assert.Equal(t, tt.wantTruncated, captured[0].Artifact.Truncated)
		})
	}
}

func TestCaptureUploads_BrokenBody(t *testing.T) {
	tr := &lockedTracer{}
	capture, _ := newCapture(t, tr, 1000)
	handler := captureUploads(newHTTPHandler(uploadConfig(), tr), uploadConfig(), capture)
	body := io.MultiReader(strings.NewReader("synthetic payload"), errorReader{io.ErrUnexpectedEOF})
	handler(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/upload", body))
	capture.Close(10 * time.Second)

	requests, captured := tr.split()
	require.Len(t, requests, 1)
	assert.Empty(t, requests[0].Body, "as without capture")
	require.Len(t, captured, 1)
	assert.True(t, captured[0].Artifact.Truncated)
}

func TestHTTPStrategy_SetArtifactCapture(t *testing.T) {
	tr := &lockedTracer{}
	capture, _ := newCapture(t, tr, 1<<20)
	strategy := &HTTPStrategy{}
	strategy.SetArtifactCapture(capture)
	config := uploadConfig()
	config.Address = "127.0.0.1:0"
	require.NoError(t, strategy.Init(config, tr))
	defer strategy.Stop(config)
	address := strategy.listeners[config.Address].Addr().String()

	response, err := http.Post("http://"+address+"/upload", "application/octet-stream", strings.NewReader("synthetic payload"))
	require.NoError(t, err)
	response.Body.Close()
	capture.Close(10 * time.Second)
	_, captured := tr.split()
	assert.Len(t, captured, 1)
}
