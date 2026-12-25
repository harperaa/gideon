package HTTP

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"

	"github.com/google/uuid"
)

// maxTracedBody is how much of a request body handlers read and events carry.
const maxTracedBody = 1024 * 1024

type requestIDKey struct{}

// requestID returns the event ID of the request. Requests that other events can
// refer to get theirs before they are handled.
func requestID(request *http.Request) string {
	if id, ok := request.Context().Value(requestIDKey{}).(string); ok {
		return id
	}
	return uuid.New().String()
}

// withRequestID returns a request that keeps its event ID.
func withRequestID(request *http.Request) *http.Request {
	return request.WithContext(context.WithValue(request.Context(), requestIDKey{}, requestID(request)))
}

// requestOrigin describes the request for the events about its content.
func requestOrigin(request *http.Request, servConf parser.GideonServiceConfiguration) artifacts.Origin {
	host, port := realClientAddr(request, servConf.TrustedProxiesNets)
	remoteAddr := host
	if port != "" {
		remoteAddr = net.JoinHostPort(host, port)
	}
	return artifacts.Origin{
		Protocol:       tracer.HTTP.String(),
		Service:        servConf.Description,
		ServiceAddress: servConf.Address,
		SessionID:      requestID(request),
		ClientSession:  sessionOf(request).id,
		RemoteAddr:     remoteAddr,
		SourceIP:       host,
		SourcePort:     port,
	}
}

// captureUploads passes the bodies of POST, PUT and PATCH requests to capture
// before next handles the request. Hashing and storing happen elsewhere, so the
// response only waits for the client to send its body.
func captureUploads(next http.HandlerFunc, servConf parser.GideonServiceConfiguration, capture *artifacts.Capturer) http.HandlerFunc {
	if !capture.Enabled() {
		return next
	}
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		switch request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			request = withRequestID(request)
			captureBody(request, servConf, capture)
		}
		next(responseWriter, request)
	}
}

// captureBody reads the body up to the capture limit and puts back what the
// handler needs.
func captureBody(request *http.Request, servConf parser.GideonServiceConfiguration, capture *artifacts.Capturer) {
	limit, release := capture.ReadLimit(request.ContentLength)
	defer release()

	original := request.Body
	// One byte more than the limit tells whether the body goes on.
	received, err := io.ReadAll(io.LimitReader(original, limit+1))
	truncated := err != nil || int64(len(received)) > limit
	data := received[:min(int64(len(received)), limit)]

	var body io.Reader
	if len(received) >= maxTracedBody {
		// Copied, so that a slow handler does not keep the whole upload in
		// memory after it was stored.
		body = bytes.NewReader(bytes.Clone(received[:maxTracedBody]))
	} else {
		body = io.MultiReader(bytes.NewReader(received), errorReader{err}, original)
	}
	request.Body = struct {
		io.Reader
		io.Closer
	}{body, original}

	capture.Capture(artifacts.Sample{
		Origin:      requestOrigin(request, servConf),
		Source:      artifacts.SourceHTTPBody,
		Data:        data,
		Truncated:   truncated,
		ContentType: request.Header.Get("Content-Type"),
	})
}

// errorReader repeats the error that ended the body, if any, so that handlers
// see a broken upload just as they would without capture.
type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	return 0, io.EOF
}
