package HTTP

import (
	"io"
	"net/http"
	"strings"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
)

// maxWatchedBody is how much of a request body is searched for canaries.
const maxWatchedBody = 64 << 10

// watchCanaries passes each request to canaries after next answered it. It only
// sees the part of the body that next read, so it never makes a client wait.
func watchCanaries(next http.HandlerFunc, servConf parser.GideonServiceConfiguration, canaries *canary.Detector) http.HandlerFunc {
	if !canaries.Enabled() {
		return next
	}
	return func(responseWriter http.ResponseWriter, request *http.Request) {
		request = withRequestID(request)
		body := &bodyRecorder{ReadCloser: request.Body}
		request.Body = body
		next(responseWriter, request)
		canaries.HTTP(requestOrigin(request, servConf), canary.HTTPRequest{
			Header:   request.Header,
			Path:     request.URL.Path,
			RawQuery: request.URL.RawQuery,
			Body:     body.start,
		})
	}
}

// promptComment returns prompt as an HTML comment for the end of a static page.
// It is empty for a response that the comment would break or give away.
func promptComment(prompt string, resp httpResponse) string {
	if prompt == "" || resp.Body == "" || resp.StatusCode != 0 && resp.StatusCode/100 != 2 {
		return ""
	}
	if !strings.HasPrefix(strings.ToLower(headerValue(resp.Headers, "Content-Type")), "text/html") ||
		hasHeader(resp.Headers, "Content-Length") || hasHeader(resp.Headers, "Content-Encoding") {
		return ""
	}
	return "\n<!-- " + prompt + " -->\n"
}

// bodyRecorder keeps the start of what is read from a body.
type bodyRecorder struct {
	io.ReadCloser
	start []byte
}

func (b *bodyRecorder) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.start = append(b.start, p[:min(n, maxWatchedBody-len(b.start))]...)
	return n, err
}
