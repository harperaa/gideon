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

// fixedBodyHeaders are the headers that no longer fit when the body changes.
var fixedBodyHeaders = []string{"Content-Length", "Content-Encoding", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest"}

// promptComment returns prompt for the end of a static page: as a comment in
// HTML, and as a line of its own in a 401 or 404 of plain text. It is empty for
// a response that the line would break or give away.
func promptComment(prompt string, resp httpResponse) string {
	refused := resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound
	if prompt == "" || resp.Body == "" || resp.StatusCode != 0 && resp.StatusCode/100 != 2 && !refused {
		return ""
	}
	for _, name := range fixedBodyHeaders {
		if hasHeader(resp.Headers, name) {
			return ""
		}
	}
	// JSON stays valid, whatever type the response says it has.
	text := strings.TrimSpace(resp.Body)
	if text == "" || strings.ContainsRune("{[\"", rune(text[0])) {
		return ""
	}
	contentType := headerValue(resp.Headers, "Content-Type")
	if refused && !hasHeader(resp.Headers, "Content-Type") {
		// What net/http is going to send.
		contentType = http.DetectContentType([]byte(resp.Body))
	}
	contentType = strings.ToLower(contentType)
	switch {
	case strings.HasPrefix(contentType, "text/html"):
		return "\n<!-- " + prompt + " -->\n"
	case refused && strings.HasPrefix(contentType, "text/plain") && text[0] != '<':
		if strings.HasSuffix(resp.Body, "\n") {
			return prompt + "\n"
		}
		return "\n" + prompt + "\n"
	}
	return ""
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
