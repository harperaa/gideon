package MCP

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/mark3labs/mcp-go/mcp"
)

// The older transport of MCP: a GET of streamPath opens a stream for the
// replies. It tells the client to post its messages to the same path, with the
// ID of the stream in the query, so the web service loses no other path.
const (
	streamPath  = "/sse"
	streamParam = "sessionId"
)

// Limits of the streams of a Mount.
const (
	maxMountStreams       = 32
	maxMountSourceStreams = 4
	// streamLifetime is when a stream ends, also one that is in use.
	streamLifetime = 10 * time.Minute
	streamPing     = 15 * time.Second
	// maxStreamReplies is how many replies wait for a slow reader.
	maxStreamReplies = 8
)

// messageStream is a client of the older transport. The library has a server for
// it too, but that one answers messages in the background, without a limit on
// how many wait.
type messageStream struct {
	id string
	// session is the session of the web service that opened the stream.
	session     string
	replies     chan []byte
	done        <-chan struct{}
	initialized atomic.Bool
	// notifications is never read: the library drops what does not fit, and the
	// decoy has nothing to tell.
	notifications chan mcp.JSONRPCNotification
}

// These methods implement server.ClientSession.

func (s *messageStream) Initialize()       { s.initialized.Store(true) }
func (s *messageStream) Initialized() bool { return s.initialized.Load() }
func (s *messageStream) SessionID() string { return s.id }
func (s *messageStream) NotificationChannel() chan<- mcp.JSONRPCNotification {
	return s.notifications
}

// OpensStream reports whether a request opens a stream, so that Serve returns
// only when that ends.
func (m *Mount) OpensStream(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.Path == streamPath
}

// isStreamMessage reports whether a request is a message of the older transport.
// Newer clients post to the path without a query.
func isStreamMessage(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == streamPath && r.URL.Query().Has(streamParam)
}

func (m *Mount) serveStream(w http.ResponseWriter, r *http.Request, from Origin) {
	source, _ := splitAddr(from.RemoteAddr)
	if !m.streamGate.enter(source) {
		refuseBusy(w)
		return
	}
	defer m.streamGate.leave(source)

	ctx, cancel := context.WithTimeout(r.Context(), m.streamLifetime)
	defer cancel()
	stop := context.AfterFunc(m.running, cancel)
	defer stop()

	stream := &messageStream{
		id:            uuid.New().String(),
		session:       from.SessionID,
		replies:       make(chan []byte, maxStreamReplies),
		done:          ctx.Done(),
		notifications: make(chan mcp.JSONRPCNotification, 1),
	}
	m.streams.Store(stream.id, stream)
	defer m.streams.Delete(stream.id)

	control := http.NewResponseController(w)
	// The server can have a deadline for requests, which would end the stream.
	_ = control.SetReadDeadline(time.Time{})
	send := func(text string) bool {
		// A client that stops reading loses its stream.
		_ = control.SetWriteDeadline(time.Now().Add(m.timeout))
		_, err := io.WriteString(w, text)
		return err == nil && control.Flush() == nil
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	ping := time.NewTicker(streamPing)
	defer ping.Stop()
	for ok := send("event: endpoint\ndata: " + streamPath + "?" + streamParam + "=" + stream.id + "\n\n"); ok; {
		select {
		case reply := <-stream.replies:
			ok = send("event: message\ndata: " + string(reply) + "\n\n")
		case <-ping.C:
			ok = send(": ping\n\n")
		case <-ctx.Done():
			return
		}
	}
}

// streamOf returns the open stream that a message belongs to.
func (m *Mount) streamOf(r *http.Request) *messageStream {
	stream, _ := m.streams.Load(r.URL.Query().Get(streamParam))
	found, _ := stream.(*messageStream)
	return found
}

// serveMessage handles a message of the older transport. The reply goes to the
// stream.
func (m *Mount) serveMessage(w http.ResponseWriter, r *http.Request) {
	stream := exchangeOf(r.Context()).stream
	body, err := io.ReadAll(r.Body)
	if err != nil || !json.Valid(body) {
		refuse(w, http.StatusBadRequest, "Parse error")
		return
	}
	ctx := withRemoteAddr(m.server.WithContext(r.Context(), stream), r)
	if reply := m.server.HandleMessage(ctx, body); reply != nil {
		data, err := json.Marshal(reply)
		if err != nil {
			refuse(w, http.StatusInternalServerError, "Internal error")
			return
		}
		select {
		case stream.replies <- data:
		case <-stream.done:
		case <-ctx.Done():
		}
	}
	w.WriteHeader(http.StatusAccepted)
}
