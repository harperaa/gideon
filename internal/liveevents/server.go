// Package liveevents pushes tracer events to subscribers in real time over
// Server-Sent Events (SSE).
//
// It is an opt-in operator feature with its own listener: the endpoint is never
// mounted on a honeypot service. Publishing never waits for a subscriber. Each
// one has a bounded queue that drops its oldest events when it falls behind.
package liveevents

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

const (
	// EventsPath is the only path the listener serves.
	EventsPath = "/events"
	// EventName is the SSE event name of every pushed tracer event.
	EventName = "gideon.event"
)

// Defaults for the zero values of Config.
const (
	defaultMaxSubscribers = 16
	defaultBufferEvents   = 256
	// An event can carry a request body of up to 1 MiB, so the queue is bounded
	// by size as well as by count.
	defaultBufferBytes  = 8 << 20
	defaultHeartbeat    = 15 * time.Second
	defaultWriteTimeout = 10 * time.Second
	shutdownTimeout     = 2 * time.Second
)

var (
	errTooManySubscribers = errors.New("too many subscribers")
	errClosed             = errors.New("live event stream is closed")
)

// Config configures the stream. Only ListenAddress and BearerToken are required.
type Config struct {
	ListenAddress string
	BearerToken   string

	MaxSubscribers int
	BufferEvents   int
	BufferBytes    int
	Heartbeat      time.Duration
	WriteTimeout   time.Duration
}

func (c Config) withDefaults() Config {
	if c.MaxSubscribers <= 0 {
		c.MaxSubscribers = defaultMaxSubscribers
	}
	if c.BufferEvents <= 0 {
		c.BufferEvents = defaultBufferEvents
	}
	if c.BufferBytes <= 0 {
		c.BufferBytes = defaultBufferBytes
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = defaultHeartbeat
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = defaultWriteTimeout
	}
	return c
}

// Server is the live event stream listener and its subscribers.
type Server struct {
	cfg      Config
	listener net.Listener
	http     *http.Server
	done     chan struct{}

	mu          sync.Mutex
	lastID      uint64
	subscribers map[*subscriber]struct{}
	closed      bool
}

// Start binds the listener and serves the stream. It fails without a token.
func Start(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.BearerToken) == "" {
		return nil, errors.New("live event stream requires a non-empty bearer token")
	}
	listener, err := net.Listen("tcp", cfg.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("error init live event stream: %w", err)
	}

	s := &Server{
		cfg:         cfg.withDefaults(),
		listener:    listener,
		done:        make(chan struct{}),
		subscribers: make(map[*subscriber]struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc(EventsPath, s.handleEvents)
	s.http = &http.Server{
		Handler: mux,
		// No WriteTimeout: streams are long-lived, so each write sets its own
		// deadline instead.
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		if err := s.http.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving live event stream: %s", err.Error())
		}
	}()
	return s, nil
}

// Addr returns the address the listener is bound to.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Wrap returns a tracer strategy that publishes each event to the stream and
// then runs next.
func (s *Server) Wrap(next tracer.Strategy) tracer.Strategy {
	return func(event tracer.Event) {
		s.Publish(event)
		next(event)
	}
}

// Publish queues event for every subscriber. It never waits for one.
func (s *Server) Publish(event tracer.Event) {
	// Encode outside the lock, and only when somebody is listening.
	var data []byte
	if s.hasSubscribers() {
		var err error
		if data, err = json.Marshal(event); err != nil {
			log.Errorf("live event stream: encoding event: %s", err.Error())
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	// IDs also advance while nobody listens, so that a client that reconnects
	// can tell how many events it missed.
	s.lastID++
	if data == nil {
		return
	}
	for sub := range s.subscribers {
		sub.push(message{id: s.lastID, data: data})
	}
}

// Close ends every stream and stops the listener. It is safe to call twice.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := s.http.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		// A client that stopped reading can hold a write open: cut it off.
		return s.http.Close()
	}
	return err
}

func (s *Server) hasSubscribers() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subscribers) > 0
}

func (s *Server) subscribe() (*subscriber, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errClosed
	}
	if len(s.subscribers) >= s.cfg.MaxSubscribers {
		return nil, errTooManySubscribers
	}
	sub := newSubscriber(s.cfg.BufferEvents, s.cfg.BufferBytes)
	s.subscribers[sub] = struct{}{}
	return sub, nil
}

func (s *Server) unsubscribe(sub *subscriber) {
	s.mu.Lock()
	delete(s.subscribers, sub)
	s.mu.Unlock()
	if dropped := sub.droppedCount(); dropped > 0 {
		log.Warnf("live event stream: a slow subscriber missed %d event(s)", dropped)
	}
}

// authorized checks the bearer token in constant time. The token is accepted
// only in the Authorization header, never in the URL, where it could end up in
// logs and browser history.
func (s *Server) authorized(r *http.Request) bool {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(token)), []byte(s.cfg.BearerToken)) == 1
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")

	if !s.authorized(r) {
		header.Set("WWW-Authenticate", `Bearer realm="gideon"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		header.Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sub, err := s.subscribe()
	if err != nil {
		header.Set("Retry-After", "5")
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer s.unsubscribe(sub)

	header.Set("Content-Type", "text/event-stream")
	// Ask buffering reverse proxies to pass events through immediately.
	header.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	s.stream(w, r, sub)
}

// stream writes queued events and heartbeats until the client leaves, a write
// fails or the server closes.
func (s *Server) stream(w http.ResponseWriter, r *http.Request, sub *subscriber) {
	controller := http.NewResponseController(w)
	write := func(chunk string) bool {
		if err := controller.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout)); err != nil {
			return false
		}
		if _, err := w.Write([]byte(chunk)); err != nil {
			return false
		}
		return controller.Flush() == nil
	}

	if !write("retry: 3000\n: connected\n\n") {
		return
	}
	heartbeat := time.NewTicker(s.cfg.Heartbeat)
	defer heartbeat.Stop()

	for {
		select {
		case <-s.done:
			// Nothing is queued after done is closed, so this ends; Close
			// bounds how long it may take.
			for more := true; more; {
				var msg message
				if msg, more = sub.pop(); msg.data != nil && !write(formatEvent(msg)) {
					return
				}
			}
			return
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if !write(": heartbeat\n\n") {
				return
			}
		case <-sub.wake:
			// One message per turn, so that a disconnect is noticed under load.
			msg, more := sub.pop()
			if more {
				sub.signal()
			}
			if msg.data != nil && !write(formatEvent(msg)) {
				return
			}
		}
	}
}

// formatEvent renders one SSE frame. JSON escapes newlines inside strings, so
// the payload always fits on a single data line.
func formatEvent(msg message) string {
	return fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", msg.id, EventName, msg.data)
}
