package liveevents

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testToken = "test-token"

func startServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	cfg.ListenAddress = "127.0.0.1:0"
	if cfg.BearerToken == "" {
		cfg.BearerToken = testToken
	}
	s, err := Start(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, s.Close()) })
	return s
}

func request(t *testing.T, s *Server, method, path, authorization string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+s.Addr()+path, nil)
	require.NoError(t, err)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// sseReader splits a stream into frames (blocks ended by an empty line).
type sseReader struct{ scanner *bufio.Scanner }

func (r sseReader) next() ([]string, error) {
	var lines []string
	for r.scanner.Scan() {
		if line := r.scanner.Text(); line != "" {
			lines = append(lines, line)
			continue
		}
		return lines, nil
	}
	if err := r.scanner.Err(); err != nil {
		return nil, err
	}
	return nil, io.EOF
}

// nextEvent skips comment-only frames and returns the ID and payload.
func (r sseReader) nextEvent(t *testing.T) (uint64, string) {
	t.Helper()
	for {
		frame, err := r.next()
		require.NoError(t, err)
		if len(frame) != 3 {
			continue
		}
		id, err := strconv.ParseUint(strings.TrimPrefix(frame[0], "id: "), 10, 64)
		require.NoError(t, err)
		require.Equal(t, "event: gideon.event", frame[1])
		return id, strings.TrimPrefix(frame[2], "data: ")
	}
}

// subscribeClient opens a stream and waits until it is registered.
func subscribeClient(t *testing.T, s *Server) sseReader {
	t.Helper()
	resp := request(t, s, http.MethodGet, EventsPath, "Bearer "+testToken)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(nil, 4<<20)
	reader := sseReader{scanner: scanner}
	greeting, err := reader.next()
	require.NoError(t, err)
	require.Equal(t, []string{"retry: 3000", ": connected"}, greeting)
	return reader
}

func TestStart_RequiresToken(t *testing.T) {
	for _, token := range []string{"", "  \t"} {
		_, err := Start(Config{ListenAddress: "127.0.0.1:0", BearerToken: token})
		require.ErrorContains(t, err, "bearer token")
	}
}

func TestStart_AddressInUse(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	_, err = Start(Config{ListenAddress: l.Addr().String(), BearerToken: testToken})
	require.ErrorContains(t, err, "live event stream")
}

func TestEvents_RejectsBadCredentials(t *testing.T) {
	s := startServer(t, Config{})
	for name, authorization := range map[string]string{
		"missing":      "",
		"wrong token":  "Bearer nope",
		"prefix":       "Bearer " + testToken[:4],
		"longer":       "Bearer " + testToken + "x",
		"empty token":  "Bearer ",
		"wrong scheme": "Basic " + testToken,
		"no scheme":    testToken,
	} {
		t.Run(name, func(t *testing.T) {
			resp := request(t, s, http.MethodGet, EventsPath, authorization)
			assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
			assert.Contains(t, resp.Header.Get("WWW-Authenticate"), "Bearer")
		})
	}
	t.Run("token in the URL", func(t *testing.T) {
		resp := request(t, s, http.MethodGet, EventsPath+"?token="+testToken, "")
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})
	assert.False(t, s.hasSubscribers())
}

func TestEvents_MethodPathAndHeaders(t *testing.T) {
	s := startServer(t, Config{})
	auth := "Bearer " + testToken

	resp := request(t, s, http.MethodPost, EventsPath, auth)
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	assert.Equal(t, http.MethodGet, resp.Header.Get("Allow"))

	resp = request(t, s, http.MethodGet, "/", auth)
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)

	resp = request(t, s, http.MethodGet, EventsPath, "bearer "+testToken)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	assert.Empty(t, resp.Header.Get("Access-Control-Allow-Origin"))
}

func TestEvents_PayloadIsTheTracerJSON(t *testing.T) {
	s := startServer(t, Config{})
	reader := subscribeClient(t, s)

	event := tracer.Event{
		DateTime:   "2026-01-02T03:04:05Z",
		Protocol:   "HTTP",
		Body:       "user=admin\npassword=\"x\"\r\n\r\ndata: injected",
		SourceIp:   "192.0.2.10",
		HeadersMap: map[string][]string{"Accept": {"*/*"}},
		Severity:   "high",
	}
	var forwarded []tracer.Event
	s.Wrap(func(e tracer.Event) { forwarded = append(forwarded, e) })(event)

	want, err := json.Marshal(event)
	require.NoError(t, err)
	id, data := reader.nextEvent(t)
	assert.Equal(t, uint64(1), id)
	assert.Equal(t, string(want), data)
	assert.Equal(t, []tracer.Event{event}, forwarded)
}

func TestEvents_IDsAdvanceWithoutSubscribers(t *testing.T) {
	s := startServer(t, Config{})
	s.Publish(tracer.Event{})
	s.Publish(tracer.Event{})
	reader := subscribeClient(t, s)
	s.Publish(tracer.Event{ID: "third"})

	id, data := reader.nextEvent(t)
	assert.Equal(t, uint64(3), id)
	assert.Contains(t, data, `"ID":"third"`)
}

func TestEvents_Heartbeat(t *testing.T) {
	s := startServer(t, Config{Heartbeat: 10 * time.Millisecond})
	reader := subscribeClient(t, s)
	frame, err := reader.next()
	require.NoError(t, err)
	assert.Equal(t, []string{": heartbeat"}, frame)
}

func TestEvents_SubscriberLimit(t *testing.T) {
	s := startServer(t, Config{MaxSubscribers: 1})
	first := request(t, s, http.MethodGet, EventsPath, "Bearer "+testToken)
	require.Equal(t, http.StatusOK, first.StatusCode)

	second := request(t, s, http.MethodGet, EventsPath, "Bearer "+testToken)
	assert.Equal(t, http.StatusServiceUnavailable, second.StatusCode)
	assert.NotEmpty(t, second.Header.Get("Retry-After"))

	// The slot is free again once the first client leaves.
	first.Body.Close()
	require.Eventually(t, func() bool { return !s.hasSubscribers() }, 5*time.Second, 5*time.Millisecond)
	third := request(t, s, http.MethodGet, EventsPath, "Bearer "+testToken)
	assert.Equal(t, http.StatusOK, third.StatusCode)
}

// A client that never reads must not delay Publish or other subscribers, and
// must be disconnected once a write times out.
func TestEvents_SlowSubscriberNeverBlocksPublish(t *testing.T) {
	s := startServer(t, Config{BufferEvents: 4, WriteTimeout: 200 * time.Millisecond})

	conn, err := net.Dial("tcp", s.Addr())
	require.NoError(t, err)
	defer conn.Close()
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n\r\n", EventsPath, testToken)
	require.NoError(t, err)
	require.Eventually(t, s.hasSubscribers, 5*time.Second, 5*time.Millisecond)

	event := tracer.Event{Body: strings.Repeat("x", 1<<20)}
	start := time.Now()
	for range 50 {
		s.Publish(event)
	}
	assert.Less(t, time.Since(start), 10*time.Second)

	require.Eventually(t, func() bool {
		s.Publish(event)
		return !s.hasSubscribers()
	}, 20*time.Second, 20*time.Millisecond, "stalled subscriber was not disconnected")

	reader := subscribeClient(t, s)
	s.Publish(tracer.Event{ID: "after"})
	_, data := reader.nextEvent(t)
	assert.Contains(t, data, `"ID":"after"`)
}

func TestSubscriber_DropsOldest(t *testing.T) {
	sub := newSubscriber(3, 1<<20)
	for id := uint64(1); id <= 10; id++ {
		sub.push(message{id: id, data: []byte("x")})
	}
	assert.Equal(t, uint64(7), sub.droppedCount())
	for _, want := range []struct {
		id   uint64
		more bool
	}{{8, true}, {9, true}, {10, false}, {0, false}} {
		msg, more := sub.pop()
		assert.Equal(t, want.id, msg.id)
		assert.Equal(t, want.more, more)
	}
}

func TestSubscriber_BoundsBytes(t *testing.T) {
	sub := newSubscriber(100, 10)
	sub.push(message{id: 1, data: make([]byte, 6)})
	sub.push(message{id: 2, data: make([]byte, 6)})
	assert.Equal(t, 6, sub.bytes)
	// An event above the limit replaces the queue instead of being lost.
	sub.push(message{id: 3, data: make([]byte, 50)})
	msg, more := sub.pop()
	assert.Equal(t, uint64(3), msg.id)
	assert.False(t, more)
	assert.Zero(t, sub.bytes)
	assert.Equal(t, uint64(2), sub.droppedCount())
}

func TestEvents_ConcurrentPublishersAndSubscribers(t *testing.T) {
	const publishers, perPublisher, readers = 8, 50, 4
	s := startServer(t, Config{BufferEvents: publishers * perPublisher})

	var clients []sseReader
	for range readers {
		clients = append(clients, subscribeClient(t, s))
	}

	var wg sync.WaitGroup
	for p := range publishers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perPublisher {
				s.Publish(tracer.Event{ID: fmt.Sprintf("%d-%d", p, i)})
			}
		}()
	}
	// Clients that come and go while events are published.
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sub, err := s.subscribe()
			if err == nil {
				sub.pop()
				s.unsubscribe(sub)
			}
		}()
	}
	wg.Wait()

	for _, client := range clients {
		for want := uint64(1); want <= publishers*perPublisher; want++ {
			id, _ := client.nextEvent(t)
			require.Equal(t, want, id)
		}
	}
}

func TestClose_EndsStreamsAfterQueuedEvents(t *testing.T) {
	s := startServer(t, Config{})
	reader := subscribeClient(t, s)
	s.Publish(tracer.Event{ID: "last"})

	start := time.Now()
	require.NoError(t, s.Close())
	assert.Less(t, time.Since(start), shutdownTimeout)

	_, data := reader.nextEvent(t)
	assert.Contains(t, data, `"ID":"last"`)
	_, err := reader.next()
	assert.ErrorIs(t, err, io.EOF)

	// Everything is a no-op after Close.
	require.NoError(t, s.Close())
	s.Publish(tracer.Event{})
	_, err = s.subscribe()
	assert.ErrorIs(t, err, errClosed)
	_, err = net.DialTimeout("tcp", s.Addr(), time.Second)
	assert.Error(t, err)
}

func TestClose_StalledClientIsCutOff(t *testing.T) {
	s := startServer(t, Config{WriteTimeout: time.Minute})
	conn, err := net.Dial("tcp", s.Addr())
	require.NoError(t, err)
	defer conn.Close()
	_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n\r\n", EventsPath, testToken)
	require.NoError(t, err)
	require.Eventually(t, s.hasSubscribers, 5*time.Second, 5*time.Millisecond)
	for range 20 {
		s.Publish(tracer.Event{Body: strings.Repeat("x", 1<<20)})
	}

	start := time.Now()
	require.NoError(t, s.Close())
	assert.Less(t, time.Since(start), shutdownTimeout+3*time.Second)
}
