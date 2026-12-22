// Package sampleupload lets the operator put a file in the artifact quarantine
// over HTTP.
//
// It is an opt-in operator feature with its own listener: the endpoint is never
// mounted on a honeypot service. A file is only hashed and stored by artifact
// capture. Nothing here executes, unpacks or analyzes it.
package sampleupload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/operatorauth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

const (
	// Path is the only path the listener serves.
	Path = "/artifacts"
	// FilenameHeader carries the optional name of the file. It is a label in the
	// quarantine metadata, never a path.
	FilenameHeader = "X-Filename"
	// ServiceName marks the events and the metadata of uploads.
	ServiceName = "operator upload"

	contentType = "application/octet-stream"
	nextStep    = "run gideon analyze, or request POST /detonations with this sha256"

	// maxUploadsAtOnce bounds the memory uploads use, together with the size
	// limit.
	maxUploadsAtOnce = 2

	readTimeout = time.Minute
	// storeTimeout bounds the wait for the artifacts that are queued before.
	storeTimeout    = 30 * time.Second
	writeTimeout    = readTimeout + storeTimeout + 10*time.Second
	shutdownTimeout = 2 * time.Second
)

// Store puts a sample in the quarantine and waits for the outcome.
// *artifacts.Capturer implements it.
type Store interface {
	Store(ctx context.Context, sample artifacts.Sample) (artifacts.Result, error)
}

// Config configures the listener. Every field is required.
type Config struct {
	ListenAddress     string
	BearerToken       string
	RequestsPerMinute int
	// MaxBytes is the size of the largest file accepted.
	MaxBytes int64
}

// Server is the operator listener for uploads.
type Server struct {
	config   Config
	store    Store
	limiter  *rate.Limiter
	slots    chan struct{}
	listener net.Listener
	http     *http.Server
}

// response is the answer for a file that was processed. Error is set when it
// could not be stored.
type response struct {
	SHA256    string `json:"sha256"`
	MD5       string `json:"md5"`
	SSDeep    string `json:"ssdeep"`
	Size      int64  `json:"size"`
	MimeType  string `json:"mimeType"`
	Stored    bool   `json:"stored"`
	Duplicate bool   `json:"duplicate"`
	Next      string `json:"next,omitempty"`
	Error     string `json:"error,omitempty"`
}

func newServer(config Config, store Store) (*Server, error) {
	config.BearerToken = strings.TrimSpace(config.BearerToken)
	if config.BearerToken == "" {
		return nil, errors.New("sample upload requires a non-empty bearer token")
	}
	if config.RequestsPerMinute <= 0 || config.MaxBytes <= 0 {
		return nil, errors.New("sample upload limits must be greater than zero")
	}
	return &Server{
		config:  config,
		store:   store,
		limiter: rate.NewLimiter(rate.Limit(float64(config.RequestsPerMinute)/60), config.RequestsPerMinute),
		slots:   make(chan struct{}, maxUploadsAtOnce),
	}, nil
}

// Start binds the listener. It fails without a token.
func Start(config Config, store Store) (*Server, error) {
	s, err := newServer(config, store)
	if err != nil {
		return nil, err
	}
	if s.listener, err = net.Listen("tcp", config.ListenAddress); err != nil {
		return nil, fmt.Errorf("error init sample upload: %w", err)
	}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		if err := s.http.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving sample upload: %s", err.Error())
		}
	}()
	return s, nil
}

// Addr returns the address the listener is bound to.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Close stops the listener. Uploads that take too long are cut off.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if s.http.Shutdown(ctx) != nil {
		return s.http.Close()
	}
	return nil
}

// ServeHTTP answers nothing before the token was checked. It sends no CORS
// headers, so web pages of other origins cannot use it.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !operatorauth.Authorized(r, s.config.BearerToken) {
		operatorauth.Deny(w)
		return
	}
	if r.URL.Path != Path {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.limiter.Allow() {
		retryLater(w, http.StatusTooManyRequests, "60", "too many requests")
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != contentType {
		writeError(w, http.StatusUnsupportedMediaType, "send the file itself as the body, with Content-Type "+contentType)
		return
	}
	if r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Encoding is not supported")
		return
	}
	if r.ContentLength > s.config.MaxBytes {
		s.tooLarge(w)
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		retryLater(w, http.StatusServiceUnavailable, "5", "too many uploads at once")
		return
	}
	s.upload(w, r)
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.config.MaxBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.tooLarge(w)
			return
		}
		writeError(w, http.StatusBadRequest, "the file did not arrive completely")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), storeTimeout)
	defer cancel()
	// Without a source address: the operator must not look like an attacker, and
	// must not be looked up by IP enrichment.
	result, err := s.store.Store(ctx, artifacts.Sample{
		Origin: artifacts.Origin{Service: ServiceName, SessionID: uuid.NewString()},
		Source: artifacts.SourceOperatorUpload,
		Data:   data,
		Name:   r.Header.Get(FilenameHeader),
	})
	switch {
	case err == nil:
		writeResult(w, result)
	case errors.Is(err, artifacts.ErrEmpty):
		writeError(w, http.StatusBadRequest, "the file is empty")
	case errors.Is(err, artifacts.ErrTooLarge):
		s.tooLarge(w)
	case errors.Is(err, artifacts.ErrRateLimited):
		retryLater(w, http.StatusTooManyRequests, "60", "artifact capture rate limit reached")
	case errors.Is(err, artifacts.ErrQueueFull), errors.Is(err, artifacts.ErrClosed):
		retryLater(w, http.StatusServiceUnavailable, "5", err.Error())
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		retryLater(w, http.StatusServiceUnavailable, "5", "the file is still queued: send it again to get the result")
	default:
		log.Errorf("sample upload: %s", err.Error())
		writeError(w, http.StatusInternalServerError, "internal error: see the log")
	}
}

func (s *Server) tooLarge(w http.ResponseWriter) {
	writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the file is larger than %d bytes", s.config.MaxBytes))
}

func writeResult(w http.ResponseWriter, result artifacts.Result) {
	body := response{
		SHA256:    result.SHA256,
		MD5:       result.MD5,
		SSDeep:    result.SSDeep,
		Size:      result.Size,
		MimeType:  result.MimeType,
		Stored:    result.Stored,
		Duplicate: result.Duplicate,
	}
	status := http.StatusCreated
	switch {
	case !result.Stored:
		status = http.StatusInsufficientStorage
		body.Error = "the quarantine is full: the file was not stored"
	case result.Duplicate:
		status = http.StatusOK
	}
	if result.Stored {
		body.Next = nextStep
	}
	writeJSON(w, status, body)
}

func retryLater(w http.ResponseWriter, status int, seconds, message string) {
	w.Header().Set("Retry-After", seconds)
	writeError(w, status, message)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Debugf("sample upload: writing answer: %s", err.Error())
	}
}
