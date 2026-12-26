package canary

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/operatorauth"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

const (
	apiPath      = "/canaries"
	maxBodyBytes = 16 << 10

	readTimeout     = 10 * time.Second
	writeTimeout    = 30 * time.Second
	shutdownTimeout = 2 * time.Second
)

// APIConfig configures the operator listener. Every field is required.
type APIConfig struct {
	ListenAddress     string
	BearerToken       string
	RequestsPerMinute int
}

// API is the operator listener that manages canaries. It is never mounted on a
// honeypot service.
type API struct {
	config   APIConfig
	registry *Registry
	limiter  *rate.Limiter
	listener net.Listener
	http     *http.Server
}

func newAPI(config APIConfig, registry *Registry) (*API, error) {
	config.BearerToken = strings.TrimSpace(config.BearerToken)
	if config.BearerToken == "" {
		return nil, errors.New("canary API requires a non-empty bearer token")
	}
	if config.RequestsPerMinute <= 0 {
		return nil, errors.New("canary API limits must be greater than zero")
	}
	return &API{
		config:   config,
		registry: registry,
		limiter:  rate.NewLimiter(rate.Limit(float64(config.RequestsPerMinute)/60), config.RequestsPerMinute),
	}, nil
}

// StartAPI binds the listener. It fails without a token.
func StartAPI(config APIConfig, registry *Registry) (*API, error) {
	a, err := newAPI(config, registry)
	if err != nil {
		return nil, err
	}
	if a.listener, err = net.Listen("tcp", config.ListenAddress); err != nil {
		return nil, fmt.Errorf("error init canary API: %w", err)
	}
	a.http = &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		if err := a.http.Serve(a.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving canary API: %s", err.Error())
		}
	}()
	return a, nil
}

// Addr returns the address the listener is bound to.
func (a *API) Addr() string { return a.listener.Addr().String() }

// Close stops the listener.
func (a *API) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if a.http.Shutdown(ctx) != nil {
		return a.http.Close()
	}
	return nil
}

// ServeHTTP answers nothing before the token was checked. It sends no CORS
// headers, so web pages of other origins cannot use it.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !operatorauth.Authorized(r, a.config.BearerToken) {
		operatorauth.Deny(w)
		return
	}

	rest, ok := strings.CutPrefix(r.URL.Path, apiPath)
	parts := strings.Split(rest, "/")
	methods := map[string]func(http.ResponseWriter, *http.Request){}
	switch {
	case !ok || parts[0] != "" || len(parts) > 3 || (len(parts) > 1 && parts[1] == ""):
	case len(parts) == 1:
		methods[http.MethodGet] = a.list
		methods[http.MethodPost] = a.mint
	case len(parts) == 2:
		id := parts[1]
		methods[http.MethodGet] = func(w http.ResponseWriter, _ *http.Request) { a.get(w, id) }
		if id == statsID {
			methods[http.MethodGet] = func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, a.registry.Stats())
			}
		}
		methods[http.MethodDelete] = func(w http.ResponseWriter, _ *http.Request) { a.revoke(w, id) }
	case parts[2] == "hits":
		id := parts[1]
		methods[http.MethodGet] = func(w http.ResponseWriter, r *http.Request) { a.hits(w, r, id) }
	}
	if len(methods) == 0 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	handle, ok := methods[r.Method]
	if !ok {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			if methods[method] != nil {
				w.Header().Add("Allow", method)
			}
		}
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !a.limiter.Allow() {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "too many requests")
		return
	}
	handle(w, r)
}

// list answers with what was minted, or with the secrets of bait files or the
// prompts when the query asks for that type.
func (a *API) list(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Query().Get("type") {
	case "":
		writeJSON(w, http.StatusOK, map[string]any{"canaries": a.registry.List()})
	case TypeBait:
		writeJSON(w, http.StatusOK, map[string]any{"canaries": a.registry.ListBait()})
	case tracer.CanaryTypePromptBait:
		writeJSON(w, http.StatusOK, map[string]any{"canaries": a.registry.ListPrompts()})
	default:
		writeError(w, http.StatusBadRequest, "type can only be "+TypeBait+" or "+tracer.CanaryTypePromptBait)
	}
}

func (a *API) get(w http.ResponseWriter, id string) {
	metadata, err := a.registry.Get(id)
	if err != nil {
		writeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, metadata)
}

// mint is the only handler whose answer contains a value.
func (a *API) mint(w http.ResponseWriter, r *http.Request) {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "send a JSON document, with Content-Type application/json")
		return
	}
	if r.Header.Get("Content-Encoding") != "" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Encoding is not supported")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the request is larger than %d bytes", maxBodyBytes))
			return
		}
		writeError(w, http.StatusBadRequest, "the request did not arrive completely")
		return
	}
	var request Request
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeError(w, http.StatusBadRequest, "the request must be a JSON object with type, label, and optionally username and placements")
		return
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "the request must be a single JSON object")
		return
	}
	minted, err := a.registry.Mint(request)
	if err != nil {
		writeFailure(w, err)
		return
	}
	log.WithField("canary_id", minted.ID).Info("Canary minted")
	writeJSON(w, http.StatusCreated, minted)
}

func (a *API) revoke(w http.ResponseWriter, id string) {
	if err := a.registry.Revoke(id); err != nil {
		writeFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) hits(w http.ResponseWriter, r *http.Request, id string) {
	limit := maxHits
	if text := r.URL.Query().Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, "limit must be a number greater than zero")
			return
		}
		limit = min(n, maxHits)
	}
	hits, err := a.registry.Hits(id, limit)
	if err != nil {
		writeFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

func writeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrDuplicate), errors.Is(err, ErrBait), errors.Is(err, ErrPrompt):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, ErrFull):
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		log.Errorf("canary API: %s", err.Error())
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "the canary registry is not available: see the log")
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Debugf("canary API: writing answer: %s", err.Error())
	}
}
