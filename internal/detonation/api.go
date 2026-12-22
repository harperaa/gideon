package detonation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/operatorauth"
	"github.com/harperaa/gideon/v3/internal/safefile"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

const (
	// APIPath is the path of the operator API.
	APIPath = "/detonations"

	maxRequestBytes = 4 << 10
	apiShutdown     = 2 * time.Second
)

// APIConfig configures the operator API. Every field is required.
type APIConfig struct {
	ListenAddress     string
	BearerToken       string
	RequestsPerMinute int
}

// API is the operator listener of a controller.
type API struct {
	controller *Controller
	token      string
	limiter    *rate.Limiter
	listener   net.Listener
	server     *http.Server
}

// StartAPI binds the listener. It fails without a token.
func StartAPI(config APIConfig, controller *Controller) (*API, error) {
	if strings.TrimSpace(config.BearerToken) == "" {
		return nil, errors.New("detonation API requires a non-empty bearer token")
	}
	if config.RequestsPerMinute <= 0 {
		return nil, errors.New("detonation API requires a request limit")
	}
	listener, err := net.Listen("tcp", config.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("error init detonation API: %w", err)
	}
	a := &API{
		controller: controller,
		token:      config.BearerToken,
		limiter:    rate.NewLimiter(rate.Limit(float64(config.RequestsPerMinute)/60), config.RequestsPerMinute),
		listener:   listener,
	}
	a.server = &http.Server{
		Handler:           a,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		if err := a.server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving detonation API: %s", err.Error())
		}
	}()
	return a, nil
}

// Addr returns the address the listener is bound to.
func (a *API) Addr() string {
	return a.listener.Addr().String()
}

// Close stops the listener.
func (a *API) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), apiShutdown)
	defer cancel()
	if err := a.server.Shutdown(ctx); err != nil {
		return a.server.Close()
	}
	return nil
}

// ServeHTTP answers nothing before the token was checked.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !operatorauth.Authorized(r, a.token) {
		operatorauth.Deny(w)
		return
	}
	if !a.limiter.Allow() {
		retryLater(w, http.StatusTooManyRequests, 5*time.Second, "too many requests")
		return
	}
	if r.URL.Path == APIPath {
		if allowMethod(w, r, http.MethodPost) {
			a.submit(w, r)
		}
		return
	}
	sha256, ok := strings.CutPrefix(r.URL.Path, APIPath+"/")
	if !ok || !safefile.IsSHA256(sha256) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if allowMethod(w, r, http.MethodGet) {
		a.lookup(w, sha256)
	}
}

func allowMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}

func (a *API) submit(w http.ResponseWriter, r *http.Request) {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	var request struct {
		SHA256 string `json:"sha256"`
		Force  bool   `json:"force"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request is too large")
			return
		}
		writeError(w, http.StatusBadRequest, `body must be {"sha256": "...", "force": false}`)
		return
	}

	state, err := a.controller.Submit(request.SHA256, TriggerAPI, request.Force)
	var limit *LimitError
	switch {
	case err == nil:
		w.Header().Set("Location", APIPath+"/"+state.SHA256)
		writeJSON(w, http.StatusAccepted, state)
	case errors.Is(err, ErrInvalidHash):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, artifacts.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrAlreadyReported):
		writeError(w, http.StatusConflict, err.Error()+": read it, or send force")
	case errors.As(err, &limit):
		retryLater(w, http.StatusTooManyRequests, limit.RetryAfter, err.Error())
	case errors.Is(err, ErrQueueFull), errors.Is(err, ErrClosed):
		retryLater(w, http.StatusServiceUnavailable, time.Minute, err.Error())
	case errors.Is(err, ErrStorageFull):
		writeError(w, http.StatusInsufficientStorage, err.Error())
	default:
		log.Errorf("detonation API: %s", err.Error())
		writeError(w, http.StatusInternalServerError, "internal error: see the log")
	}
}

func (a *API) lookup(w http.ResponseWriter, sha256 string) {
	state, report, err := a.controller.Lookup(sha256)
	switch {
	case errors.Is(err, ErrNoReport):
		writeError(w, http.StatusNotFound, err.Error())
	case err != nil:
		log.Errorf("detonation API: %s", err.Error())
		writeError(w, http.StatusInternalServerError, "internal error: see the log")
	case state != nil:
		writeJSON(w, http.StatusAccepted, state)
	default:
		writeJSON(w, http.StatusOK, json.RawMessage(report))
	}
}

func retryLater(w http.ResponseWriter, status int, wait time.Duration, message string) {
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	writeError(w, status, message)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Debugf("detonation API: writing response: %s", err.Error())
	}
}
