package analyst

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/analysis"
	"github.com/harperaa/gideon/v3/internal/operatorauth"
	"github.com/harperaa/gideon/v3/internal/plugins"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

// AskPath is the path of the chat. The listener also serves ArtifactsPath.
const AskPath = "/analyst/ask"

const (
	maxQuestionBytes  = 4000
	maxChatBodyBytes  = 16 << 10
	maxSessionIDBytes = 128
	maxChatsAtOnce    = 2
	// chatWriteTimeout is longer than one request to the model may take.
	chatWriteTimeout    = 45 * time.Second
	chatShutdownTimeout = 2 * time.Second
)

// ChatConfig configures the operator chat.
type ChatConfig struct {
	ListenAddress     string
	BearerToken       string
	RequestsPerMinute int
	// ReanalyzesPerMinute limits the requests to analyze an artifact again. Zero
	// means DefaultReanalyzesPerMinute.
	ReanalyzesPerMinute int
}

type chatServer struct {
	config   ChatConfig
	analyst  *Analyst
	listener net.Listener
	http     *http.Server
	// The limiters belong to the one token there is.
	limiter    *rate.Limiter
	reanalyzes *rate.Limiter
	reads      *rate.Limiter
	slots      chan struct{}
}

// newChat fails without a token.
func newChat(config ChatConfig, analyst *Analyst) (*chatServer, error) {
	config.BearerToken = strings.TrimSpace(config.BearerToken)
	if config.BearerToken == "" {
		return nil, errors.New("analyst chat requires a non-empty bearer token")
	}
	if config.RequestsPerMinute <= 0 {
		return nil, errors.New("analyst chat requests per minute must be greater than zero")
	}
	if config.ReanalyzesPerMinute <= 0 {
		config.ReanalyzesPerMinute = DefaultReanalyzesPerMinute
	}
	return &chatServer{
		config:     config,
		analyst:    analyst,
		limiter:    perMinute(config.RequestsPerMinute),
		reanalyzes: perMinute(config.ReanalyzesPerMinute),
		reads:      perMinute(analysisReadsPerMinute),
		slots:      make(chan struct{}, maxChatsAtOnce),
	}, nil
}

func (s *chatServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(AskPath, s.handleAsk)
	mux.HandleFunc(ArtifactsPath, s.handleArtifact)
	return mux
}

func startChat(config ChatConfig, analyst *Analyst) (*chatServer, error) {
	s, err := newChat(config, analyst)
	if err != nil {
		return nil, err
	}
	if s.listener, err = net.Listen("tcp", config.ListenAddress); err != nil {
		return nil, fmt.Errorf("error init analyst chat: %w", err)
	}
	s.http = &http.Server{
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      chatWriteTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		if err := s.http.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Errorf("Error serving analyst chat: %s", err.Error())
		}
	}()
	return s, nil
}

func (s *chatServer) addr() string {
	return s.listener.Addr().String()
}

func (s *chatServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), chatShutdownTimeout)
	defer cancel()
	if s.http.Shutdown(ctx) != nil {
		s.http.Close()
	}
}

type askRequest struct {
	Question  string `json:"question"`
	SessionID string `json:"sessionId"`
	SHA256    string `json:"sha256"`
}

type askResponse struct {
	Answer    string `json:"answer"`
	Provider  string `json:"provider"`
	Model     string `json:"model"`
	SessionID string `json:"sessionId,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		log.Debugf("analyst chat: writing answer: %s", err.Error())
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// handleAsk answers one question. It sends no CORS headers, so web pages of
// other origins cannot use it.
func (s *chatServer) handleAsk(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if !operatorauth.Authorized(r, s.config.BearerToken) {
		operatorauth.Deny(w)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.limiter.Allow() {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	var ask askRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxChatBodyBytes))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&ask)
	if err == nil {
		if _, more := decoder.Token(); !errors.Is(more, io.EOF) {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request is too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid JSON request")
		return
	}
	ask.Question = strings.TrimSpace(ask.Question)
	switch {
	case ask.Question == "" || len(ask.Question) > maxQuestionBytes:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("question must have 1 to %d bytes", maxQuestionBytes))
		return
	case len(ask.SessionID) > maxSessionIDBytes:
		writeError(w, http.StatusBadRequest, "sessionId is too long")
		return
	case ask.SHA256 != "" && !analysis.IsSHA256(ask.SHA256):
		writeError(w, http.StatusBadRequest, "sha256 must be 64 lowercase hex digits")
		return
	}

	if s.analyst.model == nil {
		writeError(w, http.StatusServiceUnavailable, "no language model is configured")
		return
	}

	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "too many questions at once")
		return
	}

	answer, err := s.analyst.answer(r.Context(), ask)
	switch {
	case errors.Is(err, errNoSession), errors.Is(err, errNoReport):
		writeError(w, http.StatusNotFound, err.Error())
	case err != nil:
		status, code := answerFailure(err)
		log.Warnf("analyst chat: %s: %s", code, err.Error())
		writeError(w, status, code)
	default:
		writeJSON(w, http.StatusOK, askResponse{
			Answer:    answer,
			Provider:  s.analyst.config.Provider,
			Model:     s.analyst.config.Model,
			SessionID: ask.SessionID,
			SHA256:    ask.SHA256,
		})
	}
}

var (
	errNoSession = errors.New("session not found")
	errNoReport  = errors.New("report not found")
	errEvidence  = errors.New("a report cannot be used")
)

// Values of "error" when a question was valid but got no answer.
const (
	codeModelUnavailable   = "model_unavailable"
	codeModelTimeout       = "model_timeout"
	codeModelRateLimited   = "model_rate_limited"
	codeModelEmptyReply    = "model_empty_reply"
	codeModelReplyTooLarge = "model_reply_too_large"
)

// answerFailure returns the status and code for an error of answer.
func answerFailure(err error) (int, string) {
	switch {
	case errors.Is(err, errEvidence):
		return http.StatusServiceUnavailable, codeAnalysisUnavailable
	case errors.Is(err, errEmptyReply):
		return http.StatusBadGateway, codeModelEmptyReply
	case errors.Is(err, errReplyTooLarge), errors.Is(err, plugins.ErrLLMResponseTooLarge):
		return http.StatusBadGateway, codeModelReplyTooLarge
	case errors.Is(err, plugins.ErrLLMRateLimited):
		return http.StatusBadGateway, codeModelRateLimited
	case errors.Is(err, plugins.ErrLLMTimeout):
		return http.StatusBadGateway, codeModelTimeout
	default:
		return http.StatusBadGateway, codeModelUnavailable
	}
}

// staticEvidence returns "" when the artifact has no static analysis report.
func (a *Analyst) staticEvidence(sha256 string) (string, error) {
	if a.config.ReportsDirectory == "" {
		return "", nil
	}
	report, err := a.readReport(sha256)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading report: %w", err)
	}
	evidence, err := artifactMaterial(report)
	if err != nil {
		return "", fmt.Errorf("preparing report: %w", err)
	}
	return evidence.content, nil
}

// detonationEvidence returns "" when the artifact has no detonation report.
func (a *Analyst) detonationEvidence(sha256 string) (string, error) {
	if a.config.DetonationReportsDirectory == "" {
		return "", nil
	}
	report, err := a.readDetonation(sha256)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading detonation report: %w", err)
	}
	evidence, err := detonationMaterial(report)
	if err != nil {
		return "", fmt.Errorf("preparing detonation report: %w", err)
	}
	return evidence.content, nil
}

// answer asks the model about the given context. The question is trusted, the
// context is not.
func (a *Analyst) answer(ctx context.Context, ask askRequest) (string, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(a.ctx, cancel)() // also stop when the analyst closes

	var parts []string
	previous := func(id string) {
		if result, ok := a.results.Get(id); ok {
			if encoded, err := json.Marshal(result); err == nil {
				parts = append(parts, "Earlier automatic analysis:\n"+string(encoded))
			}
		}
	}
	if ask.SessionID != "" {
		s, ok := a.sessions.find(ask.SessionID)
		if !ok {
			return "", errNoSession
		}
		previous(s.id)
		parts = append(parts, sessionMaterial(&s, timingOf(s.commands)).content)
	}
	if ask.SHA256 != "" {
		static, err := a.staticEvidence(ask.SHA256)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errEvidence, err)
		}
		detonation, err := a.detonationEvidence(ask.SHA256)
		if err != nil {
			return "", fmt.Errorf("%w: %w", errEvidence, err)
		}
		if static == "" && detonation == "" {
			return "", errNoReport
		}
		if static != "" {
			previous(ask.SHA256)
			parts = append(parts, static)
		}
		if detonation != "" {
			previous(detonationKey(ask.SHA256))
			parts = append(parts, detonation)
		}
	}

	var user strings.Builder
	if len(parts) == 0 {
		user.WriteString(dataBlock("No session or file was selected.", a.config.MaxPromptBytes))
	}
	for _, part := range parts {
		// Each part gets an equal share, so that one cannot push out another.
		user.WriteString(dataBlock(part, a.config.MaxPromptBytes/len(parts)))
		user.WriteString("\n\n")
	}
	user.WriteString("\n\nQuestion from the operator:\n" + ask.Question)

	text, err := a.model.Complete(ctx, messages(chatPrompt, user.String()))
	if err != nil {
		return "", err
	}
	return parseAnswer(text)
}
