package analyst

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/analysis"
	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/operatorauth"
	log "github.com/sirupsen/logrus"
	"golang.org/x/time/rate"
)

// ArtifactsPath is followed by a SHA-256 and by "/reanalyze" or "/analysis".
const ArtifactsPath = "/analyst/artifacts/"

const (
	actionReanalyze = "reanalyze"
	actionAnalysis  = "analysis"

	// DefaultReanalyzesPerMinute applies when ChatConfig has no limit.
	DefaultReanalyzesPerMinute = 6
	// analysisReadsPerMinute limits the requests for stored reports.
	analysisReadsPerMinute = 120

	maxReanalyzeBodyBytes = 1 << 10
)

// Values of "error" in the answers of the artifact endpoints. The dashboard
// compares them.
const (
	codeNotFound            = "not_found"
	codeMethodNotAllowed    = "method_not_allowed"
	codeRateLimited         = "rate_limited"
	codeInvalidSHA256       = "invalid_sha256"
	codeInvalidRequest      = "invalid_request"
	codeTooLarge            = "request_too_large"
	codeUnsupportedType     = "unsupported_media_type"
	codeUnknownArtifact     = "unknown_artifact"
	codeNoReport            = "no_report"
	codeInProgress          = "in_progress"
	codeQueueFull           = "queue_full"
	codeAnalysisUnavailable = "analysis_unavailable"
)

var errUnknownArtifact = errors.New("the artifact is not in the quarantine")

// reanalysis is a request whose new report was not explained yet.
type reanalysis struct {
	// previous is the time of the report that the new one replaces. It is zero
	// when there was none.
	previous time.Time
	// queued is set when the new report waits for its explanation.
	queued bool
}

func perMinute(requests int) *rate.Limiter {
	return rate.NewLimiter(rate.Limit(float64(requests)/60), requests)
}

// handleArtifact serves the static analysis of one artifact. Like handleAsk, it
// answers nothing before the token was checked and sends no CORS headers.
func (s *chatServer) handleArtifact(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if !operatorauth.Authorized(r, s.config.BearerToken) {
		operatorauth.Deny(w)
		return
	}
	sha256, action, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, ArtifactsPath), "/")
	var method string
	var limiter *rate.Limiter
	var requests int
	switch action {
	case actionReanalyze:
		method, limiter, requests = http.MethodPost, s.reanalyzes, s.config.ReanalyzesPerMinute
	case actionAnalysis:
		method, limiter, requests = http.MethodGet, s.reads, analysisReadsPerMinute
	default:
		writeError(w, http.StatusNotFound, codeNotFound)
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeError(w, http.StatusMethodNotAllowed, codeMethodNotAllowed)
		return
	}
	if !limiter.Allow() {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(60/float64(requests)))))
		writeError(w, http.StatusTooManyRequests, codeRateLimited)
		return
	}
	if !analysis.IsSHA256(sha256) {
		writeError(w, http.StatusBadRequest, codeInvalidSHA256)
		return
	}
	if action == actionAnalysis {
		s.sendAnalysis(w, sha256)
		return
	}
	if status, code := checkEmptyBody(w, r); status != 0 {
		writeError(w, status, code)
		return
	}
	s.sendReanalyze(w, sha256)
}

// checkEmptyBody accepts no body or an empty JSON object. Otherwise it returns
// the status and code of the error.
func checkEmptyBody(w http.ResponseWriter, r *http.Request) (int, string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReanalyzeBodyBytes))
	if err != nil {
		if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge, codeTooLarge
		}
		return http.StatusBadRequest, codeInvalidRequest
	}
	if len(body) == 0 {
		return 0, ""
	}
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return http.StatusUnsupportedMediaType, codeUnsupportedType
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || len(fields) > 0 {
		return http.StatusBadRequest, codeInvalidRequest
	}
	return 0, ""
}

func (s *chatServer) sendReanalyze(w http.ResponseWriter, sha256 string) {
	err := s.analyst.reanalyze(sha256)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, map[string]bool{"queued": true})
	case errors.Is(err, errUnknownArtifact):
		writeError(w, http.StatusNotFound, codeUnknownArtifact)
	case errors.Is(err, analysis.ErrPending):
		writeError(w, http.StatusConflict, codeInProgress)
	case errors.Is(err, analysis.ErrQueueFull):
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, codeQueueFull)
	default:
		log.Warnf("analyst: an artifact cannot be analyzed again: %s", err.Error())
		writeError(w, http.StatusServiceUnavailable, codeAnalysisUnavailable)
	}
}

func (s *chatServer) sendAnalysis(w http.ResponseWriter, sha256 string) {
	if s.analyst.config.ReportsDirectory == "" {
		writeError(w, http.StatusServiceUnavailable, codeAnalysisUnavailable)
		return
	}
	report, err := s.analyst.readReport(sha256)
	switch {
	case errors.Is(err, fs.ErrNotExist) && s.analyst.reportsExist():
		writeError(w, http.StatusNotFound, codeNoReport)
	case err != nil:
		log.Warnf("analyst: a report cannot be read: %s", err.Error())
		writeError(w, http.StatusServiceUnavailable, codeAnalysisUnavailable)
	case report.Static == nil:
		// Written by an earlier version. A new analysis adds what is missing.
		writeError(w, http.StatusNotFound, codeNoReport)
	default:
		writeJSON(w, http.StatusOK, report.Static.Clean())
	}
}

// reportsExist tells a missing report from a missing report directory.
func (a *Analyst) reportsExist() bool {
	reports, err := analysis.OpenReports(a.config.ReportsDirectory)
	if err != nil {
		return false
	}
	return reports.Close() == nil
}

// reanalyze asks the worker for a new report. This process only looks up whether
// the artifact exists: it never opens the artifact itself.
func (a *Analyst) reanalyze(sha256 string) error {
	if a.config.ReportsDirectory == "" || a.config.QuarantineDirectory == "" {
		return errors.New("no report directory is configured")
	}
	reports, err := analysis.OpenReports(a.config.ReportsDirectory)
	if err != nil {
		return err
	}
	defer reports.Close()
	if !reports.WorkerRunning() {
		return errors.New("gideon analyze is not running on the report directory")
	}
	quarantine, err := artifacts.OpenReader(a.config.QuarantineDirectory)
	if err != nil {
		return err
	}
	defer quarantine.Close()
	if _, err := quarantine.Metadata(sha256); errors.Is(err, artifacts.ErrNotFound) {
		return errUnknownArtifact
	} else if err != nil {
		return err
	}

	a.reanalysesLock.Lock()
	defer a.reanalysesLock.Unlock()
	if a.reanalyses[sha256] != nil {
		return analysis.ErrPending
	}
	previous := reportTime(reports, sha256)
	if err := reports.Request(sha256); err != nil {
		return fmt.Errorf("artifact %s: %w", sha256, err)
	}
	a.reanalyses[sha256] = &reanalysis{previous: previous}
	return nil
}

func reportTime(reports *analysis.Reports, sha256 string) time.Time {
	report, err := reports.Read(sha256)
	if err != nil {
		return time.Time{}
	}
	return report.AnalyzedAt
}

// restoreReanalyses remembers the requests from before the start that the worker
// has not taken yet.
func (a *Analyst) restoreReanalyses() {
	reports, err := analysis.OpenReports(a.config.ReportsDirectory)
	if err != nil {
		return // the watcher logs it
	}
	defer reports.Close()
	names, err := reports.Requested()
	if err != nil {
		return
	}
	a.reanalysesLock.Lock()
	defer a.reanalysesLock.Unlock()
	for _, name := range names {
		a.reanalyses[name] = &reanalysis{previous: reportTime(reports, name)}
	}
}

// queueReanalyses queues the reports that were requested and are now finished,
// and returns them. They go through the same queue and limits as every other
// report.
func (a *Analyst) queueReanalyses() []string {
	a.reanalysesLock.Lock()
	defer a.reanalysesLock.Unlock()
	if len(a.reanalyses) == 0 {
		return nil
	}
	reports, err := analysis.OpenReports(a.config.ReportsDirectory)
	if err != nil {
		return nil // the watcher logs it
	}
	defer reports.Close()
	var queued []string
	for sha256, request := range a.reanalyses {
		if request.queued || reports.Pending(sha256) {
			continue
		}
		if reportTime(reports, sha256).Equal(request.previous) {
			log.Warnf("analyst: artifact %s has no new report: see the log of gideon analyze", sha256)
			delete(a.reanalyses, sha256)
			continue
		}
		if request.queued = a.queueReport(sha256); request.queued {
			queued = append(queued, sha256)
		}
	}
	return queued
}

// reanalyzing reports whether queueReanalyses takes care of the artifact.
func (a *Analyst) reanalyzing(sha256 string) bool {
	a.reanalysesLock.Lock()
	defer a.reanalysesLock.Unlock()
	return a.reanalyses[sha256] != nil
}

// finishReanalysis allows the next request for the artifact.
func (a *Analyst) finishReanalysis(sha256 string) {
	a.reanalysesLock.Lock()
	defer a.reanalysesLock.Unlock()
	if request := a.reanalyses[sha256]; request != nil && request.queued {
		delete(a.reanalyses, sha256)
	}
}
