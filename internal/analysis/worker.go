package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/textscan"
	log "github.com/sirupsen/logrus"
)

// Defaults of the worker settings.
const (
	DefaultInterval = 5 * time.Second
	DefaultTimeout  = 30 * time.Second
	DefaultMaxBytes = 16 << 20
	// MaxBytesCeiling is the largest value of Config.MaxBytes. It is the most
	// that artifact capture stores in one file.
	MaxBytesCeiling = 64 << 20

	// sidecarSchemaVersion is the quarantine metadata format this package reads.
	sidecarSchemaVersion = 1
	maxSidecarBytes      = 4 << 20
	maxErrorBytes        = 300
)

// sidecar is the part of the quarantine metadata that this package needs. It is
// declared here, not imported, so that the worker does not link the capture
// pipeline.
type sidecar struct {
	SchemaVersion int    `json:"schemaVersion"`
	SHA256        string `json:"sha256"`
	MD5           string `json:"md5"`
	MimeType      string `json:"mimeType"`
	Truncated     bool   `json:"truncated"`
	Observations  []struct {
		Source string `json:"source"`
	} `json:"observations"`
}

// Config configures a Worker.
type Config struct {
	// Quarantine is only ever read.
	Quarantine string
	// Reports is created when it does not exist. It must be outside Quarantine.
	Reports string
	// Interval is the time between looks at the quarantine.
	Interval time.Duration
	// Timeout limits the time spent on one artifact.
	Timeout time.Duration
	// MaxBytes limits how much of one artifact is read.
	MaxBytes int64
	Rules    *Rules
}

// Worker writes a report for every artifact in the quarantine that has none.
type Worker struct {
	config     Config
	quarantine *os.Root
	reports    *Reports
	// failed holds the artifacts that could not be read, so that each problem
	// is logged once. They are tried again when the worker restarts.
	failed map[string]bool
	now    func() time.Time
}

// NewWorker opens the directories. It refuses a report directory that overlaps
// the quarantine.
func NewWorker(config Config) (*Worker, error) {
	if config.Interval <= 0 || config.Timeout <= 0 {
		return nil, errors.New("interval and timeout must be greater than zero")
	}
	if config.MaxBytes <= 0 || config.MaxBytes > MaxBytesCeiling {
		return nil, fmt.Errorf("max bytes must be from 1 to %d", int64(MaxBytesCeiling))
	}
	if config.Rules == nil {
		return nil, errors.New("rules are required")
	}

	info, err := os.Stat(config.Quarantine)
	if err != nil {
		return nil, fmt.Errorf("checking quarantine: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("quarantine %s is not a directory", config.Quarantine)
	}
	// Checked before the report directory is created, so that nothing is ever
	// created inside the quarantine.
	if err := checkSeparate(config.Quarantine, config.Reports); err != nil {
		return nil, err
	}
	reportsDir := filepath.Clean(config.Reports)
	if err := os.MkdirAll(reportsDir, directoryMode); err != nil {
		return nil, fmt.Errorf("creating report directory: %w", err)
	}
	reports, err := OpenReports(reportsDir)
	if err != nil {
		return nil, err
	}
	if err := reports.recoverInterrupted(time.Now().UTC()); err != nil {
		reports.Close()
		return nil, err
	}
	// Every read goes through os.Root, which cannot leave the quarantine.
	quarantine, err := os.OpenRoot(config.Quarantine)
	if err != nil {
		reports.Close()
		return nil, fmt.Errorf("opening quarantine: %w", err)
	}
	return &Worker{
		config:     config,
		quarantine: quarantine,
		reports:    reports,
		failed:     make(map[string]bool),
		now:        time.Now,
	}, nil
}

// Close releases the directories.
func (w *Worker) Close() error {
	return errors.Join(w.quarantine.Close(), w.reports.Close())
}

// checkSeparate refuses directories that contain each other.
func checkSeparate(quarantine, reports string) error {
	if strings.TrimSpace(reports) == "" {
		return errors.New("a report directory is required")
	}
	first, err := resolvePath(quarantine)
	if err != nil {
		return fmt.Errorf("resolving quarantine: %w", err)
	}
	second, err := resolvePath(reports)
	if err != nil {
		return fmt.Errorf("resolving report directory: %w", err)
	}
	if contains(first, second) || contains(second, first) {
		return errors.New("the report directory and the quarantine must not contain each other")
	}
	return nil
}

// resolvePath makes path absolute and follows the links in the part of it that
// exists.
func resolvePath(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	missing := ""
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return filepath.Join(resolved, missing), nil
		}
		parent := filepath.Dir(path)
		if !errors.Is(err, fs.ErrNotExist) || parent == path {
			return "", err
		}
		missing = filepath.Join(filepath.Base(path), missing)
		path = parent
	}
}

func contains(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// Run analyzes new artifacts until ctx is done.
func (w *Worker) Run(ctx context.Context) error {
	ticker := time.NewTicker(w.config.Interval)
	defer ticker.Stop()
	for {
		if _, err := w.RunOnce(ctx); err != nil && ctx.Err() == nil {
			log.Errorf("analysis: %s", err.Error())
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// RunOnce analyzes every artifact that has no report yet and returns how many
// reports it wrote.
func (w *Worker) RunOnce(ctx context.Context) (int, error) {
	// An artifact is complete once its metadata file exists.
	names, err := listJSON(w.quarantine)
	if err != nil {
		return 0, fmt.Errorf("quarantine: %w", err)
	}
	written := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return written, ctx.Err()
		}
		if w.failed[name] || w.reports.has(name) {
			continue
		}
		if err := w.reports.begin(name); err != nil {
			return written, err
		}
		report, err := w.analyzeOne(ctx, name)
		w.reports.end(name)
		if errors.Is(err, errReplaced) {
			// The quarantine replaces the metadata when the same content arrives
			// again. The next look reads the new file.
			continue
		}
		if err != nil {
			w.failed[name] = true
			log.Warnf("analysis: skipping artifact %s: %s", name, err.Error())
			continue
		}
		if ctx.Err() != nil {
			// The report is partial only because of the shutdown.
			return written, ctx.Err()
		}
		if err := w.reports.write(report); err != nil {
			return written, err
		}
		written++
		log.WithFields(log.Fields{
			"sha256": name,
			"type":   report.FileType.Type,
			"rules":  len(report.Rules),
			"status": report.Status,
		}).Info("Artifact analyzed")
	}
	return written, nil
}

func (w *Worker) analyzeOne(ctx context.Context, name string) (*Report, error) {
	encoded, _, err := readRegular(w.quarantine, name+reportSuffix, maxSidecarBytes)
	if err != nil {
		return nil, fmt.Errorf("reading metadata: %w", err)
	}
	var metadata sidecar
	if err := json.Unmarshal(encoded, &metadata); err != nil {
		return nil, errors.New("reading metadata: invalid JSON")
	}
	if metadata.SchemaVersion != sidecarSchemaVersion {
		return nil, fmt.Errorf("metadata: %w %d", ErrSchemaVersion, metadata.SchemaVersion)
	}
	if metadata.SHA256 != name {
		return nil, errors.New("metadata describes another artifact")
	}
	data, size, err := readRegular(w.quarantine, name, w.config.MaxBytes)
	if err != nil {
		return nil, fmt.Errorf("reading artifact: %w", err)
	}

	newReport := func() *Report {
		report := &Report{
			SchemaVersion: ReportSchemaVersion,
			SHA256:        name,
			MD5:           textscan.Clean(metadata.MD5, maxNameBytes),
			Size:          size,
			MimeType:      textscan.Clean(metadata.MimeType, maxNameBytes),
			Truncated:     metadata.Truncated,
			AnalyzedAt:    w.now().UTC(),
			BytesAnalyzed: int64(len(data)),
		}
		if len(metadata.Observations) > 0 {
			report.Source = textscan.Clean(metadata.Observations[0].Source, maxNameBytes)
		}
		return report
	}
	if int64(len(data)) == size {
		if hash := sha256.Sum256(data); hex.EncodeToString(hash[:]) != name {
			return nil, errors.New("content does not match its SHA-256")
		}
	}

	ctx, cancel := context.WithTimeout(ctx, w.config.Timeout)
	defer cancel()
	done := make(chan *Report, 1)
	go func() {
		report := newReport()
		analyze(ctx, data, w.config.Rules, report)
		for i, message := range report.Errors {
			report.Errors[i] = textscan.Clean(message, maxErrorBytes)
		}
		done <- report
	}()

	// The checks look at the deadline themselves. This is the backstop for one
	// that does not: the worker goes on, and the check ends when its input does.
	backstop := time.NewTimer(2 * w.config.Timeout)
	defer backstop.Stop()
	select {
	case report := <-done:
		return report, nil
	case <-backstop.C:
		report := newReport()
		report.Status = StatusPartial
		report.Errors = []string{"analysis stopped: out of time"}
		return report, nil
	}
}
