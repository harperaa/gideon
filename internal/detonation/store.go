package detonation

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/safefile"
)

const (
	reportSuffix   = ".json"
	traceSuffix    = ".trace.ndjson"
	lockName       = ".lock"
	startsName     = ".starts.json"
	maxStoredBytes = 16 << 20
	hourlyWindow   = time.Hour
)

// ErrNoReport is returned for an artifact that was never detonated.
var ErrNoReport = errors.New("no detonation report")

// Reports reads the report directory. It is safe to use while a controller
// writes to it.
type Reports struct {
	root *os.Root
}

// OpenReports opens an existing report directory for reading.
func OpenReports(dir string) (*Reports, error) {
	if err := safefile.CheckPrivateDir(dir); err != nil {
		return nil, fmt.Errorf("detonation report directory: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening detonation report directory: %w", err)
	}
	return &Reports{root: root}, nil
}

// Close releases the directory.
func (r *Reports) Close() error {
	return r.root.Close()
}

// Raw returns the stored JSON of a report.
func (r *Reports) Raw(sha256 string) ([]byte, error) {
	if !safefile.IsSHA256(sha256) {
		return nil, ErrNoReport
	}
	data, err := safefile.ReadRegular(r.root, sha256+reportSuffix, maxStoredBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoReport
	}
	if err != nil {
		return nil, fmt.Errorf("reading detonation report: %w", err)
	}
	return data, nil
}

// Read returns a report.
func (r *Reports) Read(sha256 string) (*Report, error) {
	data, err := r.Raw(sha256)
	if err != nil {
		return nil, err
	}
	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, errors.New("reading detonation report: invalid JSON")
	}
	if report.SchemaVersion != ReportSchemaVersion || report.SHA256 != sha256 {
		return nil, errors.New("reading detonation report: unexpected content")
	}
	return &report, nil
}

func (r *Reports) has(sha256 string) bool {
	_, err := r.root.Lstat(sha256 + reportSuffix)
	return err == nil
}

// start is one detonation that counts towards the hourly limits.
type start struct {
	At   time.Time `json:"at"`
	Auto bool      `json:"auto,omitempty"`
}

// store is the report directory of the one controller that writes to it.
type store struct {
	*Reports
	lock     *os.File
	maxBytes int64
	starts   []start
}

// openStore locks the directory, so that the limits hold across processes.
func openStore(dir string, maxBytes int64) (*store, error) {
	reports, err := OpenReports(dir)
	if err != nil {
		return nil, err
	}
	s := &store{Reports: reports, maxBytes: maxBytes}
	s.lock, err = reports.root.OpenFile(lockName, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		reports.Close()
		return nil, fmt.Errorf("opening detonation lock: %w", err)
	}
	if err := lockFile(s.lock); err != nil {
		s.close()
		return nil, errors.New("another detonation controller uses the report directory: send the request to its API instead")
	}
	if err := s.prepare(); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *store) prepare() error {
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return fmt.Errorf("reading detonation report directory: %w", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), safefile.TempPrefix) {
			if err := s.root.Remove(entry.Name()); err != nil {
				return fmt.Errorf("removing interrupted report: %w", err)
			}
		}
	}
	data, err := safefile.ReadRegular(s.root, startsName, maxStoredBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(data, &s.starts)
	}
	if err != nil {
		// Without it, the hourly limit would start again.
		return fmt.Errorf("%s in the detonation report directory is damaged: remove it to continue", startsName)
	}
	return nil
}

func (s *store) close() {
	s.lock.Close()
	s.Reports.Close()
}

func (s *store) write(report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding detonation report: %w", err)
	}
	if err := safefile.WriteAtomic(s.root, report.SHA256+reportSuffix, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("writing detonation report: %w", err)
	}
	return nil
}

// writeTrace keeps the raw trace of a run for the operator and returns its name.
// Unlike a report, it is neither cleaned nor defanged.
func (s *store) writeTrace(sha256 string, data []byte) (string, error) {
	name := sha256 + traceSuffix
	if s.fullWith(int64(len(data))) {
		return "", errors.New("the raw trace was not kept: the report directory reached its size limit")
	}
	if err := safefile.WriteAtomic(s.root, name, data, 0o600); err != nil {
		return "", errors.New("the raw trace could not be kept")
	}
	return name, nil
}

// removeTrace removes the raw trace of an earlier run, so that it is never taken
// for the one of the current report.
func (s *store) removeTrace(sha256 string) error {
	if err := s.root.Remove(sha256 + traceSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.New("the raw trace of the earlier run could not be removed")
	}
	return nil
}

// full reports whether the directory reached its limit.
func (s *store) full() bool { return s.fullWith(0) }

func (s *store) fullWith(more int64) bool {
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return true
	}
	var used int64
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil {
			used += info.Size()
		}
	}
	return used+more >= s.maxBytes
}

// take counts one more detonation. It returns how long to wait when the hourly
// limit is reached. The caller must hold the lock of the controller.
func (s *store) take(now time.Time, auto bool, perHour, autoPerHour int) (time.Duration, error) {
	kept := s.starts[:0:0]
	for _, previous := range s.starts {
		if now.Sub(previous.At) < hourlyWindow {
			kept = append(kept, previous)
		}
	}
	automatic := 0
	for _, previous := range kept {
		if previous.Auto {
			automatic++
		}
	}
	if len(kept) >= perHour || (auto && automatic >= autoPerHour) {
		return kept[0].At.Add(hourlyWindow).Sub(now), ErrHourlyLimit
	}
	kept = append(kept, start{At: now.UTC(), Auto: auto})
	data, err := json.Marshal(kept)
	if err == nil {
		err = safefile.WriteAtomic(s.root, startsName, data, 0o600)
	}
	if err != nil {
		return 0, fmt.Errorf("recording detonation: %w", err)
	}
	s.starts = kept
	return 0, nil
}
