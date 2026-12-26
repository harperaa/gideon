// Package analysis examines quarantined artifacts without executing them and
// without network access. It reads the quarantine, never writes to it, and
// stores one JSON report per artifact in a separate directory.
//
// The package must not depend on anything that opens a network connection, and
// in particular not on the LLM client.
package analysis

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/staticreport"
	"github.com/harperaa/gideon/v3/internal/textscan"
	log "github.com/sirupsen/logrus"
)

const (
	// ReportSchemaVersion is the version of the Report format.
	ReportSchemaVersion = 1

	reportSuffix   = ".json"
	tempPrefix     = ".tmp-"
	runningPrefix  = ".running-"
	maxReportBytes = 4 << 20

	directoryMode = 0o700
	reportMode    = 0o400
)

// Values of Report.Status.
const (
	StatusComplete = "complete"
	// StatusPartial means that a check failed or ran out of time. Errors tells
	// which one.
	StatusPartial = "partial"
)

// Report is the result of the static analysis of one artifact. All text in it
// comes from the artifact, so it is untrusted. URLs, addresses and domains are
// defanged.
type Report struct {
	SchemaVersion int       `json:"schemaVersion"`
	SHA256        string    `json:"sha256"`
	MD5           string    `json:"md5"`
	Size          int64     `json:"size"`
	MimeType      string    `json:"mimeType"`
	Truncated     bool      `json:"truncated"`
	Source        string    `json:"source,omitempty"`
	AnalyzedAt    time.Time `json:"analyzedAt"`
	Status        string    `json:"status"`
	Errors        []string  `json:"errors,omitempty"`
	// BytesAnalyzed is smaller than Size when the artifact is larger than the
	// analyzer may read.
	BytesAnalyzed int64 `json:"bytesAnalyzed"`

	FileType FileType `json:"fileType"`
	// Entropy is the Shannon entropy in bits per byte, from 0 to 8.
	Entropy float64 `json:"entropy"`
	Binary  *Binary `json:"binary,omitempty"`
	// Strings holds the first printable strings.
	Strings          []string       `json:"strings,omitempty"`
	StringsTruncated bool           `json:"stringsTruncated,omitempty"`
	IOCs             []textscan.IOC `json:"iocs,omitempty"`
	// Layers holds content that was base64 or hex encoded in the artifact.
	Layers []Layer     `json:"layers,omitempty"`
	Rules  []RuleMatch `json:"rules,omitempty"`
	// Excerpt is the start of a text artifact.
	Excerpt string `json:"excerpt,omitempty"`

	// SHA1 and SSDeep are empty when they are not known.
	SHA1   string `json:"sha1,omitempty"`
	SSDeep string `json:"ssdeep,omitempty"`
	// Static is the structured summary that events carry. Reports of earlier
	// versions have none.
	Static *staticreport.Report `json:"Static,omitempty"`
}

// FileType is what the content of an artifact looks like.
type FileType struct {
	Type        string `json:"type"`
	Description string `json:"description"`
	// Script is the language of a script.
	Script string `json:"script,omitempty"`
}

// Binary summarizes the headers of an ELF, PE or Mach-O file.
type Binary struct {
	Format    string    `json:"format"`
	Arch      string    `json:"arch"`
	Bits      int       `json:"bits"`
	Type      string    `json:"type,omitempty"`
	Entry     string    `json:"entry,omitempty"`
	Sections  []Section `json:"sections,omitempty"`
	Libraries []string  `json:"libraries,omitempty"`
	Imports   []string  `json:"imports,omitempty"`
	Notes     []string  `json:"notes,omitempty"`
}

// Section is one section of a binary.
type Section struct {
	Name    string  `json:"name"`
	Size    uint64  `json:"size"`
	Entropy float64 `json:"entropy"`
}

// Layer is content found encoded inside the artifact.
type Layer struct {
	Depth    int    `json:"depth"`
	Encoding string `json:"encoding"`
	Size     int    `json:"size"`
	SHA256   string `json:"sha256"`
	Type     string `json:"type"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// RuleMatch is a rule that matched the artifact or one of its layers.
type RuleMatch struct {
	Name        string `json:"name"`
	Source      string `json:"source"`
	Description string `json:"description,omitempty"`
	Severity    string `json:"severity,omitempty"`
	// Strings names the rule strings that matched.
	Strings []string `json:"strings,omitempty"`
	// Layer is the position in Report.Layers, from 1, of the layer that
	// matched. It is omitted when the artifact itself did.
	Layer int `json:"layer,omitempty"`
}

var sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsSHA256 reports whether name is a lowercase hex SHA-256, and so safe to use
// as a file name.
func IsSHA256(name string) bool {
	return sha256Pattern.MatchString(name)
}

// Reports is a directory of reports.
type Reports struct {
	root *os.Root
}

// OpenReports opens an existing directory of reports for reading.
func OpenReports(dir string) (*Reports, error) {
	root, err := openPrivate(filepath.Clean(dir), "report directory")
	if err != nil {
		return nil, err
	}
	return &Reports{root: root}, nil
}

// openPrivate opens dir. Only its owner may have access to it, and it must not
// be a symbolic link.
func openPrivate(dir, what string) (*os.Root, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("checking %s: %w", what, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s %s must be a directory, not a link or file", what, dir)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("%s %s has mode %04o: remove group and other access (0700)", what, dir, mode)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", what, err)
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, fmt.Errorf("%s %s was replaced while it was opened", what, dir)
	}
	return root, nil
}

// Close releases the directory.
func (r *Reports) Close() error {
	return r.root.Close()
}

// List returns the SHA-256 of every finished report.
func (r *Reports) List() ([]string, error) {
	return listJSON(r.root)
}

// listJSON returns the <sha256> part of each <sha256>.json in root.
func listJSON(root *os.Root) ([]string, error) {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("reading directory: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if name, ok := strings.CutSuffix(entry.Name(), reportSuffix); ok && IsSHA256(name) {
			names = append(names, name)
		}
	}
	return names, nil
}

// ErrSchemaVersion is returned for files written in a format this version does
// not know.
var ErrSchemaVersion = errors.New("unsupported schemaVersion")

// Read returns the report of the artifact with the given SHA-256. The error
// wraps fs.ErrNotExist when there is none.
func (r *Reports) Read(sha256 string) (*Report, error) {
	if !IsSHA256(sha256) {
		return nil, fmt.Errorf("invalid SHA-256: %w", fs.ErrNotExist)
	}
	data, _, err := readRegular(r.root, sha256+reportSuffix, maxReportBytes)
	if err != nil {
		return nil, err
	}
	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("decoding report: %w", err)
	}
	if report.SchemaVersion != ReportSchemaVersion {
		return nil, fmt.Errorf("report: %w %d", ErrSchemaVersion, report.SchemaVersion)
	}
	if report.SHA256 != sha256 {
		return nil, errors.New("report describes another artifact")
	}
	return &report, nil
}

func (r *Reports) has(sha256 string) bool {
	info, err := r.root.Lstat(sha256 + reportSuffix)
	return err == nil && info.Mode().IsRegular()
}

// write stores report under a temporary name and renames it, so that readers
// only ever see complete reports.
func (r *Reports) write(report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding report: %w", err)
	}
	temp := tempPrefix + rand.Text()
	file, err := r.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, reportMode)
	if err != nil {
		return fmt.Errorf("creating report: %w", err)
	}
	_, err = file.Write(append(data, '\n'))
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		err = r.root.Rename(temp, report.SHA256+reportSuffix)
	}
	if err != nil {
		return fmt.Errorf("writing report: %w", errors.Join(err, r.root.Remove(temp)))
	}
	return nil
}

// begin marks an analysis as running and end removes the mark. A mark that is
// still there at the next start means that the analysis ended the process.
func (r *Reports) begin(sha256 string) error {
	file, err := r.root.OpenFile(runningPrefix+sha256, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("marking analysis: %w", err)
	}
	return file.Close()
}

func (r *Reports) end(sha256 string) {
	if err := r.root.Remove(runningPrefix + sha256); err != nil {
		log.Warnf("analysis: removing mark: %s", err.Error())
	}
}

// recoverInterrupted removes what an interrupted run left. An artifact whose
// analysis did not finish gets an empty partial report, so that one file that
// makes the analyzer run out of memory cannot stop it again and again.
func (r *Reports) recoverInterrupted(now time.Time) error {
	entries, err := fs.ReadDir(r.root.FS(), ".")
	if err != nil {
		return fmt.Errorf("reading report directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		sha256, running := strings.CutPrefix(name, runningPrefix)
		if !running && !strings.HasPrefix(name, tempPrefix) {
			continue
		}
		if running && IsSHA256(sha256) && !r.has(sha256) {
			report := &Report{
				SchemaVersion: ReportSchemaVersion,
				SHA256:        sha256,
				AnalyzedAt:    now,
				Status:        StatusPartial,
				Errors:        []string{"an earlier analysis of this artifact did not finish"},
				FileType:      FileType{Type: "unknown", Description: "not analyzed"},
			}
			report.Static = newStatic(report, newCollector())
			if err := r.write(report); err != nil {
				return err
			}
		}
		if err := r.root.Remove(name); err != nil {
			return fmt.Errorf("removing interrupted report: %w", err)
		}
	}
	return nil
}

// errReplaced is returned by readRegular when another file took the name while
// it was opened. Reading it again can succeed.
var errReplaced = errors.New("replaced while it was opened")

// readRegular reads at most limit bytes of a regular file. Links and special
// files are refused. It also returns the size of the whole file.
func readRegular(root *os.Root, name string, limit int64) ([]byte, int64, error) {
	checked, err := root.Lstat(name)
	if err != nil {
		return nil, 0, err
	}
	if !checked.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", name)
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !os.SameFile(checked, opened) {
		return nil, 0, fmt.Errorf("%s: %w", name, errReplaced)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return nil, 0, err
	}
	return data, opened.Size(), nil
}
