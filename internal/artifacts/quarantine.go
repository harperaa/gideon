package artifacts

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	log "github.com/sirupsen/logrus"
)

const (
	directoryMode = 0o700
	fileMode      = 0o400

	sidecarSuffix  = ".json"
	sidecarVersion = 1
	tempPrefix     = ".tmp-"

	// maxObservations bounds the sidecar of a payload that is sent again and
	// again. The first observation is always kept.
	maxObservations = 10
	maxSidecarBytes = 4 << 20
	maxLabelBytes   = 255

	// blockSize is the unit in which files count towards the total, so that
	// many tiny artifacts cannot use far more disk space than the limit.
	blockSize = 4096
	// rescanInterval limits how often the space in use is measured again. The
	// operator may have made room, and the detonation controller may have added
	// files.
	rescanInterval = time.Minute
	// staleTempAge is the age at which a temporary file counts as left behind.
	// A younger one can belong to another process that shares the quarantine.
	staleTempAge = time.Minute
)

var (
	errQuarantineFull = errors.New("artifact quarantine is full")
	errUnsafeEntry    = errors.New("quarantine entry is not a regular file")
)

type outcome int

const (
	outcomeNotStored outcome = iota
	outcomeStored
	outcomeDuplicate
)

// Metadata is the JSON sidecar of a stored artifact.
type Metadata struct {
	SchemaVersion int       `json:"schemaVersion"`
	SHA256        string    `json:"sha256"`
	MD5           string    `json:"md5"`
	SSDeep        string    `json:"ssdeep,omitempty"`
	Size          int64     `json:"size"`
	MimeType      string    `json:"mimeType"`
	Truncated     bool      `json:"truncated"`
	FirstSeen     time.Time `json:"firstSeen"`
	LastSeen      time.Time `json:"lastSeen"`
	TimesSeen     int64     `json:"timesSeen"`
	// Observations holds the first capture and the most recent ones.
	Observations []Observation `json:"observations"`
}

// Observation is one capture of an artifact. The Untrusted fields repeat what
// the client claimed.
type Observation struct {
	Time                 time.Time `json:"time"`
	Source               string    `json:"source"`
	Protocol             string    `json:"protocol"`
	Service              string    `json:"service,omitempty"`
	ServiceAddress       string    `json:"serviceAddress,omitempty"`
	SessionID            string    `json:"sessionId"`
	SourceIP             string    `json:"sourceIp"`
	UntrustedName        string    `json:"untrustedName,omitempty"`
	UntrustedContentType string    `json:"untrustedContentType,omitempty"`
	URLs                 []string  `json:"urls,omitempty"`
}

// quarantine is a flat directory of <sha256> files and <sha256>.json sidecars.
// Only the capture worker uses it, so it needs no lock.
type quarantine struct {
	root     *os.Root
	maxTotal int64
	used     int64
	scanned  time.Time
	now      func() time.Time
}

// openQuarantine creates or opens dir. An existing directory must be a real
// directory that only its owner can access.
func openQuarantine(dir string, maxTotal int64) (*quarantine, error) {
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, directoryMode); err != nil {
		return nil, fmt.Errorf("creating artifact quarantine: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("checking artifact quarantine: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("artifact quarantine %s must be a directory, not a link or file", dir)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return nil, fmt.Errorf("artifact quarantine %s has mode %04o: remove group and other access (0700)", dir, mode)
	}

	// Every later operation goes through os.Root, which cannot leave dir.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening artifact quarantine: %w", err)
	}
	q := &quarantine{root: root, maxTotal: maxTotal, now: time.Now}
	if err := q.prepare(info); err != nil {
		root.Close()
		return nil, err
	}
	return q, nil
}

func (q *quarantine) prepare(checked fs.FileInfo) error {
	opened, err := q.root.Stat(".")
	if err != nil {
		return fmt.Errorf("checking artifact quarantine: %w", err)
	}
	if !os.SameFile(checked, opened) {
		return errors.New("artifact quarantine was replaced while it was opened")
	}
	entries, err := fs.ReadDir(q.root.FS(), ".")
	if err != nil {
		return fmt.Errorf("reading artifact quarantine: %w", err)
	}
	// Temporary files are left behind only when a write was interrupted.
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), tempPrefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil || q.now().Sub(info.ModTime()) < staleTempAge {
			continue
		}
		if err := q.root.Remove(entry.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("removing interrupted artifact write: %w", err)
		}
	}
	return q.scan()
}

func (q *quarantine) close() {
	q.root.Close()
}

// scan measures the space in use.
func (q *quarantine) scan() error {
	entries, err := fs.ReadDir(q.root.FS(), ".")
	if err != nil {
		return fmt.Errorf("reading artifact quarantine: %w", err)
	}
	var used int64
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue // removed since the directory was read
		}
		used += diskSize(info.Size())
	}
	q.used = used
	q.scanned = q.now()
	return nil
}

func diskSize(size int64) int64 {
	return (size + blockSize - 1) / blockSize * blockSize
}

// reserve reports whether size more bytes fit. At most once per rescanInterval,
// it measures the space in use again, because others can add or remove files.
func (q *quarantine) reserve(size int64) bool {
	if q.now().Sub(q.scanned) >= rescanInterval {
		if err := q.scan(); err != nil {
			log.Warnf("artifact quarantine: %s", err.Error()) // the last count stays in use
		}
	}
	return q.used+size <= q.maxTotal
}

// put stores the sample unless the same content is already there, and updates
// its sidecar. The outcome says whether the content is in the quarantine, also
// when an error is returned for the sidecar.
func (q *quarantine) put(d digest, sample Sample) (outcome, error) {
	name := d.SHA256
	exists, _, err := q.lookup(name)
	if err != nil {
		return outcomeNotStored, err
	}
	result := outcomeStored
	if exists {
		result = outcomeDuplicate
	}
	failed := outcomeNotStored
	if exists {
		failed = outcomeDuplicate
	}

	sidecar := name + sidecarSuffix
	metadata, oldSize, err := q.readSidecar(sidecar)
	if err != nil {
		return failed, err
	}
	metadata.add(d, sample, q.now().UTC())
	encoded, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return failed, fmt.Errorf("encoding artifact metadata: %w", err)
	}
	encoded = append(encoded, '\n')

	grow := diskSize(int64(len(encoded))) - diskSize(oldSize)
	if !exists {
		grow += diskSize(d.Size)
	}
	if grow > 0 && !q.reserve(grow) {
		if exists {
			// The content is safe; only this observation is not recorded.
			return outcomeDuplicate, nil
		}
		return outcomeNotStored, errQuarantineFull
	}

	if !exists {
		if err := q.write(name, sample.Data); err != nil {
			return outcomeNotStored, err
		}
		q.used += diskSize(d.Size)
	}
	if err := q.write(sidecar, encoded); err != nil {
		return result, err
	}
	q.used += diskSize(int64(len(encoded))) - diskSize(oldSize)
	return result, nil
}

// lookup reports whether name exists. Anything but a regular file is refused,
// so a planted link is never read, replaced or trusted.
func (q *quarantine) lookup(name string) (exists bool, size int64, err error) {
	info, err := q.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, fmt.Errorf("checking artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, 0, errUnsafeEntry
	}
	return true, info.Size(), nil
}

// readSidecar returns empty metadata when there is no readable sidecar yet.
func (q *quarantine) readSidecar(name string) (Metadata, int64, error) {
	exists, size, err := q.lookup(name)
	if err != nil || !exists {
		return Metadata{}, 0, err
	}
	file, err := q.root.Open(name)
	if err != nil {
		return Metadata{}, 0, fmt.Errorf("reading artifact metadata: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxSidecarBytes))
	if err != nil {
		return Metadata{}, 0, fmt.Errorf("reading artifact metadata: %w", err)
	}
	var metadata Metadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return Metadata{}, size, nil // damaged: start again
	}
	return metadata, size, nil
}

// write creates a read-only file under a temporary name and renames it, so that
// readers only ever see complete files.
func (q *quarantine) write(name string, data []byte) error {
	temp := tempPrefix + rand.Text()
	file, err := q.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("creating artifact file: %w", err)
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		err = q.root.Rename(temp, name)
	}
	if err != nil {
		return fmt.Errorf("writing artifact file: %w", errors.Join(err, q.root.Remove(temp)))
	}
	return nil
}

// add records one more capture of the artifact.
func (m *Metadata) add(d digest, sample Sample, now time.Time) {
	if m.TimesSeen == 0 {
		m.FirstSeen = now
		m.Truncated = sample.Truncated
	}
	m.SchemaVersion = sidecarVersion
	m.SHA256, m.MD5, m.SSDeep = d.SHA256, d.MD5, d.SSDeep
	m.Size, m.MimeType = d.Size, d.MimeType
	// The same bytes captured in full once are a complete file.
	m.Truncated = m.Truncated && sample.Truncated
	m.LastSeen = now
	m.TimesSeen++

	if len(m.Observations) >= maxObservations {
		m.Observations = append(m.Observations[:1:1], m.Observations[len(m.Observations)-maxObservations+2:]...)
	}
	m.Observations = append(m.Observations, Observation{
		Time:                 now,
		Source:               sample.Source,
		Protocol:             sample.Protocol,
		Service:              sample.Service,
		ServiceAddress:       sample.ServiceAddress,
		SessionID:            sample.SessionID,
		SourceIP:             sample.SourceIP,
		UntrustedName:        sanitizeLabel(sample.Name),
		UntrustedContentType: sanitizeLabel(sample.ContentType),
		URLs:                 sample.URLs,
	})
}

// sanitizeLabel makes text from a client safe to display: control, formatting
// and invalid characters become U+FFFD, and the length is capped.
func sanitizeLabel(label string) string {
	var out strings.Builder
	for _, r := range label {
		if !unicode.IsPrint(r) {
			r = utf8.RuneError
		}
		if out.Len()+utf8.RuneLen(r) > maxLabelBytes {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}
