package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/harperaa/gideon/v3/internal/safefile"
)

// ErrNotFound is returned for an artifact that is not in the quarantine.
var ErrNotFound = errors.New("artifact is not in the quarantine")

// Reader gives another process access to the quarantine. It never creates,
// changes or removes anything in it.
type Reader struct {
	root *os.Root
}

// OpenReader opens an existing quarantine. Like capture, it refuses a directory
// that others can access.
func OpenReader(dir string) (*Reader, error) {
	dir = filepath.Clean(dir)
	if err := safefile.CheckPrivateDir(dir); err != nil {
		return nil, fmt.Errorf("artifact quarantine: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening artifact quarantine: %w", err)
	}
	return &Reader{root: root}, nil
}

// Close releases the directory.
func (r *Reader) Close() error {
	return r.root.Close()
}

// List returns the hashes of the complete artifacts.
func (r *Reader) List() ([]string, error) {
	entries, err := fs.ReadDir(r.root.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("reading artifact quarantine: %w", err)
	}
	var hashes []string
	for _, entry := range entries {
		// The sidecar is written last.
		if hash, ok := strings.CutSuffix(entry.Name(), sidecarSuffix); ok && safefile.IsSHA256(hash) {
			hashes = append(hashes, hash)
		}
	}
	return hashes, nil
}

// Metadata returns the sidecar of an artifact.
func (r *Reader) Metadata(hash string) (Metadata, error) {
	if !safefile.IsSHA256(hash) {
		return Metadata{}, ErrNotFound
	}
	data, err := safefile.ReadRegular(r.root, hash+sidecarSuffix, maxSidecarBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return Metadata{}, ErrNotFound
	}
	if err != nil {
		return Metadata{}, fmt.Errorf("reading artifact metadata: %w", err)
	}
	var metadata Metadata
	if err := json.Unmarshal(data, &metadata); err != nil {
		return Metadata{}, errors.New("reading artifact metadata: invalid JSON")
	}
	if metadata.SchemaVersion != sidecarVersion || metadata.SHA256 != hash {
		return Metadata{}, errors.New("reading artifact metadata: unexpected content")
	}
	return metadata, nil
}

// CopyTo writes the content of an artifact to w and fails when it does not
// match its hash.
func (r *Reader) CopyTo(w io.Writer, hash string) error {
	if !safefile.IsSHA256(hash) {
		return ErrNotFound
	}
	file, _, err := safefile.OpenRegular(r.root, hash)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading artifact: %w", err)
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(io.MultiWriter(w, sum), file); err != nil {
		return fmt.Errorf("copying artifact: %w", err)
	}
	if hex.EncodeToString(sum.Sum(nil)) != hash {
		return errors.New("artifact does not match its SHA-256")
	}
	return nil
}
