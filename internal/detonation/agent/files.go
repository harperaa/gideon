//go:build linux

package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/safefile"
)

const (
	maxSnapshotEntries = 50_000
	// maxHashBytes and maxHashTotalBytes limit the reading of large files.
	maxHashBytes      = 64 << 20
	maxHashTotalBytes = 512 << 20
)

// stamp changes whenever a file is written. The sample cannot set the change
// time back.
type stamp struct {
	inode          uint64
	size           int64
	changed, nanos int64
}

type snapshot struct {
	files     map[string]stamp
	truncated bool
}

// takeSnapshot records the regular files below dirs. It never follows a link.
func takeSnapshot(dirs []string, skip string) snapshot {
	s := snapshot{files: make(map[string]stamp)}
	entries := 0
	for _, dir := range dirs {
		// Directories that cannot be read are left out.
		_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if path == skip {
				return fs.SkipDir
			}
			if err != nil {
				return nil
			}
			if entries++; entries > maxSnapshotEntries {
				s.truncated = true
				return fs.SkipAll
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return nil
			}
			if stat, ok := info.Sys().(*syscall.Stat_t); ok {
				// The field types differ between architectures.
				s.files[path] = stamp{inode: uint64(stat.Ino), size: stat.Size, changed: int64(stat.Ctim.Sec), nanos: int64(stat.Ctim.Nsec)}
			}
			return nil
		})
	}
	return s
}

// collect reports the files that differ between the snapshots and copies the
// small ones to the output.
func collect(output *os.Root, before, after snapshot, report *agentreport.Report) {
	report.Truncated = report.Truncated || before.truncated || after.truncated
	var changed []string
	for path, now := range after.files {
		if then, existed := before.files[path]; !existed || then != now {
			changed = append(changed, path)
		}
	}
	slices.Sort(changed)
	if len(changed) > agentreport.MaxFiles {
		changed = changed[:agentreport.MaxFiles]
		report.Truncated = true
	}

	c := &fileCollector{output: output, stored: make(map[string]bool)}
	for _, path := range changed {
		file := agentreport.File{
			Path:      agentreport.Clean(path, agentreport.MaxPathBytes),
			Operation: agentreport.OperationCreated,
			Size:      after.files[path].size,
		}
		if _, existed := before.files[path]; existed {
			file.Operation = agentreport.OperationModified
		}
		c.add(path, &file)
		report.Files = append(report.Files, file)
	}
	report.Truncated = report.Truncated || c.limited
	if c.failed {
		addError(report, "some files could not be read or copied")
	}
}

type fileCollector struct {
	output  *os.Root
	stored  map[string]bool
	copied  int64
	hashed  int64
	limited bool
	failed  bool
}

// add hashes a file and copies it when it fits in the limits.
func (c *fileCollector) add(path string, file *agentreport.File) {
	if file.Size > maxHashBytes || c.hashed+file.Size > maxHashTotalBytes {
		c.limited = true
		return
	}
	hash, data, err := readFile(path)
	if err != nil {
		c.failed = true
		return
	}
	c.hashed += file.Size
	file.SHA256 = hash
	switch size := int64(len(data)); {
	case c.stored[hash]:
		file.Collected = true
	case file.Size == 0:
	case data == nil || len(c.stored) >= agentreport.MaxDrops || c.copied+size > agentreport.MaxDropTotalBytes:
		c.limited = true
	default:
		if err := c.store(hash, data); err != nil {
			c.failed = true
			return
		}
		c.stored[hash] = true
		c.copied += size
		file.Collected = true
	}
}

func (c *fileCollector) store(hash string, data []byte) error {
	if err := c.output.Mkdir(agentreport.FilesDir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return safefile.WriteAtomic(c.output, filepath.Join(agentreport.FilesDir, hash), data, 0o644)
}

// readFile returns the hash of a file, and its content unless it is larger than
// a collected file may be.
func readFile(path string) (string, []byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", nil, err
	}
	defer root.Close()
	file, _, err := safefile.OpenRegular(root, filepath.Base(path))
	if err != nil {
		return "", nil, err
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, agentreport.MaxDropBytes+1))
	if err != nil {
		return "", nil, err
	}
	sum := sha256.New()
	rest := io.LimitReader(file, maxHashBytes)
	if _, err := io.Copy(sum, io.MultiReader(bytes.NewReader(data), rest)); err != nil {
		return "", nil, err
	}
	if len(data) > agentreport.MaxDropBytes {
		data = nil
	}
	return hex.EncodeToString(sum.Sum(nil)), data, nil
}
