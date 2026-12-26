package canary

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/safefile"
	log "github.com/sirupsen/logrus"
)

const (
	// hitLogSuffix follows the name of the registry file.
	hitLogSuffix = ".hits.ndjson"
	// rotatedSuffix follows the name of the hit log for the one before it.
	rotatedSuffix = ".1"
	// maxHitLine is far more than the longest hit needs.
	maxHitLine = 1 << 20
)

// hitLog appends every hit to a file next to the registry, one JSON document
// per line. A hit names the canary and never has its value. When the file is
// full it replaces the rotated one, so there are at most two.
type hitLog struct {
	root     *os.Root
	name     string
	maxBytes int64

	mu     sync.Mutex
	closed bool
	// file is nil after a failed rotation. The next hit opens it again.
	file *os.File
	size int64
	// torn is set when the last line is not complete.
	torn bool
	// dirty is set when hits were written since the last sync.
	dirty bool
}

func checkHitLogMode(info fs.FileInfo) error {
	if !info.Mode().IsRegular() {
		return safefile.ErrNotRegular
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("the file has mode %04o: remove group and other access (0600)", mode)
	}
	return nil
}

// open must be called with mu held, or before the log is shared.
func (l *hitLog) open() error {
	info, err := l.root.Lstat(l.name)
	if err == nil {
		err = checkHitLogMode(info)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return err
	}
	file, err := l.root.OpenFile(l.name, os.O_RDWR|os.O_APPEND|os.O_CREATE, registryMode)
	if err != nil {
		return err
	}
	if info, err = file.Stat(); err != nil {
		return errors.Join(err, file.Close())
	}
	l.torn = false
	if info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := file.ReadAt(last, info.Size()-1); err != nil {
			return errors.Join(err, file.Close())
		}
		l.torn = last[0] != '\n'
	}
	l.file, l.size = file, info.Size()
	return nil
}

func (l *hitLog) append(hit Hit) error {
	line, err := json.Marshal(hit)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	if l.file == nil {
		if err := l.open(); err != nil {
			return err
		}
	}
	if l.size > 0 && l.size+int64(len(line)) > l.maxBytes {
		if err := l.rotate(); err != nil {
			return err
		}
	}
	if l.torn {
		line = append([]byte{'\n'}, line...)
	}
	n, err := l.file.Write(line)
	l.size += int64(n)
	l.dirty = l.dirty || n > 0
	if err == nil {
		l.torn = false
	} else if n > 0 {
		l.torn = true
	}
	return err
}

func (l *hitLog) rotate() error {
	err := errors.Join(l.file.Sync(), l.file.Close())
	l.file, l.dirty = nil, false
	if err != nil {
		return err
	}
	if err := l.root.Rename(l.name, l.name+rotatedSuffix); err != nil {
		return err
	}
	return l.open()
}

// sync makes the hits written so far survive a crash of the machine.
func (l *hitLog) sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil || !l.dirty {
		return nil
	}
	l.dirty = false
	return l.file.Sync()
}

func (l *hitLog) close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.file == nil {
		return nil
	}
	err := errors.Join(l.file.Sync(), l.file.Close())
	l.file = nil
	return err
}

// read passes the hits in a file to each, the oldest first. It skips lines that
// are damaged, such as the last one after a crash, and returns their number.
func (l *hitLog) read(name string, each func(hit Hit, at time.Time)) (damaged int, err error) {
	file, info, err := safefile.OpenRegular(l.root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer file.Close()
	if err := checkHitLogMode(info); err != nil {
		return 0, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, maxHitLine)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var hit Hit
		err := json.Unmarshal(line, &hit)
		at, timeErr := time.Parse(time.RFC3339, hit.DateTime)
		if err != nil || timeErr != nil || hit.Canary.CanaryID == "" || hit.Canary.HitCount < 1 {
			damaged++
			continue
		}
		each(hit, at)
	}
	if errors.Is(scanner.Err(), bufio.ErrTooLong) {
		return damaged + 1, nil
	}
	return damaged, scanner.Err()
}

// KeepHits loads the hits from before the start, and from now on writes every
// hit to a file of at most maxBytes. It must be called before the registry is
// shared.
func (r *Registry) KeepHits(maxBytes int64) error {
	if maxBytes <= 0 {
		return errors.New("the size of the canary hit log must be greater than zero")
	}
	l := &hitLog{root: r.root, name: r.name + hitLogSuffix, maxBytes: maxBytes}
	damaged := 0
	for _, name := range []string{l.name + rotatedSuffix, l.name} {
		n, err := l.read(name, r.restore)
		if err != nil {
			return fmt.Errorf("canary hit log %s: %w", name, err)
		}
		damaged += n
	}
	if err := l.open(); err != nil {
		return fmt.Errorf("canary hit log %s: %w", l.name, err)
	}
	r.hitLog = l
	if damaged > 0 {
		log.Warnf("The canary hit log has %d damaged lines, which are skipped", damaged)
	}
	return nil
}

// restore takes over a hit from before the start. The registry has its own
// count, but it is saved later than the hit.
func (r *Registry) restore(hit Hit, at time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, count := hit.Canary.CanaryID, hit.Canary.HitCount
	e := r.byID[id]
	if isDerived(hit.Canary.Type) {
		// The secret itself is added later, when the bait files are rendered or
		// the services start.
		if !isDerivedID(id) || !strings.HasPrefix(id, slug(hit.Canary.Type)+"-") || e != nil && e.Type != hit.Canary.Type {
			return
		}
		used := r.baitHits[id]
		if used == nil {
			used = &baitHits{}
			r.baitHits[id] = used
		}
		if count > used.HitCount {
			used.HitCount, r.changed = count, true
		}
		if at.After(used.LastHitAt) {
			used.LastHitAt, r.changed = at, true
		}
	} else if e == nil || e.Type != hit.Canary.Type || at.Before(e.CreatedAt) {
		return // of a canary in a registry that was deleted
	}
	if e != nil {
		if count > e.HitCount {
			e.HitCount, r.changed = count, true
		}
		if e.LastHitAt == nil || at.After(*e.LastHitAt) {
			e.LastHitAt, r.changed = &at, true
		}
	}
	r.remember(hit)
}

// keep writes a hit to the hit log, if there is one.
func (r *Registry) keep(hit Hit) error {
	if r.hitLog == nil {
		return nil
	}
	return r.hitLog.append(hit)
}

func (r *Registry) syncHits() error {
	if r.hitLog == nil {
		return nil
	}
	return r.hitLog.sync()
}
