package canary

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/safefile"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

const (
	registryVersion  = 1
	maxRegistryBytes = 16 << 20
	registryMode     = 0o600
	lockSuffix       = ".lock"

	// maxHits is how many hits are kept for each canary.
	maxHits = 100
	// maxMintAttempts covers a value that exists already, which in practice
	// never happens.
	maxMintAttempts = 5
)

// entry is what the registry file holds about a canary. It never has a value.
type entry struct {
	ID        string     `json:"id"`
	Type      string     `json:"type"`
	Label     string     `json:"label"`
	CreatedAt time.Time  `json:"createdAt"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	// Nonce is empty once the canary is revoked: nobody can derive the value
	// then, not even with the key.
	Nonce       string      `json:"nonce"`
	Fingerprint string      `json:"fingerprint"`
	Placements  []Placement `json:"placements"`
	HitCount    int         `json:"hitCount"`
	LastHitAt   *time.Time  `json:"lastHitAt,omitempty"`

	// The session and address of the first use since the start, and whether
	// another one used the canary too. They are not stored.
	session, sourceIP string
	reused            bool
}

// use must be called before the use is counted. It reports whether the canary
// was used from more than one session or address. No session outlives a restart,
// so a canary that was used before the start counts as used by another one.
func (e *entry) use(session, sourceIP string) (reused bool) {
	if e.HitCount == 0 {
		e.session, e.sourceIP = session, sourceIP
	} else if e.session != session || e.sourceIP != sourceIP {
		e.reused = true
	}
	return e.reused
}

type registryFile struct {
	Version  int      `json:"version"`
	Canaries []*entry `json:"canaries"`
	// Bait has the uses of the secrets in bait files and of prompts, by ID.
	Bait map[string]*baitHits `json:"bait,omitempty"`
}

// Hit is the event of one use of a canary.
type Hit struct {
	DateTime    string
	Msg         string
	Status      string
	ID          string
	Protocol    string
	SourceIp    string
	SourcePort  string
	RemoteAddr  string
	Description string
	Severity    string
	Stage       string
	Canary      tracer.Canary
}

// Registry holds the canaries. It is safe for concurrent use, and one process
// at a time can open it.
type Registry struct {
	key  Key
	root *os.Root
	name string
	lock *os.File

	mu            sync.RWMutex
	closed        bool
	changed       bool // hits were counted since the last save
	order         []*entry
	byID          map[string]*entry
	byFingerprint map[string]*entry
	hits          map[string][]Hit
	onChange      func()
	baseURL       string
	openedAt      time.Time
	drops         dropCounts
	// hitLog is nil unless KeepHits was called.
	hitLog *hitLog
	// index is nil until the first search after a change.
	index *index

	// prompts is set by EnablePrompts.
	prompts bool

	// The secrets of bait files and the tokens of prompts are in byID and
	// byFingerprint too, but not in order, which has what was minted.
	baitOrder   []*entry
	baitValues  map[string]string
	baitHits    map[string]*baitHits
	baitWarning atomic.Int64
}

// Open reads the registry, or creates an empty one. It refuses links, files and
// directories that others can access, and a registry made with another key.
func Open(path string, key Key) (*Registry, error) {
	if len(key.secret) < MinKeyBytes {
		return nil, errors.New("the canary registry needs a key")
	}
	dir, name := filepath.Split(filepath.Clean(path))
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("canary registry: %w", err)
	}
	if err := safefile.CheckPrivateDir(dir); err != nil {
		return nil, fmt.Errorf("canary registry: directory %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("canary registry: %w", err)
	}
	r := &Registry{
		key:           key,
		root:          root,
		name:          name,
		openedAt:      now(),
		byID:          make(map[string]*entry),
		byFingerprint: make(map[string]*entry),
		hits:          make(map[string][]Hit),
		baitValues:    make(map[string]string),
		baitHits:      make(map[string]*baitHits),
	}
	if err := r.open(); err != nil {
		return nil, errors.Join(fmt.Errorf("canary registry: %w", err), r.release())
	}
	return r, nil
}

func (r *Registry) open() error {
	lock, err := r.root.OpenFile(r.name+lockSuffix, os.O_RDWR|os.O_CREATE, registryMode)
	if err != nil {
		return err
	}
	r.lock = lock
	if err := lockFile(lock); err != nil {
		return err
	}

	info, err := r.root.Lstat(r.name)
	if errors.Is(err, fs.ErrNotExist) {
		return r.save()
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return safefile.ErrNotRegular
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("the file has mode %04o: remove group and other access (0600)", mode)
	}
	data, err := safefile.ReadRegular(r.root, r.name, maxRegistryBytes)
	if err != nil {
		return err
	}
	return r.load(data)
}

func (r *Registry) load(data []byte) error {
	var file registryFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return fmt.Errorf("the file is damaged: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the file is damaged: it has more than one document")
	}
	if file.Version != registryVersion {
		return fmt.Errorf("version %d is not supported", file.Version)
	}
	for _, e := range file.Canaries {
		if err := r.check(e); err != nil {
			return err
		}
		r.add(e)
	}
	for id, hits := range file.Bait {
		if err := checkBaitHits(id, hits); err != nil {
			return err
		}
		r.baitHits[id] = hits
	}
	return nil
}

// check refuses an entry that could not be recognized or shown correctly.
func (r *Registry) check(e *entry) error {
	if e == nil {
		return errors.New("the file is damaged: it has an empty entry")
	}
	request, err := Request{Type: e.Type, Label: e.Label, Placements: e.Placements}.normalize()
	if err != nil {
		return fmt.Errorf("the file is damaged: canary %q: %w", e.ID, err)
	}
	e.Placements = request.Placements
	if e.ID == "" || slug(e.ID) != e.ID || !safefile.IsSHA256(e.Fingerprint) || e.HitCount < 0 || (e.RevokedAt == nil) == (e.Nonce == "") {
		return fmt.Errorf("the file is damaged: canary %q is not valid", e.ID)
	}
	if r.byID[e.ID] != nil || r.byFingerprint[e.Fingerprint] != nil {
		return fmt.Errorf("the file is damaged: canary %q is there twice", e.ID)
	}
	if e.RevokedAt != nil {
		return nil
	}
	derived := r.key.fingerprint(r.key.value(e.ID, e.Type, e.Nonce))
	if !hmac.Equal([]byte(derived), []byte(e.Fingerprint)) {
		return fmt.Errorf("canary %q does not match: the registry was made with another %s", e.ID, KeyEnv)
	}
	if e.Type == TypeCredential {
		if _, err := r.key.username(e.ID, e.Nonce); err != nil {
			return fmt.Errorf("canary %q: %w", e.ID, err)
		}
	}
	return nil
}

func (r *Registry) add(e *entry) {
	r.order = append(r.order, e)
	r.byID[e.ID] = e
	r.byFingerprint[e.Fingerprint] = e
	r.index = nil
}

// save must be called with mu held, except while the registry opens.
func (r *Registry) save() error {
	file := registryFile{Version: registryVersion, Canaries: r.order, Bait: r.baitHits}
	if file.Canaries == nil {
		file.Canaries = []*entry{}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err := safefile.WriteAtomic(r.root, r.name, append(data, '\n'), registryMode); err != nil {
		return fmt.Errorf("saving the canary registry: %w", err)
	}
	r.changed = false
	return nil
}

// OnChange sets a function that runs after a canary was minted or revoked. It
// must be called before the registry is shared.
func (r *Registry) OnChange(f func()) { r.onChange = f }

// SetBaseURL sets the start of the complete URL that Mint returns for a url
// canary. It must be called before the registry is shared.
func (r *Registry) SetBaseURL(base string) { r.baseURL = base }

func (r *Registry) notify() {
	if r.onChange != nil {
		r.onChange()
	}
}

// Mint adds a canary and returns its value. No other method does.
func (r *Registry) Mint(request Request) (Minted, error) {
	request, err := request.normalize()
	if err != nil {
		return Minted{}, err
	}
	minted, err := r.mint(request)
	if err == nil {
		r.notify()
	}
	return minted, err
}

func (r *Registry) mint(request Request) (Minted, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return Minted{}, ErrClosed
	}
	id := newID(request.Label)
	if r.byID[id] != nil || slices.ContainsFunc(r.order, func(e *entry) bool { return e.Label == request.Label }) {
		return Minted{}, ErrDuplicate
	}
	if id == statsID {
		return Minted{}, fmt.Errorf("%w: the ID %q is reserved, choose another label", ErrInvalid, id)
	}
	if len(r.order) >= maxCanaries {
		return Minted{}, ErrFull
	}

	e := &entry{ID: id, Type: request.Type, Label: request.Label, CreatedAt: now(), Placements: request.Placements}
	var value string
	for range maxMintAttempts {
		var err error
		if e.Nonce, err = r.key.newNonce(id, request.Username); err != nil {
			return Minted{}, err
		}
		value = r.key.value(id, e.Type, e.Nonce)
		if fingerprint := r.key.fingerprint(value); r.byFingerprint[fingerprint] == nil {
			e.Fingerprint = fingerprint
			break
		}
	}
	if e.Fingerprint == "" {
		return Minted{}, errors.New("no unused canary value found")
	}

	minted := Minted{Metadata: e.metadata()}
	if e.Type == TypeCredential {
		username, err := r.key.username(id, e.Nonce)
		if err != nil {
			return Minted{}, err
		}
		minted.Username, minted.Password = username, value
	} else {
		minted.Value = value
		if e.Type == TypeURL && r.baseURL != "" {
			minted.URL = r.baseURL + value
		}
	}

	r.add(e)
	if err := r.save(); err != nil {
		r.order = r.order[:len(r.order)-1]
		delete(r.byID, e.ID)
		delete(r.byFingerprint, e.Fingerprint)
		r.index = nil
		return Minted{}, err
	}
	return minted, nil
}

// Ensure mints the canaries of the configuration that do not exist yet. Their
// values are not returned: they show up only in bait. A revoked canary stays
// revoked.
func (r *Registry) Ensure(requests []Request) error {
	for _, request := range requests {
		_, err := r.Mint(request)
		if err != nil && !errors.Is(err, ErrDuplicate) {
			return fmt.Errorf("canary %q: %w", request.Label, err)
		}
		if err == nil {
			continue
		}
		existing, err := r.Get(slug(request.Label))
		if err == nil && existing.Type != request.Type {
			return fmt.Errorf("canary %q: the registry has it with the type %s: choose another label", request.Label, existing.Type)
		}
	}
	return nil
}

// Revoke wipes what is needed to derive the value. A later use is still
// recognized. Revoking a canary again changes nothing.
func (r *Registry) Revoke(id string) error {
	changed, err := r.revoke(id)
	if changed {
		r.notify()
	}
	return err
}

func (r *Registry) revoke(id string) (changed bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false, ErrClosed
	}
	e := r.byID[id]
	if e == nil {
		return false, ErrNotFound
	}
	switch e.Type {
	case TypeBait:
		return false, ErrBait
	case tracer.CanaryTypePromptBait:
		return false, ErrPrompt
	}
	if e.RevokedAt != nil {
		return false, nil
	}
	revokedAt, nonce := now(), e.Nonce
	e.RevokedAt, e.Nonce = &revokedAt, ""
	if err := r.save(); err != nil {
		e.RevokedAt, e.Nonce = nil, nonce
		return false, err
	}
	r.index = nil
	return true, nil
}

// List returns all minted canaries, the oldest first.
func (r *Registry) List() []Metadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]Metadata, 0, len(r.order))
	for _, e := range r.order {
		list = append(list, e.metadata())
	}
	return list
}

// Get returns one canary.
func (r *Registry) Get(id string) (Metadata, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.byID[id]
	if e == nil {
		return Metadata{}, ErrNotFound
	}
	return e.metadata(), nil
}

// Hits returns the most recent uses of a canary, the newest first.
func (r *Registry) Hits(id string, limit int) ([]Hit, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.byID[id] == nil {
		return nil, ErrNotFound
	}
	hits := r.hits[id]
	hits = slices.Clone(hits[max(0, len(hits)-limit):])
	slices.Reverse(hits)
	if hits == nil {
		hits = []Hit{}
	}
	return hits, nil
}

// lookup recognizes a value.
func (r *Registry) lookup(value string) (Metadata, bool) {
	fingerprint := r.key.fingerprint(value)
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.byFingerprint[fingerprint]
	if e == nil {
		return Metadata{}, false
	}
	return e.metadata(), true
}

// searchIndex returns the index of everything that is recognized now.
func (r *Registry) searchIndex() *index {
	r.mu.RLock()
	current := r.index
	r.mu.RUnlock()
	if current != nil {
		return current
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.index == nil {
		r.index = newIndex(r.key.fingerprint)
		for _, e := range r.order {
			if e.RevokedAt != nil {
				r.index.revoked[e.Fingerprint] = e.ID
			} else {
				r.index.add(e.ID, r.key.value(e.ID, e.Type, e.Nonce))
			}
		}
		for id, value := range r.baitValues {
			r.index.add(id, value)
		}
	}
	return r.index
}

// search recognizes the canaries anywhere in a text. Each is returned once.
func (r *Registry) search(text string) []Metadata {
	spans := r.searchIndex().find(text)
	if len(spans) == 0 {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	seen := make(map[string]bool)
	var found []Metadata
	for _, s := range spans {
		if e := r.byID[s.id]; e != nil && !seen[s.id] {
			seen[s.id] = true
			found = append(found, e.metadata())
		}
	}
	return found
}

// record counts a use, and completes the hit with the canary and the severity.
// It keeps the action that is in the hit.
func (r *Registry) record(id, where, session string, hit Hit, at time.Time) Hit {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byID[id]
	hit.Severity = EventSeverity
	// Everyone who sees a prompt gets the same token, so two clients that send it
	// have nothing to do with each other.
	if e.use(session, hit.SourceIp) && e.Type != tracer.CanaryTypePromptBait {
		hit.Severity = EventSeverityReused
	}
	at = at.UTC().Truncate(time.Second)
	e.HitCount++
	e.LastHitAt = &at
	if isDerived(e.Type) {
		r.baitHits[id] = &baitHits{HitCount: e.HitCount, LastHitAt: at}
	}
	r.changed = true

	placed := make([]tracer.CanaryPlacement, 0, len(e.Placements))
	for _, p := range e.Placements {
		placed = append(placed, tracer.CanaryPlacement(p))
	}
	hit.DateTime = at.Format(time.RFC3339)
	hit.Canary = tracer.Canary{
		CanaryID: e.ID,
		Type:     e.Type,
		Label:    e.Label,
		PlacedIn: placed,
		Where:    where,
		Action:   hit.Canary.Action,
		FirstHit: e.HitCount == 1,
		HitCount: e.HitCount,
		Revoked:  e.RevokedAt != nil,
	}
	r.remember(hit)
	return hit
}

// remember must be called with mu held.
func (r *Registry) remember(hit Hit) {
	id := hit.Canary.CanaryID
	hits := append(r.hits[id], hit)
	if len(hits) > maxHits {
		hits = slices.Delete(hits, 0, len(hits)-maxHits)
	}
	r.hits[id] = hits
}

// flush saves the hits counted since the last save.
func (r *Registry) flush() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.changed {
		return nil
	}
	return r.save()
}

// Close saves the counted hits and lets another process open the registry.
func (r *Registry) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	var err error
	if r.changed {
		err = r.save()
	}
	if r.hitLog != nil {
		err = errors.Join(err, r.hitLog.close())
	}
	r.closed = true
	return errors.Join(err, r.release())
}

func (r *Registry) release() error {
	err := r.root.Close()
	if r.lock != nil {
		err = errors.Join(err, r.lock.Close())
	}
	return err
}

// ResolveCanary implements bait.CanaryResolver. A canary that is unknown or
// revoked has no value, and bait uses a placeholder.
func (r *Registry) ResolveCanary(id string, field bait.CanaryField) (string, bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.byID[id]
	if e == nil || e.RevokedAt != nil || isDerived(e.Type) {
		return "", false, nil
	}
	switch {
	case field == bait.CanaryUser && e.Type == TypeCredential:
		username, err := r.key.username(e.ID, e.Nonce)
		return username, err == nil, err
	case field == bait.CanaryToken, field == bait.CanaryPassword && e.Type == TypeCredential, field == bait.CanaryURL && e.Type == TypeURL:
		return r.key.value(e.ID, e.Type, e.Nonce), true, nil
	}
	return "", false, nil
}

// CanaryShape implements bait.CanaryShaper.
func (r *Registry) CanaryShape(id string) bait.Shape {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e := r.byID[id]
	if e == nil || isDerived(e.Type) {
		return ""
	}
	return shapeOf(e.ID, e.Type)
}

func (e *entry) metadata() Metadata {
	return Metadata{
		ID:         e.ID,
		Type:       e.Type,
		Label:      e.Label,
		CreatedAt:  e.CreatedAt,
		RevokedAt:  e.RevokedAt,
		Placements: slices.Clone(e.Placements),
		HitCount:   e.HitCount,
		LastHitAt:  e.LastHitAt,
	}
}

func now() time.Time { return time.Now().UTC().Truncate(time.Second) }

// PathCheck returns an error when a registry must not be at path, because it is
// in one of the directories, or because it exists with a mode that lets others
// read it.
func PathCheck(path string, directories ...string) error {
	if strings.TrimSpace(path) == "" || strings.HasSuffix(path, string(filepath.Separator)) {
		return errors.New("must be the path of a file")
	}
	for _, dir := range directories {
		if dir == "" {
			continue
		}
		inside, err := safefile.Inside(dir, path)
		if err != nil {
			return errors.New("cannot be checked")
		}
		if inside {
			return fmt.Errorf("must not be inside %s", dir)
		}
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return errors.New("cannot be checked")
	case !info.Mode().IsRegular():
		return errors.New("must be a regular file, not a link or directory")
	case info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("has mode %04o: remove group and other access (0600)", info.Mode().Perm())
	}
	err = safefile.CheckPrivateDir(filepath.Dir(filepath.Clean(path)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("directory %w", err)
	}
	return nil
}
