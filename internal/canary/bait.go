package canary

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	log "github.com/sirupsen/logrus"
)

const (
	// maxBait bounds the secrets of bait files that are recognized.
	maxBait = 2000
	// baitPrefix starts the ID of every secret of a bait file.
	baitPrefix = "bait-"
	// baitService is the service in their placements. The location is the
	// template.
	baitService = "bait"
	// maxBaitSlug is how much of a label goes into the ID.
	maxBaitSlug = 24
)

// The registry gives the bait engine its secrets.
var _ bait.SecretSource = (*Registry)(nil)

// baitHits is what the registry file keeps about a used secret of a bait file.
// The secret itself is derived again at every start.
type baitHits struct {
	HitCount  int       `json:"hitCount"`
	LastHitAt time.Time `json:"lastHitAt"`
}

func checkBaitHits(id string, hits *baitHits) error {
	if !strings.HasPrefix(id, baitPrefix) || slug(id) != id || hits == nil || hits.HitCount < 1 {
		return fmt.Errorf("the file is damaged: the uses of %q are not valid", id)
	}
	return nil
}

// ErrBait is returned for what is not possible with the secret of a bait file.
var ErrBait = errors.New("the secret of a bait file cannot be revoked: change its label in the template")

// SecretSeed implements bait.SecretSource. The same key, function and label
// always give the same seed.
func (r *Registry) SecretSeed(function, label string) [sha256.Size]byte {
	return [sha256.Size]byte(r.key.mac("bait-secret", function, label))
}

// baitID names a secret. It ends in a keyed hash, because different labels can
// give the same slug.
func (k Key) baitID(function, label string) string {
	name := slug(label)
	name = strings.Trim(name[:min(len(name), maxBaitSlug)], "-")
	parts := []string{strings.ToLower(strings.TrimPrefix(function, "fake")), name, hex.EncodeToString(k.mac("bait-id", function, label)[:5])}
	parts = slices.DeleteFunc(parts, func(part string) bool { return part == "" })
	return baitPrefix + strings.Join(parts, "-")
}

// AddSecret implements bait.SecretSource. It makes the later use of a secret
// recognizable. Adding a secret again only adds the template to its placements.
func (r *Registry) AddSecret(function, label, value, template string) {
	// Not logged with mu held: log entries are searched for canaries too.
	if !r.addSecret(function, label, strings.TrimSpace(value), template) && due(&r.baitWarning) {
		log.Warnf("The bait templates have more than %d secrets: the use of the others is not recognized", maxBait)
	}
}

func (r *Registry) addSecret(function, label, value, template string) bool {
	id := r.key.baitID(function, label)
	placement := Placement{Service: baitService, Location: template}

	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byID[id]
	if e == nil {
		if len(r.baitOrder) >= maxBait {
			return false
		}
		e = &entry{ID: id, Type: TypeBait, Label: strings.TrimSpace(function + " " + label), CreatedAt: now()}
		if used := r.baitHits[id]; used != nil {
			last := used.LastHitAt
			e.HitCount, e.LastHitAt = used.HitCount, &last
		}
		r.baitOrder = append(r.baitOrder, e)
		r.byID[id] = e
	}
	if !slices.Contains(e.Placements, placement) && len(e.Placements) < maxPlacements {
		e.Placements = append(e.Placements, placement)
	}
	if r.baitValues[id] == value {
		return true
	}
	// The value differs when it has the domain of the organization in it, and
	// that changed.
	delete(r.byFingerprint, e.Fingerprint)
	e.Fingerprint = r.key.fingerprint(value)
	r.byFingerprint[e.Fingerprint] = e
	r.baitValues[id] = value
	r.index = nil
	return true
}

// ListBait returns the secrets of the bait files that were rendered.
func (r *Registry) ListBait() []Metadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]Metadata, 0, len(r.baitOrder))
	for _, e := range r.baitOrder {
		list = append(list, e.metadata())
	}
	return list
}
