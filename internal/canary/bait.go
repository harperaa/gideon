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
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
)

const (
	// maxBait bounds the secrets of bait files that are recognized, together
	// with the prompts.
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
	if !isDerivedID(id) || hits == nil || hits.HitCount < 1 {
		return fmt.Errorf("the file is damaged: the uses of %q are not valid", id)
	}
	return nil
}

// isDerived reports whether canaries of a type come from the key and their place
// alone. They are not minted, and not in the registry file until they are used.
func isDerived(canaryType string) bool {
	return canaryType == TypeBait || canaryType == tracer.CanaryTypePromptBait
}

func isDerivedID(id string) bool {
	return (strings.HasPrefix(id, baitPrefix) || strings.HasPrefix(id, promptPrefix)) && slug(id) == id
}

// ErrBait is returned for what is not possible with the secret of a bait file.
var ErrBait = errors.New("the secret of a bait file cannot be revoked: change its label in the template")

// SecretSeed implements bait.SecretSource. The same key, function and label
// always give the same seed.
func (r *Registry) SecretSeed(function, label string) [sha256.Size]byte {
	return [sha256.Size]byte(r.key.mac("bait-secret", function, label))
}

// baitID names a secret.
func (k Key) baitID(function, label string) string {
	return k.derivedID(baitPrefix, "bait-id", function, label)
}

// derivedID names a derived canary. It ends in a keyed hash, because different
// labels can give the same slug.
func (k Key) derivedID(prefix, purpose, group, label string) string {
	name := slug(label)
	name = strings.Trim(name[:min(len(name), maxBaitSlug)], "-")
	parts := []string{strings.ToLower(strings.TrimPrefix(group, "fake")), name, hex.EncodeToString(k.mac(purpose, group, label)[:5])}
	parts = slices.DeleteFunc(parts, func(part string) bool { return part == "" })
	return prefix + strings.Join(parts, "-")
}

// AddSecret implements bait.SecretSource. It makes the later use of a secret
// recognizable. Adding a secret again only adds the template to its placements.
func (r *Registry) AddSecret(function, label, value, template string) {
	// Not logged with mu held: log entries are searched for canaries too.
	if !r.addSecret(function, label, strings.TrimSpace(value), template) && due(&r.baitWarning) {
		log.Warnf("The bait templates have more than %d secrets: the use of the others is not recognized", maxBait)
	}
}

// PlaceSecret is AddSecret for a secret that no template has. It returns false
// when the use of the secret would not be recognized, so that it is not placed.
func (r *Registry) PlaceSecret(function, label, value, template string) bool {
	return r.addSecret(function, label, value, template)
}

func (r *Registry) addSecret(function, label, value, template string) bool {
	return r.addDerived(r.key.baitID(function, label), TypeBait, strings.TrimSpace(function+" "+label), value,
		Placement{Service: baitService, Location: template})
}

// addDerived makes a derived canary recognizable. It returns false when there
// are too many.
func (r *Registry) addDerived(id, canaryType, label, value string, placement Placement) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.byID[id]
	if e == nil {
		if len(r.baitOrder) >= maxBait {
			return false
		}
		e = &entry{ID: id, Type: canaryType, Label: label, CreatedAt: now()}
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
func (r *Registry) ListBait() []Metadata { return r.listDerived(TypeBait) }

func (r *Registry) listDerived(canaryType string) []Metadata {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]Metadata, 0, len(r.baitOrder))
	for _, e := range r.baitOrder {
		if e.Type == canaryType {
			list = append(list, e.metadata())
		}
	}
	return list
}
