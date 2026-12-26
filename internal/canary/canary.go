// Package canary mints values that nobody has a reason to use, and recognizes
// them when a client sends one to a decoy.
//
// Values are never stored. They are derived from a key that exists only in the
// environment, and the registry keeps a keyed hash to recognize them. Detection
// is passive: it looks only at what clients send to the existing decoys, and
// no value makes anything contact this honeypot.
package canary

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/harperaa/gideon/v3/internal/bait"
)

// Types of a canary.
const (
	// TypeCredential is a username with a password.
	TypeCredential = "credential"
	// TypeAPIKey is a key in the form of a known provider.
	TypeAPIKey = "api_key"
	// TypeURL is a path of an HTTP decoy.
	TypeURL = "url"
	// TypeBait is a secret that a fake* function of a bait template made. It
	// cannot be minted or revoked: it exists as long as the template names it.
	TypeBait = "bait"
	// TypePromptBait is a token in a text of a decoy that addresses LLM agents,
	// see Registry.Prompt. It cannot be minted or revoked either.
	TypePromptBait = "prompt_bait"
)

const (
	maxCanaries   = 500
	maxLabelRunes = 100
	maxPlacements = 20
	maxPlaceRunes = 200
	maxIDBytes    = 63
)

var (
	// ErrInvalid is wrapped by the errors that describe a bad request.
	ErrInvalid = errors.New("invalid canary")
	// ErrDuplicate means that the label, or the ID made from it, is taken.
	ErrDuplicate = errors.New("a canary with this label exists")
	// ErrNotFound means that no canary has the ID.
	ErrNotFound = errors.New("no such canary")
	// ErrFull means that the registry holds the most canaries it can.
	ErrFull = fmt.Errorf("the registry holds %d canaries, which is the maximum", maxCanaries)
	// ErrLocked means that another process uses the registry.
	ErrLocked = errors.New("the canary registry is in use by another process: while gideon runs, use its canary API")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("the canary registry is closed")
)

// Placement is where the operator put a canary. It is a note, and does not
// limit where the canary is recognized.
type Placement struct {
	Service  string `json:"service" yaml:"service"`
	Location string `json:"location" yaml:"location"`
}

// Request describes a canary to mint.
type Request struct {
	Type  string `json:"type" yaml:"type"`
	Label string `json:"label" yaml:"label"`
	// Username is optional, and only for a credential.
	Username   string      `json:"username,omitempty" yaml:"username"`
	Placements []Placement `json:"placements,omitempty" yaml:"placements"`
}

// Metadata is what can be shown about a canary at any time.
type Metadata struct {
	ID         string      `json:"id"`
	Type       string      `json:"type"`
	Label      string      `json:"label"`
	CreatedAt  time.Time   `json:"createdAt"`
	RevokedAt  *time.Time  `json:"revokedAt,omitempty"`
	Placements []Placement `json:"placements"`
	HitCount   int         `json:"hitCount"`
	LastHitAt  *time.Time  `json:"lastHitAt,omitempty"`
}

// Minted is a new canary with its value, which is available only once.
type Minted struct {
	Metadata
	// Value is set for every type but a credential.
	Value string `json:"value,omitempty"`
	// URL is the complete address for the path in Value. It is set for a url
	// canary when the domain of the organization is known.
	URL string `json:"url,omitempty"`
	// Username and Password are set for a credential.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// String keeps the value out of logs when a canary is printed.
func (m Minted) String() string { return "canary " + m.ID }

// GoString does the same for %#v.
func (m Minted) GoString() string { return m.String() }

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// Check returns an error that wraps ErrInvalid when no canary can be minted
// from the request.
func (r Request) Check() error {
	_, err := r.normalize()
	return err
}

func (r Request) normalize() (Request, error) {
	invalid := func(format string, args ...any) (Request, error) {
		return Request{}, fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
	}
	switch r.Type {
	case TypeCredential, TypeAPIKey, TypeURL:
	default:
		return invalid("type must be %s, %s or %s", TypeCredential, TypeAPIKey, TypeURL)
	}
	r.Label = strings.TrimSpace(r.Label)
	if !isText(r.Label, maxLabelRunes) {
		return invalid("label must be one line of 1 to %d printable characters", maxLabelRunes)
	}
	if r.Username != "" {
		if r.Type != TypeCredential {
			return invalid("username is only for the type %s", TypeCredential)
		}
		if !usernamePattern.MatchString(r.Username) {
			return invalid("username must have 1 to 64 letters, digits or . _ @ -, and start with a letter or digit")
		}
	}
	if len(r.Placements) > maxPlacements {
		return invalid("at most %d placements are possible", maxPlacements)
	}
	placements := make([]Placement, 0, len(r.Placements))
	for _, p := range r.Placements {
		p = Placement{Service: strings.TrimSpace(p.Service), Location: strings.TrimSpace(p.Location)}
		if !isText(p.Service, maxPlaceRunes) || !isText(p.Location, maxPlaceRunes) {
			return invalid("service and location of a placement must be one line of 1 to %d printable characters", maxPlaceRunes)
		}
		placements = append(placements, p)
	}
	r.Placements = placements
	return r, nil
}

func isText(text string, maxRunes int) bool {
	return text != "" && utf8.ValidString(text) && utf8.RuneCountInString(text) <= maxRunes &&
		!strings.ContainsFunc(text, func(c rune) bool { return !unicode.IsPrint(c) })
}

// newID makes the ID from the label, so that a bait template can name a canary
// before it is minted. A label without any usable character gets a random ID.
func newID(label string) string {
	if id := slug(label); id != "" {
		return id
	}
	random := make([]byte, 8)
	_, _ = rand.Read(random) // never fails, by its documentation
	return "canary-" + hex.EncodeToString(random)
}

func slug(label string) string {
	var id strings.Builder
	for _, c := range strings.ToLower(label) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			id.WriteRune(c)
		case id.Len() > 0 && !strings.HasSuffix(id.String(), "-"):
			id.WriteByte('-')
		}
		if id.Len() == maxIDBytes {
			break
		}
	}
	return strings.Trim(id.String(), "-")
}

// shapeOf returns the form of the value. The provider of an API key follows
// from a word in its ID, so that it needs no field of its own.
func shapeOf(id, canaryType string) bait.Shape {
	switch canaryType {
	case TypeCredential:
		return bait.ShapePassword
	case TypeURL:
		return bait.ShapePath
	}
	for word := range strings.SplitSeq(id, "-") {
		switch word {
		case "aws":
			return bait.ShapeAWSKey
		case "github":
			return bait.ShapeGitHubToken
		}
	}
	return bait.ShapeSecretKey
}
