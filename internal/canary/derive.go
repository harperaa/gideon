package canary

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
)

const (
	// KeyEnv is the only source of the key.
	KeyEnv = "GIDEON_CANARY_KEY"
	// MinKeyBytes is the length of the shortest key accepted.
	MinKeyBytes = 32

	nonceBytes = 24
)

// Key derives and recognizes the values. Whoever has it and the registry can
// derive every active value.
type Key struct{ secret []byte }

// String keeps the key out of logs when it is printed.
func (Key) String() string { return "canary key" }

// GoString does the same for %#v.
func (Key) GoString() string { return "canary key" }

// NewKey refuses a short key. The error does not contain the key.
func NewKey(text string) (Key, error) {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return Key{}, fmt.Errorf("%s is not set: canaries need a key of at least %d bytes", KeyEnv, MinKeyBytes)
	case len(text) < MinKeyBytes:
		return Key{}, fmt.Errorf("%s is too short: canaries need a key of at least %d bytes", KeyEnv, MinKeyBytes)
	}
	return Key{secret: []byte(text)}, nil
}

// KeyFromEnv reads the key from the environment.
func KeyFromEnv() (Key, error) { return NewKey(os.Getenv(KeyEnv)) }

// mac authenticates the parts with a separator, so that moving a character from
// one part to the next gives another result. No part contains a NUL byte.
func (k Key) mac(parts ...string) []byte {
	h := hmac.New(sha256.New, k.secret)
	h.Write([]byte(strings.Join(parts, "\x00")))
	return h.Sum(nil)
}

// fingerprint recognizes a value without revealing it.
func (k Key) fingerprint(value string) string {
	return hex.EncodeToString(k.mac(value))
}

// value derives the secret of a canary: a password, a key or a path.
func (k Key) value(id, canaryType, nonce string) string {
	s := &stream{seed: k.mac(id, canaryType, nonce)}
	return shapeOf(id, canaryType).Encode(s.fill)
}

// newNonce returns the random part of a canary. A username chosen by the
// operator is sealed inside, so that wiping the nonce also wipes the username.
func (k Key) newNonce(id, username string) (string, error) {
	random := make([]byte, nonceBytes)
	_, _ = rand.Read(random) // never fails, by its documentation
	nonce := base64.RawURLEncoding.EncodeToString(random)
	if username == "" {
		return nonce, nil
	}
	aead, err := k.usernameCipher(id, nonce)
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nil, []byte(username), []byte(id))
	return nonce + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// username returns the name of a credential.
func (k Key) username(id, nonce string) (string, error) {
	random, encoded, chosen := strings.Cut(nonce, ".")
	if !chosen {
		s := &stream{seed: k.mac(id, TypeCredential, nonce, "username")}
		return bait.EncodeUser(s.fill), nil
	}
	sealed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", errors.New("the username is damaged")
	}
	aead, err := k.usernameCipher(id, random)
	if err != nil {
		return "", err
	}
	username, err := aead.Open(nil, nil, sealed, []byte(id))
	if err != nil {
		return "", errors.New("the username cannot be opened")
	}
	return string(username), nil
}

func (k Key) usernameCipher(id, random string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.mac(id, "seal-username", random))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// stream turns a seed into as many characters as a value needs.
type stream struct {
	seed    []byte
	counter uint32
	block   []byte
}

func (s *stream) next() byte {
	if len(s.block) == 0 {
		h := hmac.New(sha256.New, s.seed)
		h.Write(binary.BigEndian.AppendUint32(nil, s.counter))
		s.block = h.Sum(nil)
		s.counter++
	}
	b := s.block[0]
	s.block = s.block[1:]
	return b
}

// fill is a bait.Fill. It skips bytes that would make some characters more
// likely than others.
func (s *stream) fill(alphabet string, n int) string {
	limit := 256 - 256%len(alphabet)
	out := make([]byte, 0, n)
	for len(out) < n {
		if b := int(s.next()); b < limit {
			out = append(out, alphabet[b%len(alphabet)])
		}
	}
	return string(out)
}
