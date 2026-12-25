package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	// SeedEnv is an alternative to the seed file, for containers without a
	// writable directory.
	SeedEnv = "GIDEON_INSTALL_SEED"
	// canaryKeyEnv must hold something else, see seedFromEnv.
	canaryKeyEnv = "GIDEON_CANARY_KEY"

	seedBytes = 32
	// seedPrefix starts the content of the seed file.
	seedPrefix = "v1:"
	// labelPrefix versions the derivation of all values.
	labelPrefix = "gideon/install/v1/"
)

var errSeedFormat = fmt.Errorf("it must be %d random bytes in hexadecimal or base64", seedBytes)

// derive calculates the value for a label. The seed is only reachable through
// the function, so printing or encoding a struct never shows it.
type derive func(label string) []byte

func newDerive(seed []byte) derive {
	return func(label string) []byte {
		h := hmac.New(sha256.New, seed)
		h.Write([]byte(labelPrefix + label))
		return h.Sum(nil)
	}
}

func newSeed() []byte {
	seed := make([]byte, seedBytes)
	_, _ = rand.Read(seed) // never fails, by its documentation
	return seed
}

func formatSeed(seed []byte) []byte {
	return []byte(seedPrefix + hex.EncodeToString(seed) + "\n")
}

// parseSeed accepts the content of a seed file, hexadecimal and base64. The
// error never contains the text.
func parseSeed(text string) ([]byte, error) {
	text = strings.TrimPrefix(strings.TrimSpace(text), seedPrefix)
	seed, err := hex.DecodeString(text)
	if err != nil {
		unpadded := strings.TrimRight(text, "=")
		if seed, err = base64.RawStdEncoding.DecodeString(unpadded); err != nil {
			seed, err = base64.RawURLEncoding.DecodeString(unpadded)
		}
	}
	if err != nil || len(seed) != seedBytes {
		return nil, errSeedFormat
	}
	if strings.Count(string(seed), string(seed[:1])) == len(seed) {
		return nil, errors.New("all bytes are the same, so it is not random")
	}
	return seed, nil
}

// seedFromEnv returns nil when the variable is not set.
func seedFromEnv() ([]byte, error) {
	text := strings.TrimSpace(os.Getenv(SeedEnv))
	if text == "" {
		return nil, nil
	}
	if text == strings.TrimSpace(os.Getenv(canaryKeyEnv)) {
		return nil, fmt.Errorf("%s and %s must be different: the canary key must not depend on the install seed", SeedEnv, canaryKeyEnv)
	}
	seed, err := parseSeed(text)
	if err != nil {
		return nil, fmt.Errorf("%s is not valid: %w", SeedEnv, err)
	}
	return seed, nil
}
