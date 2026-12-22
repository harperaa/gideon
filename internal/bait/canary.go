package bait

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// CanaryField is the part of a canary that a template asks for.
type CanaryField string

const (
	// CanaryToken is what {{canary "id"}} asks for.
	CanaryToken    CanaryField = "token"
	CanaryUser     CanaryField = "user"
	CanaryPassword CanaryField = "password"
)

// CanaryResolver provides values whose later use can be recognized. The engine
// calls it only while it renders a template, and at most once per use in the
// template. The values end up in files that attackers read.
type CanaryResolver interface {
	// ResolveCanary returns the value of a field. When found is false, the file
	// gets a placeholder of the same shape. An error stops the rendering.
	ResolveCanary(id string, field CanaryField) (value string, found bool, err error)
}

const maxCanaryBytes = 1024

var canaryIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// canary is the template function {{canary "id"}} or {{canary "id" "user"}}.
func (r *rendering) canary(id string, fields ...string) (string, error) {
	if !canaryIDPattern.MatchString(id) {
		return "", fmt.Errorf("invalid canary ID %q: use lowercase letters, digits and hyphens", id)
	}
	field := CanaryToken
	switch {
	case len(fields) == 0:
	case len(fields) == 1 && (fields[0] == string(CanaryUser) || fields[0] == string(CanaryPassword)):
		field = CanaryField(fields[0])
	default:
		return "", fmt.Errorf(`canary %q: the only optional argument is "user" or "password"`, id)
	}

	if resolver := r.engine.canaries; resolver != nil {
		value, found, err := resolver.ResolveCanary(id, field)
		if err != nil {
			return "", fmt.Errorf("canary %q: %w", id, err)
		}
		if found {
			if err := checkCanary(value); err != nil {
				return "", fmt.Errorf("canary %q: %w", id, err)
			}
			if !slices.Contains(r.canaries, id) {
				r.canaries = append(r.canaries, id)
			}
			return value, nil
		}
	}

	label := "canary/" + id
	switch field {
	case CanaryUser:
		return r.engine.fakeUser(label), nil
	case CanaryPassword:
		return r.engine.fakePassword(label), nil
	}
	return r.engine.fakeToken(label), nil
}

// checkCanary accepts one line of text, which cannot break the file around it.
func checkCanary(value string) error {
	switch {
	case value == "":
		return errors.New("the value is empty")
	case len(value) > maxCanaryBytes:
		return fmt.Errorf("the value is longer than %d bytes", maxCanaryBytes)
	case strings.ContainsFunc(value, func(c rune) bool { return !unicode.IsPrint(c) }):
		return errors.New("the value must be one line of printable text")
	}
	return nil
}
