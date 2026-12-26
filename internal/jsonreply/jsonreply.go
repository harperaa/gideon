// Package jsonreply finds the JSON object in the reply of a language model.
// Models often put text or a code fence around it. Every function takes time
// linear in the length of the reply.
package jsonreply

import (
	"encoding/json"
	"errors"
	"strings"
)

// Reasons why a reply has no object that can be used. They never repeat the
// reply.
var (
	ErrTooLarge   = errors.New("reply too large")
	ErrNoObject   = errors.New("no JSON object")
	ErrInvalid    = errors.New("invalid JSON object")
	ErrIncomplete = errors.New("incomplete JSON object")
	ErrMultiple   = errors.New("multiple objects")
)

const codeFence = "```"

// Object returns the only top-level JSON object of reply, which may have at most
// maxBytes.
func Object(reply string, maxBytes int) (string, error) {
	if len(reply) > maxBytes {
		return "", ErrTooLarge
	}
	text := StripFence(reply)
	if json.Valid([]byte(text)) && !strings.HasPrefix(text, "{") {
		return "", ErrNoObject // such as a list of objects
	}
	object, failure := "", ErrNoObject
	for {
		start := strings.IndexByte(text, '{')
		if start < 0 {
			break
		}
		text = text[start:]
		end := objectEnd(text)
		switch {
		case end == 0 && object == "":
			return "", ErrIncomplete
		case end == 0:
			return "", ErrMultiple
		case !json.Valid([]byte(text[:end])):
			failure = ErrInvalid // or braces in the text around the object
		case object != "":
			return "", ErrMultiple
		default:
			object = text[:end]
		}
		text = text[end:]
	}
	if object == "" {
		return "", failure
	}
	return object, nil
}

// StripFence removes the space and one code fence around the whole text.
func StripFence(text string) string {
	text = strings.TrimSpace(text)
	inner, opened := strings.CutPrefix(text, codeFence)
	inner, closed := strings.CutSuffix(inner, codeFence)
	if !opened || !closed || strings.Contains(inner, codeFence) {
		return text
	}
	const language = "json"
	if len(inner) >= len(language) && strings.EqualFold(inner[:len(language)], language) {
		inner = inner[len(language):]
	}
	return strings.TrimSpace(inner)
}

// objectEnd returns the length of the braces that text starts with, or 0 when
// they are not closed. Braces in strings do not count.
func objectEnd(text string) int {
	depth, inString := 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case inString && c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}
