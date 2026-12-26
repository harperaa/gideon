package identity

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// Reasons why an answer has no object that can be validated. Like all reasons,
// they are logged, stored and shown, and never repeat the answer.
var (
	errReplyTooLarge    = errors.New("reply too large")
	errNoObject         = errors.New("no JSON object")
	errInvalidObject    = errors.New("invalid JSON object")
	errIncompleteObject = errors.New("incomplete JSON object")
	errMultipleObjects  = errors.New("multiple objects")
)

const codeFence = "```"

// extractObject returns the only top-level JSON object of an answer. Models
// often put text or a code fence around it.
func extractObject(reply string) (string, error) {
	if len(reply) > maxReplyBytes {
		return "", errReplyTooLarge
	}
	text := stripFence(strings.TrimSpace(reply))
	if json.Valid([]byte(text)) && !strings.HasPrefix(text, "{") {
		return "", errNoObject // such as a list of objects
	}
	object, failure := "", errNoObject
	for {
		start := strings.IndexByte(text, '{')
		if start < 0 {
			break
		}
		text = text[start:]
		end := objectEnd(text)
		switch {
		case end == 0 && object == "":
			return "", errIncompleteObject
		case end == 0:
			return "", errMultipleObjects
		case !json.Valid([]byte(text[:end])):
			failure = errInvalidObject // or braces in the text around the object
		case object != "":
			return "", errMultipleObjects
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

// stripFence removes one code fence around the whole text.
func stripFence(text string) string {
	inner, opened := strings.CutPrefix(text, codeFence)
	inner, closed := strings.CutSuffix(inner, codeFence)
	if !opened || !closed {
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

// schemaReason names the field and the rule. The error of the schema itself has
// the values.
func schemaReason(err error) error {
	var failure *jsonschema.ValidationError
	if !errors.As(err, &failure) {
		return errors.New("schema: object invalid")
	}
	// The order of the failures is random.
	return errors.New("schema: " + slices.Min(schemaFailures(failure)))
}

func schemaFailures(failure *jsonschema.ValidationError) []string {
	if len(failure.Causes) > 0 {
		var all []string
		for _, cause := range failure.Causes {
			all = append(all, schemaFailures(cause)...)
		}
		return all
	}
	// The location has only fields of the schema: an unknown field is reported
	// for the object that contains it.
	path := failure.InstanceLocation
	if required, ok := failure.ErrorKind.(*kind.Required); ok {
		path = append(slices.Clone(path), required.Missing[0])
	}
	rule := cmp.Or(strings.Join(failure.ErrorKind.KeywordPath(), "."), "invalid")
	return []string{fieldName(path) + " " + rule}
}

// fieldName writes a location like employees[1].username.
func fieldName(path []string) string {
	var name strings.Builder
	for _, part := range path {
		if _, err := strconv.Atoi(part); err == nil {
			name.WriteString("[" + part + "]")
			continue
		}
		if name.Len() > 0 {
			name.WriteByte('.')
		}
		name.WriteString(part)
	}
	return cmp.Or(name.String(), "object")
}
