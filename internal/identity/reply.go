package identity

import (
	"cmp"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/internal/jsonreply"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// extractObject returns the only top-level JSON object of an answer. Its errors
// are logged, stored and shown, like all reasons.
func extractObject(reply string) (string, error) {
	return jsonreply.Object(reply, maxReplyBytes)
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
