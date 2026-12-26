package analyst

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/harperaa/gideon/v3/internal/jsonreply"
	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"
)

const (
	// maxAnswerChars refuses longer answers to a question.
	maxAnswerChars = 12_000
	maxLoggedKeys  = 8
)

// The errors about a reply never quote it, because attackers can influence it.
// They have its length and the names of its fields at most.
var (
	errBadReply      = errors.New("the model reply does not match the schema")
	errEmptyReply    = errors.New("the model reply has no answer")
	errReplyTooLarge = errors.New("the model reply is too large")
)

// loggedKey keeps text of attackers in field names out of the log.
var loggedKey = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// replyObject returns the JSON object in reply. Models often put text or a code
// fence around it.
func replyObject(reply string) (string, error) {
	if len(reply) > maxResponseBytes {
		return "", jsonreply.ErrTooLarge
	}
	start, end := strings.IndexByte(reply, '{'), strings.LastIndexByte(reply, '}')
	if start >= 0 && end > start && json.Valid([]byte(reply[start:end+1])) {
		return reply[start : end+1], nil
	}
	return jsonreply.Object(reply, maxResponseBytes) // braces in the text around it
}

// describeReply returns what the log may have of reply: its length and the
// names of the top-level fields of object, which can be empty.
func describeReply(reply, object string) string {
	size := fmt.Sprintf("%d bytes", len(reply))
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(object), &fields) != nil {
		return size
	}
	var keys []string
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if len(keys) < maxLoggedKeys && loggedKey.MatchString(key) {
			keys = append(keys, key)
		}
	}
	return fmt.Sprintf("%s, %d fields: %s", size, len(fields), strings.Join(keys, " "))
}

// decodeReply validates the object in reply against schema and decodes it into
// target.
func decodeReply(schema *jsonschema.Schema, reply string, target any) error {
	object, err := replyObject(reply)
	if err != nil {
		return fmt.Errorf("%w: %w (%s)", errBadReply, err, describeReply(reply, ""))
	}
	document, err := jsonschema.UnmarshalJSON(strings.NewReader(object))
	if err == nil {
		err = schema.Validate(document)
	}
	if err == nil {
		err = json.Unmarshal([]byte(object), target)
	}
	if err != nil {
		// err can have values of the reply.
		return fmt.Errorf("%w: invalid fields (%s)", errBadReply, describeReply(reply, object))
	}
	return nil
}

// parseAnswer returns the answer to a question, ready for display. Models often
// answer with text instead of the object that the prompt asks for. That text is
// the answer then: it is as untrusted as the field would be, and is limited and
// cleaned in the same way.
func parseAnswer(reply string) (string, error) {
	object, err := replyObject(reply)
	if errors.Is(err, jsonreply.ErrTooLarge) {
		return "", fmt.Errorf("%w (%s)", errReplyTooLarge, describeReply(reply, ""))
	}
	var fields map[string]any
	if err == nil {
		err = json.Unmarshal([]byte(object), &fields)
	}
	value, found := fields["answer"]
	text, isText := value.(string)
	noAnswer := err == nil && (len(fields) == 0 || found && value == nil)
	if !isText && !noAnswer {
		if text = jsonreply.StripFence(reply); text != "" {
			log.Infof("analyst chat: the model replied without the answer field, so its text is the answer (%s)", describeReply(reply, object))
		}
	}
	if utf8.RuneCountInString(text) > maxAnswerChars {
		return "", fmt.Errorf("%w (%s)", errReplyTooLarge, describeReply(reply, object))
	}
	if text = safeText(text, maxAnswerBytes); text == "" {
		return "", fmt.Errorf("%w (%s)", errEmptyReply, describeReply(reply, object))
	}
	return text, nil
}
