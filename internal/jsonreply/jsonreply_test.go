package jsonreply

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObject(t *testing.T) {
	const object = `{"a": "}{", "b": {"c": "\"}"}}`
	for name, reply := range map[string]string{
		"only the object":   object,
		"fence":             "```\n" + object + "\n```",
		"json fence":        "```json\n" + object + "\n```",
		"upper case fence":  " ```JSON\n" + object + "\n``` ",
		"fence on one line": "```" + object + "```",
		"text around":       "Here it is:\n" + object + "\nDone.",
		"text and fence":    "Here it is:\n```json\n" + object + "\n```\nDone.",
		"braces in text":    "Not {this} one: " + object + " nor {that}.",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Object(reply, 1000)
			require.NoError(t, err)
			assert.Equal(t, object, got)
		})
	}
}

func TestObject_Refuses(t *testing.T) {
	for name, tc := range map[string]struct {
		reply string
		want  error
	}{
		"empty":           {"", ErrNoObject},
		"text":            {"no object", ErrNoObject},
		"list":            {`[{"a":1}]`, ErrNoObject},
		"invalid":         {`{"a":,}`, ErrInvalid},
		"cut off":         {`{"a":"b`, ErrIncomplete},
		"two":             {`{"a":1} {"a":2}`, ErrMultiple},
		"too large":       {strings.Repeat("a", 1001), ErrTooLarge},
		"unclosed braces": {strings.Repeat("{", 1000), ErrIncomplete},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Object(tc.reply, 1000)
			assert.ErrorIs(t, err, tc.want)
			assert.Empty(t, got)
		})
	}
}

func TestStripFence(t *testing.T) {
	assert.Equal(t, "text", StripFence("```\ntext\n```"))
	assert.Equal(t, "text ```code``` text", StripFence(" text ```code``` text "))
	assert.Equal(t, "```a``` or ```b```", StripFence("```a``` or ```b```"), "not one fence around the text")
	assert.Empty(t, StripFence("``````"))
}
