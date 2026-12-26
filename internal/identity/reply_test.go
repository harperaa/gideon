package identity

import (
	"context"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseReply_AcceptsTextAroundTheObject(t *testing.T) {
	template, err := persona.TemplateFor("startup")
	require.NoError(t, err)
	object := syntheticReply(nil)
	for name, reply := range map[string]string{
		"only the object":   object,
		"space":             "\n\t " + object + " \n",
		"json fence":        "```json\n" + object + "\n```",
		"upper case fence":  "```JSON\n" + object + "\n```\n",
		"plain fence":       "```\n" + object + "\n```",
		"fence on one line": "```" + object + "```",
		"text around":       "Here are the names:\n\n" + object + "\n\nAnything else?",
		"text and fence":    "Here are the names:\n```json\n" + object + "\n```\nDone.",
		"braces in text":    "The pattern has {role} once.\n" + object + "\nI kept {role}.",
	} {
		t.Run(name, func(t *testing.T) {
			profile, err := parseReply(reply, template)
			require.NoError(t, err)
			assert.Equal(t, "Aaaa Bbbb", profile.Company)
		})
	}
}

func TestExtractObject_StringsAndEscapes(t *testing.T) {
	for _, object := range []string{`{}`, `{"a": "}{"}`, `{"a": "\"}"}`, `{"a": "\\"}`, `{"a": {"b": [{}]}}`} {
		got, err := extractObject("text " + object + " text")
		require.NoError(t, err, object)
		assert.Equal(t, object, got)
	}
}

// Every failure has a reason that names the field and the rule, and is logged,
// stored and shown without any part of the answer.
func TestModel_FailureReasons(t *testing.T) {
	object := syntheticReply(nil)
	set := func(key string, value any) string {
		return syntheticReply(func(d map[string]any) { d[key] = value })
	}
	employee := func(key string, value any) string {
		return syntheticReply(func(d map[string]any) { d["employees"].([]any)[1].(map[string]any)[key] = value })
	}
	for name, test := range map[string]struct{ reply, reason string }{
		"empty":               {"", "no JSON object"},
		"only text":           {"Aaaa Bbbb is a good name.", "no JSON object"},
		"list":                {"[" + object + "]", "no JSON object"},
		"fenced list":         {"```json\n[" + object + "]\n```", "no JSON object"},
		"not valid":           {strings.Replace(object, ",", ",,", 1), "invalid JSON object"},
		"cut off":             {object[:len(object)-2], "incomplete JSON object"},
		"two objects":         {object + "\n" + object, "multiple objects"},
		"two fences":          {"```json\n" + object + "\n```\nor\n```json\n" + object + "\n```", "multiple objects"},
		"second one cut off":  {object + object[:20], "multiple objects"},
		"too large":           {object + strings.Repeat(" ", maxReplyBytes), "reply too large"},
		"missing field":       {syntheticReply(func(d map[string]any) { delete(d, "company") }), "schema: company required"},
		"unknown field":       {set("Aaaa", "Aaaa"), "schema: object additionalProperties"},
		"wrong type":          {set("company", 7), "schema: company type"},
		"characters":          {set("company", "Aaaa <b>"), "schema: company pattern"},
		"full domain":         {set("domainLabel", "aaaa.com"), "schema: domainLabel pattern"},
		"too long":            {set("company", "A"+strings.Repeat("a", 80)), "schema: company maxLength"},
		"field of a person":   {employee("username", "A.aaa"), "schema: employees[1].username pattern"},
		"duplicate person":    {employee("name", "Aa Aaa"), "schema: employees[1].name duplicate"},
		"duplicate username":  {employee("username", "a.aaa"), "schema: employees[1].username duplicate"},
		"unknown department":  {employee("department", "Dept Nine"), "schema: employees[1].department unknown"},
		"banned word":         {set("company", "Aaaa Honeypot"), "banned word in company"},
		"banned word of list": {set("departments", []any{"Dept One", "Dept Two", "Dept Three", "Sample Dept"}), "banned word in departments[3]"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := newDirectory(t)
			output := captureLog(t)
			model := &fakeModel{replies: []string{test.reply, test.reply}}
			options := Options{Directory: dir, Create: true, Model: model.complete}
			install, err := Open(context.Background(), options)
			require.NoError(t, err)
			assert.Equal(t, OriginFallback, install.Origin())
			assert.Equal(t, test.reason, install.Summary().FallbackReason)
			assert.Len(t, model.prompts, modelAttempts)
			company := install.Profile().Company
			require.NoError(t, install.Close())

			assert.Equal(t, 1, strings.Count(output.String(), "gave no usable names"))
			assert.Contains(t, output.String(), test.reason)
			for _, text := range []string{"Aaaa", "aaaa", "Bbbb", "Dept", "a.aaa", company} {
				assert.NotContains(t, output.String(), text)
			}

			// A later `gideon identity show` knows the reason too.
			again, err := Open(context.Background(), Options{Directory: dir})
			require.NoError(t, err)
			assert.Equal(t, company, again.Profile().Company)
			assert.Equal(t, test.reason, again.Summary().FallbackReason)
			require.NoError(t, again.Close())

			before := snapshot(t, dir)
			model.prompts = nil
			_, err = Regenerate(context.Background(), options)
			require.ErrorContains(t, err, "nothing was changed: "+test.reason)
			assert.NotContains(t, err.Error(), "Aaaa")
			assert.Equal(t, before, snapshot(t, dir))

			// The reason goes away with the fallback names.
			options.Model = (&fakeModel{replies: []string{object}}).complete
			replaced, err := Regenerate(context.Background(), options)
			require.NoError(t, err)
			assert.Empty(t, replaced.Summary().FallbackReason)
			require.NoError(t, replaced.Close())
			assert.NotContains(t, snapshot(t, dir)[profileFile], `"reason"`)
		})
	}
}
