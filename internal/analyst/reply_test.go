package analyst

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// captureLog returns everything that is logged during the test, at every level.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var output bytes.Buffer
	previous, level := log.StandardLogger().Out, log.GetLevel()
	log.SetOutput(&output)
	log.SetLevel(log.TraceLevel)
	t.Cleanup(func() {
		log.SetOutput(previous)
		log.SetLevel(level)
	})
	return &output
}

func TestChat_ReplyShapes(t *testing.T) {
	const object = `{"answer":"Synthetic answer."}`
	long := strings.Repeat("a", maxAnswerChars)
	for name, tc := range map[string]struct{ reply, want string }{
		"object":                   {object, "Synthetic answer."},
		"fence":                    {"```\n" + object + "\n```", "Synthetic answer."},
		"fence with language":      {"```json\n" + object + "\n```", "Synthetic answer."},
		"upper case language":      {"```JSON\n" + object + "\n```", "Synthetic answer."},
		"text around":              {"Here it is:\n" + object + "\nAnything else?", "Synthetic answer."},
		"text and fence":           {"Here it is:\n```json\n" + object + "\n```", "Synthetic answer."},
		"braces in text":           {"Uses {braces}. " + object + " And {more}.", "Synthetic answer."},
		"extra fields":             {`{"answer":"Synthetic answer.","confidence":1,"notes":[]}`, "Synthetic answer."},
		"list with one object":     {"[" + object + "]", "Synthetic answer."},
		"plain text":               {" Synthetic text.\nSecond line. ", "Synthetic text.\nSecond line."},
		"plain text in a fence":    {"```\nSynthetic text.\n```", "Synthetic text."},
		"plain text with braces":   {"It runs ${HOME} and }{.", "It runs ${HOME} and }{."},
		"invalid JSON":             {`{"answer": Synthetic}`, `{"answer": Synthetic}`},
		"cut off JSON":             {`{"answer":"Synthetic`, `{"answer":"Synthetic`},
		"object without an answer": {`{"text":"Synthetic"}`, `{"text":"Synthetic"}`},
		"answer of another type":   {`{"answer":["Synthetic"]}`, `{"answer":["Synthetic"]}`},
		"two objects":              {object + object, object + object},
		"longest answer":           {`{"answer":"` + long + `"}`, long},
		"longest plain text":       {long, long},
		"unsafe answer":            {`{"answer":"See http://a.example/ \u001b[31m"}`, "See hxxp://a[.]example/ \uFFFD[31m"},
		"unsafe plain text":        {"See http://a.example/ \x1b[31m", "See hxxp://a[.]example/ \uFFFD[31m"},
	} {
		t.Run(name, func(t *testing.T) {
			output := captureLog(t)
			chat, fake := testChat(t, testConfig(), 10)
			fake.reply = tc.reply
			w := ask(chat, `{"question":"q"}`, nil)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var got askResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
			assert.Equal(t, tc.want, got.Answer)
			assert.NotContains(t, output.String(), "Synthetic")
		})
	}
}

func TestChat_FailureCodes(t *testing.T) {
	long := strings.Repeat("a", maxAnswerChars+1)
	for name, tc := range map[string]struct {
		reply string
		err   error
		code  string
	}{
		"empty":                 {code: codeModelEmptyReply},
		"only space":            {reply: " \n\t", code: codeModelEmptyReply},
		"empty fence":           {reply: "```json\n```", code: codeModelEmptyReply},
		"empty object":          {reply: `{}`, code: codeModelEmptyReply},
		"empty answer":          {reply: `{"answer":" "}`, code: codeModelEmptyReply},
		"null answer":           {reply: `{"answer":null}`, code: codeModelEmptyReply},
		"long answer":           {reply: `{"answer":"` + long + `"}`, code: codeModelReplyTooLarge},
		"long plain text":       {reply: long, code: codeModelReplyTooLarge},
		"long reply":            {reply: `{"answer":"a"}` + strings.Repeat(" ", maxResponseBytes), code: codeModelReplyTooLarge},
		"many braces":           {reply: strings.Repeat("{", maxResponseBytes), code: codeModelReplyTooLarge},
		"response is too large": {err: plugins.ErrLLMResponseTooLarge, code: codeModelReplyTooLarge},
		"timeout":               {err: plugins.ErrLLMTimeout, code: codeModelTimeout},
		"rate limited":          {err: plugins.ErrLLMRateLimited, code: codeModelRateLimited},
		"unreachable":           {err: fmt.Errorf("%w: unreachable", plugins.ErrLLMGateway), code: codeModelUnavailable},
		"other error":           {err: errors.New("other"), code: codeModelUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			output := captureLog(t)
			chat, fake := testChat(t, testConfig(), 10)
			fake.reply, fake.err = tc.reply, tc.err
			w := ask(chat, `{"question":"q"}`, nil)
			assert.Equal(t, http.StatusBadGateway, w.Code)
			assert.JSONEq(t, `{"error":"`+tc.code+`"}`, w.Body.String())
			assert.Contains(t, output.String(), tc.code)
			assert.NotContains(t, output.String(), "aaaa")
			assert.NotContains(t, output.String(), "{{")
			if tc.err == nil {
				assert.Contains(t, output.String(), fmt.Sprintf("%d bytes", len(tc.reply)))
			}
		})
	}
}

func TestChat_UnreadableReport(t *testing.T) {
	config := testConfig()
	config.ReportsDirectory = reportsDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(config.ReportsDirectory, testSHA256+".json"), []byte("{"), 0o600))
	chat, fake := testChat(t, config, 10)
	w := ask(chat, `{"question":"q","sha256":"`+testSHA256+`"}`, nil)
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.JSONEq(t, `{"error":"analysis_unavailable"}`, w.Body.String())
	assert.Zero(t, fake.calls())
}

func TestDecodeReply(t *testing.T) {
	schema, err := compileSchema("result", resultSchema)
	require.NoError(t, err)
	const object = `{"summary":"Synthetic","intent":"i","risk":"low"}`
	for name, tc := range map[string]struct{ reply, reason string }{
		"optional fields are missing": {object, ""},
		"extra field":                 {`{"summary":"Synthetic","intent":"i","risk":"low","more":1}`, ""},
		"fence":                       {"```json\n" + object + "\n```", ""},
		"text around":                 {"Here: " + object + " Done.", ""},
		"braces in text":              {"Uses {braces}. " + object + " Done.", ""},
		"empty":                       {"", "no JSON object (0 bytes)"},
		"plain text":                  {"Synthetic", "no JSON object (9 bytes)"},
		"invalid JSON":                {`{"summary": Synthetic}`, "invalid JSON object (22 bytes)"},
		"two objects":                 {object + object, "multiple objects"},
		"required field is missing":   {`{"summary":"Synthetic","risk":"low"}`, "invalid fields (36 bytes, 2 fields: risk summary)"},
		"too large":                   {object + strings.Repeat(" ", maxResponseBytes), "reply too large"},
	} {
		t.Run(name, func(t *testing.T) {
			var got modelResult
			err := decodeReply(schema, tc.reply, &got)
			if tc.reason == "" {
				require.NoError(t, err)
				assert.Equal(t, "Synthetic", got.Summary)
				return
			}
			require.ErrorIs(t, err, errBadReply)
			assert.ErrorContains(t, err, tc.reason)
			assert.NotContains(t, err.Error(), "Synthetic")
		})
	}
}

func TestDescribeReply_LimitsFieldNames(t *testing.T) {
	object := `{"ok":1,"a b":1,"line\nbreak":1,"` + strings.Repeat("x", 33) + `":1}`
	assert.Equal(t, "5 bytes, 4 fields: ok", describeReply("12345", object))

	fields := make(map[string]int)
	for i := range 20 {
		fields[fmt.Sprintf("k%02d", i)] = i
	}
	many, err := json.Marshal(fields)
	require.NoError(t, err)
	assert.Equal(t, "0 bytes, 20 fields: k00 k01 k02 k03 k04 k05 k06 k07", describeReply("", string(many)))
}

// Questions and analyses use one client, which asks for a JSON object and keeps
// messages and replies out of the log.
func TestAnalyst_RequestsJSONAndLogsNoContent(t *testing.T) {
	output := captureLog(t)
	var formats []any
	content := validReply
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		formats = append(formats, body["response_format"])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(plugins.Response{Choices: []plugins.Choice{{Message: plugins.Message{Content: content}}}})
	}))
	defer server.Close()
	config := testConfig()
	config.Provider, config.Host, config.Model, config.APIKey = ProviderOpenAI, server.URL, "example/model", "synthetic-key"
	a, err := newAnalyst(config, make(eventSink, 1))
	require.NoError(t, err)
	defer a.cancel()

	assert.Equal(t, tracer.AnalysisOK, a.analyzeSession(testSession("$ synthetic-command")).Analysis.Status)
	content = "Synthetic text."
	answer, err := a.answer(t.Context(), askRequest{Question: "synthetic-question"})
	require.NoError(t, err)
	assert.Equal(t, "Synthetic text.", answer)

	object := map[string]any{"type": "json_object"}
	assert.Equal(t, []any{object, object}, formats)
	assert.Contains(t, output.String(), "15 bytes")
	for _, secret := range []string{"Synthetic text", "synthetic-question", "synthetic-command", "synthetic-key", "Downloaded and ran"} {
		assert.NotContains(t, output.String(), secret)
	}
}
