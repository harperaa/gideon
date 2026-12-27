package canary

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func percentEncoded(text string) string {
	var out strings.Builder
	for _, c := range []byte(text) {
		fmt.Fprintf(&out, "%%%02x", c)
	}
	return out.String()
}

func TestRedact(t *testing.T) {
	r, _ := newRegistry(t)
	assert.Equal(t, "nothing to find in this text", r.Redact("nothing to find in this text"))
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"}).Value
	password := mint(t, r, Request{Type: TypeCredential, Label: "app-database"}).Password
	path := mint(t, r, Request{Type: TypeURL, Label: "report"}).Value
	old := mint(t, r, Request{Type: TypeAPIKey, Label: "old-key"}).Value
	require.NoError(t, r.Revoke("old-key"))
	encode := func(text string) string { return base64.RawStdEncoding.EncodeToString([]byte(text)) }

	for text, want := range map[string]string{
		"":                                   "",
		"short":                              "short",
		"curl -H 'X-Api-Key: " + key + "' x": "curl -H 'X-Api-Key: [canary:internal-api]' x",
		key + key:                            "[canary:internal-api][canary:internal-api]",
		key + password:                       "[canary:internal-api][canary:app-database]",
		"GET " + path + "/ HTTP/1.1":         "GET [canary:report]/ HTTP/1.1",
		"p=" + percentEncoded(password) + "&a=%41": "p=[canary:app-database]&a=%41",
		"%zz%" + password:                    "%zz%[canary:app-database]",
		"Basic " + encode("root:"+password):  "Basic [canary:app-database]",
		"used " + old + " again":             "used [canary:old-key] again",
		"used " + percentEncoded(old):        "used [canary:old-key]",
		"AKIAABCDEFGH0EXAMPLE is not ours":   "AKIAABCDEFGH0EXAMPLE is not ours",
		key[:len(key)-1]:                     key[:len(key)-1],
	} {
		assert.Equal(t, want, r.Redact(text))
	}

	require.NoError(t, r.Close())
	assert.Equal(t, "[canary:internal-api]", r.Redact(key), "events can arrive after Close")
}

// The line breaks of a key are often escaped or lost on the way.
func TestRedact_LinesOfAKey(t *testing.T) {
	r, _ := newRegistry(t)
	key := baitFile(t, r, "test", `{{fakePrivateKey "RSA" "web"}}`)
	lines := strings.Split(strings.TrimSpace(key), "\n")
	for name, text := range map[string]string{
		"as it is":       key,
		"escaped breaks": strings.ReplaceAll(key, "\n", `\n`),
		"windows breaks": strings.ReplaceAll(key, "\n", "\r\n"),
		"no breaks":      strings.ReplaceAll(key, "\n", ""),
		"one line":       lines[5],
	} {
		clean := r.Redact(text)
		assert.Contains(t, clean, "[canary:bait-privatekey-rsa-web-", name)
		assert.NotContains(t, clean, lines[5], name)
		assert.Len(t, r.search(text), 1, "%s: one canary, whatever the number of lines", name)
	}
}

func TestIndex_Overlaps(t *testing.T) {
	x := newIndex(func(string) string { return "" })
	x.add("one", "abcdefghijklmnopqrst")
	x.add("two", "klmnopqrstuvwxyz0123")
	assert.Equal(t, "<[canary:one][canary:two]>", x.redact("<abcdefghijklmnopqrstuvwxyz0123>"))
	assert.Empty(t, decodeRun("a!"))
	assert.Equal(t, "abc", decodeRun("YWJjZ"), "a character too many")
}

func TestRedactEvent(t *testing.T) {
	r, _ := newRegistry(t)
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"}).Value
	const reference = "[canary:internal-api]"
	headers := map[string][]string{"X-Api-Key": {key, "other"}}
	metadata := map[string]string{"user": key}
	urls := []string{"http://192.0.2.1/" + key}
	analysis := &tracer.Analysis{Summary: "sent " + key, Risk: "high"}
	event := tracer.Event{
		ID: "1", Msg: "m", SourceIp: "192.0.2.10",
		Command: key, CommandRaw: `\x00` + key, CommandOutput: key, Environ: key, User: key, Password: key, Client: key,
		Headers: key, Cookies: key, UserAgent: key, HostHTTPRequest: key, Body: key, HTTPMethod: key, RequestURI: "/?k=" + key,
		TLSServerName: key, SessionID: key,
		HeadersMap: headers, Metadata: metadata, ArtifactURLs: urls, Analysis: analysis,
		MCP: &tracer.MCPDetails{ClientName: key, ClientVersion: "1"},
	}
	clean := r.RedactEvent(event)
	assert.NotContains(t, fmt.Sprintf("%+v %+v", clean, *clean.Analysis), key)
	assert.Equal(t, &tracer.MCPDetails{ClientName: reference, ClientVersion: "1"}, clean.MCP)
	assert.Equal(t, reference, clean.Command)
	assert.Equal(t, `\x00`+reference, clean.CommandRaw)
	assert.Equal(t, "/?k="+reference, clean.RequestURI)
	assert.Equal(t, map[string][]string{"X-Api-Key": {reference, "other"}}, clean.HeadersMap)
	assert.Equal(t, "sent "+reference, clean.Analysis.Summary)
	assert.Equal(t, "high", clean.Analysis.Risk)
	assert.Equal(t, "1 m 192.0.2.10", clean.ID+" "+clean.Msg+" "+clean.SourceIp)

	// A decoy can still use what the event was made of.
	assert.Equal(t, key, headers["X-Api-Key"][0])
	assert.Equal(t, key, metadata["user"])
	assert.Contains(t, urls[0], key)
	assert.Contains(t, analysis.Summary, key)

	ordinary := tracer.Event{ID: "2", Command: "uname -a", Analysis: &tracer.Analysis{Summary: "nothing"}}
	assert.Equal(t, ordinary, r.RedactEvent(ordinary))
	used := tracer.Event{Msg: EventMsg, Canary: &tracer.Canary{CanaryID: "internal-api"}}
	assert.Equal(t, used, r.RedactEvent(used))
}

func TestRedactJSON_FailsClosed(t *testing.T) {
	r, _ := newRegistry(t)
	broken := func() {}
	assert.Nil(t, redactJSON(r, &broken))
}
