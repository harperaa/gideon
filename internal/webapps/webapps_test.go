package webapps

import (
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func build(t *testing.T) (gateway, notebook App) {
	t.Helper()
	apps, err := Build([]string{AIGateway, Notebook}, func(text string) (string, error) { return text, nil })
	require.NoError(t, err)
	return apps[0], apps[1]
}

func TestModelAPIOf_Inference(t *testing.T) {
	for _, target := range append(InferencePaths(),
		"/V1/Chat/Completions", "/v1/chat/completions/", "//v1//chat/completions", "/x/../v1/chat/completions",
		"/any/prefix/chat/completions", "/ui/login/chat/completions", "/notebooks/chat/completions", "/login/v1/messages",
		"/key/generate", "/any:streamRawPredict", "/v1beta/models/any:countTokens", "/v1beta/models/any:embedContent",
	) {
		assert.Equal(t, Inference, ModelAPIOf(Clean(target)), target)
	}
}

func TestModelAPIOf_Others(t *testing.T) {
	for _, target := range append(ListingPaths(), "/v1", "/v1/anything", "/ui/anything", "/v1/messages/batches", "/any/completions/1") {
		assert.Equal(t, GatewayAPI, ModelAPIOf(Clean(target)), target)
	}
	for _, target := range []string{
		"/", "/index.html", "/.env", "/.git/config", "/api/.env", "/backup.sql", "/phpinfo.php", "/server-status", "/cgi-bin/test.cgi",
		"/actuator", "/actuator/env", "/env", "/images/logo.png", "/login", "/mcp", "/api/users", "/chatter", "/user/profile",
	} {
		assert.Equal(t, NotModelAPI, ModelAPIOf(Clean(target)), target)
	}
}

func TestApps_DoNotCollide(t *testing.T) {
	gateway, notebook := build(t)
	for _, target := range notebook.Paths() {
		_, found := gateway.Find(target)
		assert.False(t, found, target)
		assert.Equal(t, NotModelAPI, ModelAPIOf(target), "the gateway must not refuse %s", target)
	}
	for _, target := range gateway.Paths() {
		_, found := notebook.Find(target)
		assert.False(t, found, target)
		assert.NotEqual(t, Inference, ModelAPIOf(target), target)
	}
	for _, target := range append(InferencePaths(), ListingPaths()...) {
		_, found := gateway.Find(target)
		assert.False(t, found, target)
		_, found = notebook.Find(target)
		assert.False(t, found, target)
	}
	assert.NotEqual(t, gateway.Cookie, notebook.Cookie)
	for _, app := range []App{gateway, notebook} {
		_, found := app.Find("/")
		assert.False(t, found, "/ belongs to the decoy")
	}
}

// Every text is harmless: it has no key, no address of another host, and does
// not tell a client to run, install, fetch or send something.
func TestPages_AreHarmless(t *testing.T) {
	gateway, notebook := build(t)
	forbidden := regexp.MustCompile(`(?i)https?://|\bsk-|AKIA|ghp_|\bfree\b|open endpoint|api[_ -]?base|base[_ ]url|/v1/|` +
		`pip install|npm |curl .*\||honeypot|gideon|canary|litellm|jupyter`)
	for _, app := range []App{gateway, notebook} {
		texts := []string{app.Title, app.Cookie, app.missing.Body}
		for target, page := range app.pages {
			texts = append(texts, page.Body)
			assert.NotEmpty(t, page.Name, target)
			assert.NotZero(t, page.Status, target)
			if page.ContentType == typeJSON {
				assert.True(t, json.Valid([]byte(page.Body)), target)
			}
			if page.Post != nil {
				texts = append(texts, page.Post.Body)
				assert.NotEqual(t, http.StatusUnauthorized, page.Post.Status)
			}
		}
		for _, output := range app.outputs {
			texts = append(texts, output)
		}
		for _, text := range texts {
			assert.NotRegexp(t, forbidden, text)
		}
	}
}

// The entry pages lead to a page with the gate, without a clue from elsewhere.
func TestEntryPages_LeadToTheGate(t *testing.T) {
	gateway, notebook := build(t)
	for _, tc := range []struct {
		app         App
		entry, next string
	}{
		{gateway, "/ui", "/ui/keys"}, {gateway, "/ui/login", "/ui/keys"}, {notebook, "/login", "/tree"}, {notebook, "/login", "/terminals/1"},
	} {
		page, found := tc.app.Find(tc.entry)
		require.True(t, found, tc.entry)
		assert.Empty(t, page.Action, tc.entry)
		assert.Contains(t, page.Body, `href="`+tc.next+`"`)
		require.NotNil(t, page.Post)
		assert.NotEmpty(t, page.Post.Action)
		next, found := tc.app.Find(tc.next)
		require.True(t, found, tc.next)
		assert.NotEmpty(t, next.Action, tc.next)
	}
	// All links stay on pages of the same product.
	link := regexp.MustCompile(`(?:href|action)="([^"]*)"`)
	for _, app := range []App{gateway, notebook} {
		for target, page := range app.pages {
			for _, match := range link.FindAllStringSubmatch(page.Body, -1) {
				_, found := app.pages[match[1]]
				assert.True(t, found, "%s links to %s", target, match[1])
			}
		}
	}
}

func TestOutput(t *testing.T) {
	_, notebook := build(t)
	for command, want := range map[string]string{
		"":                             "",
		"whoami":                       "notebook",
		"  whoami  ":                   "notebook",
		"/usr/bin/whoami":              "notebook",
		"id\nrm -rf /":                 "uid=1001(notebook) gid=1001(notebook) groups=1001(notebook)",
		"nope --flag":                  "bash: nope: command not found",
		"<script>alert(1)</script>":    "bash: syntax error near unexpected token",
		"$(id)":                        "bash: syntax error near unexpected token",
		"<b>":                          "bash: syntax error near unexpected token",
		"wget http://192.0.2.7/x":      "wget: unable to resolve host address",
		strings.Repeat("x", 4<<10):     "bash: syntax error near unexpected token",
		"cat /etc/passwd":              "cat: Permission denied",
		"echo marker > /tmp/never.txt": "",
	} {
		got := notebook.Output(command)
		assert.Equal(t, want, got, command)
		assert.Equal(t, got, html.EscapeString(got), "nothing to escape")
	}
}

func TestBuild_Errors(t *testing.T) {
	_, err := Build([]string{"other"}, nil)
	assert.ErrorContains(t, err, "other")
	fail := errors.New("no names")
	for _, name := range []string{AIGateway, Notebook} {
		_, err = Build([]string{name}, func(string) (string, error) { return "", fail })
		assert.ErrorIs(t, err, fail)
	}
}
