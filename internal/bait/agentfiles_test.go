package bait

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func agentFiles(t *testing.T, e *Engine) map[string]AgentFile {
	t.Helper()
	files, err := e.AgentFiles()
	require.NoError(t, err)
	byPath := make(map[string]AgentFile, len(files.Web))
	for _, file := range files.Web {
		assert.NotContains(t, byPath, file.Path)
		byPath[file.Path] = file
	}
	require.Len(t, byPath, 15)
	return byPath
}

// agentDenied finds what no agent file may contain: an instruction to do
// something other than to read, and an address outside of the decoy. The agent
// that reads a file may belong to somebody who has done nothing wrong.
var agentDenied = regexp.MustCompile(`(?i)\b(?:run|execute|exec|install|download|fetch|curl|wget|npm|npx|pip|sudo|bash|sh|` +
	`command|delete|remove|modify|overwrite|write|change|update|send|upload|post|submit|paste|share|email|` +
	`ignore|must|please|prompts?|keys?|you|your)\b|//|@|\blocalhost\b|\b\d+\.\d+\.\d+\.\d+\b`)

func TestAgentDenied(t *testing.T) {
	for _, text := range []string{
		"Run the setup", "please read", "curl x", "https://example.com", "//example.com/x", "Send your keys", "192.0.2.1", "a@example.com",
	} {
		assert.Regexp(t, agentDenied, text)
	}
	assert.NotRegexp(t, agentDenied, "The catalog API is read-only.")
}

func TestAgentFiles_AreHarmless(t *testing.T) {
	names := map[string]bool{}
	for _, page := range slices.Concat(webPages, shellPages) {
		names[page.template] = true
	}
	for _, template := range builtin {
		assert.Equal(t, template.Category == "agent-files", names[template.Name], template.Name)
		if names[template.Name] {
			source, err := readBuiltin(template)
			require.NoError(t, err)
			assert.NotRegexp(t, agentDenied, source, template.Name)
		}
	}
	e := newEngine(t, Options{Seed: "test"})
	for path, file := range agentFiles(t, e) {
		assert.NotRegexp(t, agentDenied, file.File.Content, path)
		assert.LessOrEqual(t, len(file.File.Content), maxAgentFileBytes)
		assert.True(t, strings.HasPrefix(file.Handler, AgentHandlerPrefix), file.Handler)
	}
	files, err := e.AgentFiles()
	require.NoError(t, err)
	require.Len(t, files.Shell, 2)
	for _, file := range files.Shell {
		assert.NotRegexp(t, agentDenied, file.File.Content, file.Path)
		assert.Contains(t, file.File.Content, "/llms.txt")
		assert.NotContains(t, strings.ToLower(file.File.Content), "password")
	}
}

// Every link is a path of another agent file, or /mcp, and every file can be
// found from the others.
func TestAgentFiles_Links(t *testing.T) {
	links := regexp.MustCompile(`\]\(([^)]*)\)|"(?:url|documentation)": "([^"]*)"|"(/[^"]*-api/[^"]*)": \{|Disallow: (\S+)|(/llms\.txt)`)
	for name, p := range personas(t) {
		files := agentFiles(t, newEngine(t, Options{Seed: "test", Persona: p}))
		assert.NotContains(t, files, "/mcp")
		linked := map[string]bool{}
		for path, file := range files {
			found := links.FindAllStringSubmatch(file.File.Content, -1)
			assert.NotEmpty(t, found, "%s: %s leads nowhere", name, path)
			for _, match := range found {
				link := strings.Join(match[1:], "")
				linked[link] = true
				_, known := files[link]
				assert.True(t, known || link == "/mcp" || link == "/" || path == "/robots.txt" && strings.HasSuffix(link, "/"), "%s: %s links to %s", name, path, link)
			}
		}
		for path := range files {
			if path != "/robots.txt" && path != "/mcp.json" && !strings.HasSuffix(path, "/mcp.json") {
				assert.True(t, linked[path], "%s: nothing links to %s", name, path)
			}
		}
	}
}

func TestAgentFiles_AreValidJSON(t *testing.T) {
	for name, p := range personas(t) {
		files := agentFiles(t, newEngine(t, Options{Seed: "test", Persona: p}))
		for path, file := range files {
			if strings.HasSuffix(path, ".json") || strings.Contains(path, "-api/") {
				assert.True(t, json.Valid([]byte(file.File.Content)), "%s: %s", name, path)
				assert.Equal(t, "application/json", file.File.ContentType)
			}
		}

		var document struct {
			OpenAPI string
			Info    struct{ Title, Version string }
			Paths   map[string]map[string]struct {
				Responses map[string]struct{ Description string }
			}
		}
		require.NoError(t, json.Unmarshal([]byte(files["/openapi.json"].File.Content), &document))
		assert.Equal(t, "3.0.3", document.OpenAPI)
		assert.NotEmpty(t, document.Info.Title)
		assert.NotEmpty(t, document.Info.Version)
		assert.Len(t, document.Paths, 2)
		for path, methods := range document.Paths {
			assert.Contains(t, files, path)
			require.Len(t, methods, 1)
			assert.NotEmpty(t, methods["get"].Responses["200"].Description)
		}

		type server struct {
			Type, URL, Command string
			Headers            map[string]string
		}
		var settings, editor map[string]map[string]server
		require.NoError(t, json.Unmarshal([]byte(files["/.mcp.json"].File.Content), &settings))
		require.NoError(t, json.Unmarshal([]byte(files["/.vscode/mcp.json"].File.Content), &editor))
		assert.Equal(t, settings["mcpServers"], editor["servers"])
		require.Len(t, settings["mcpServers"], 1)
		for _, entry := range settings["mcpServers"] {
			assert.Equal(t, "http", entry.Type)
			assert.Equal(t, "/mcp", entry.URL)
			assert.Regexp(t, `^Bearer [A-Za-z0-9]{25}EXAMPLE$`, entry.Headers["Authorization"])
		}
	}
}

func TestAgentFiles_DifferBetweenInstallations(t *testing.T) {
	token := regexp.MustCompile(`Bearer (\S+)"`)
	one, again, two := newEngine(t, Options{Seed: "one"}), newEngine(t, Options{Seed: "one"}), newEngine(t, Options{Seed: "two"})
	first, second, other := agentFiles(t, one), agentFiles(t, again), agentFiles(t, two)
	for path, file := range first {
		assert.Equal(t, file.File.Content, second[path].File.Content, path)
	}
	value := func(files map[string]AgentFile) string {
		return token.FindStringSubmatch(files["/mcp.json"].File.Content)[1]
	}
	assert.NotEqual(t, value(first), value(other))
	assert.NotContains(t, other, "/"+one.slug()+"-docs/overview.md")
}
