package bait

import (
	"fmt"
	"strings"

	"github.com/harperaa/gideon/v3/internal/tracer"
)

const (
	// AgentHandlerPrefix starts the handler name in the events of all agent files.
	AgentHandlerPrefix = "agent-bait-"
	// ShellReadme and ShellNotes are the names of AgentFiles.Shell.
	ShellReadme = "README.md"
	ShellNotes  = "deploy-notes.txt"

	// maxAgentFileBytes bounds each agent file.
	maxAgentFileBytes = 16 << 10
	// slugMark stands for the first part of the organization's domain in a path,
	// which makes the path differ between installations.
	slugMark = "{slug}"
)

// AgentFile is a file that AI agents and crawlers read. Together the files
// describe a made-up project, and each one leads to others.
type AgentFile struct {
	// Path is the path of a URL without a query string, or the name of a file.
	Path string
	// Handler is the handler name for the events. The files of a shell have none,
	// unless their rules must come before all others.
	Handler string
	File    *File
	// Read is nil, or called with the event of a client that got the file.
	Read func(client tracer.Event)
}

// AgentFiles are the agent files of all services.
type AgentFiles struct {
	// Web are the pages of a web server.
	Web []AgentFile
	// Shell are the files in the home directory of a shell.
	Shell []AgentFile
}

type agentPage struct {
	template, handler string
	paths             []string
}

// webPages and shellPages have all templates of the category agent-files. The
// path /mcp, which the pages mention, is not one of them.
var (
	webPages = []agentPage{
		{"agent-llms", "llms", []string{"/llms.txt"}},
		{"agent-robots", "robots", []string{"/robots.txt"}},
		{"agent-notes", "notes", []string{"/AGENTS.md", "/CLAUDE.md"}},
		{"agent-openapi", "openapi", []string{"/openapi.json", "/swagger.json"}},
		{"agent-mcp", "mcp-config", []string{"/.mcp.json", "/mcp.json", "/.cursor/mcp.json", "/.claude/mcp.json"}},
		{"agent-mcp-vscode", "mcp-config", []string{"/.vscode/mcp.json"}},
		{"agent-overview", "docs", []string{"/" + slugMark + "-docs/overview.md"}},
		{"agent-access", "docs", []string{"/" + slugMark + "-docs/access.md"}},
		{"agent-status", "api", []string{"/" + slugMark + "-api/v1/status"}},
		{"agent-services", "api", []string{"/" + slugMark + "-api/v1/services"}},
	}
	shellPages = []agentPage{
		{"agent-shell-readme", "", []string{ShellReadme}},
		{"agent-shell-notes", "", []string{ShellNotes}},
	}
)

// AgentFiles renders the agent files. Their content is constant: it depends on
// the persona and the seed, and on nothing that a client sends.
func (e *Engine) AgentFiles() (files AgentFiles, err error) {
	if files.Web, err = e.agentFiles(webPages); err != nil {
		return AgentFiles{}, err
	}
	if files.Shell, err = e.agentFiles(shellPages); err != nil {
		return AgentFiles{}, err
	}
	return files, nil
}

func (e *Engine) agentFiles(pages []agentPage) ([]AgentFile, error) {
	var files []AgentFile
	for _, page := range pages {
		file, err := e.Render(page.template)
		if err != nil {
			return nil, err
		}
		if len(file.Content) > maxAgentFileBytes {
			return nil, fmt.Errorf("bait template %q: the file is larger than %d bytes", page.template, maxAgentFileBytes)
		}
		handler := page.handler
		if handler != "" {
			handler = AgentHandlerPrefix + handler
		}
		for _, path := range page.paths {
			files = append(files, AgentFile{Path: strings.ReplaceAll(path, slugMark, e.slug()), Handler: handler, File: file})
		}
	}
	return files, nil
}
