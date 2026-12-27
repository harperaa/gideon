package bait

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

//go:embed templates/*/*.tmpl
var builtinFiles embed.FS

const (
	fileSuffix = ".tmpl"
	// maxCustomTemplates bounds the templates of the operator.
	maxCustomTemplates = 200
	// CategoryOperator is the category of the templates of the operator.
	CategoryOperator = "operator"
)

// customNamePattern limits the names of the operator's templates.
var customNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// Template describes a template.
type Template struct {
	// Name is what a configuration refers to.
	Name     string
	Category string
	// File is a typical name of the rendered file. Its extension decides the
	// content type.
	File        string
	Description string

	source string
}

var builtin = []Template{
	{Name: "env", Category: "credentials-config", File: ".env", Description: "Environment file of a web application"},
	{Name: "wp-config", Category: "credentials-config", File: "wp-config.php", Description: "WordPress configuration"},
	{Name: "aws-credentials", Category: "credentials-config", File: "credentials", Description: "AWS credentials file with two profiles"},
	{Name: "kubeconfig", Category: "credentials-config", File: "config.yaml", Description: "Kubernetes client configuration"},
	{Name: "ssh-private-key", Category: "credentials-config", File: "id_rsa", Description: "File with the shape of an SSH private key"},
	{Name: "docker-config", Category: "credentials-config", File: "config.json", Description: "Docker registry logins"},
	{Name: "actuator-env", Category: "credentials-config", File: "actuator-env.json", Description: "Environment of a Java service, from its management endpoint"},

	{Name: "database-dump", Category: "databases", File: "dump.sql", Description: "MySQL dump with users and customers"},
	{Name: "customers-csv", Category: "databases", File: "customers.csv", Description: "CSV export of customers"},

	{Name: "passwords", Category: "documents", File: "passwords.txt", Description: "Notes with shared passwords"},
	{Name: "salaries-csv", Category: "documents", File: "salaries.csv", Description: "Salary list of the HR department"},
	{Name: "finance-report", Category: "documents", File: "quarterly-report.txt", Description: "Internal quarterly report"},
	{Name: "employee-directory", Category: "documents", File: "employees.txt", Description: "Names, departments and phone numbers"},

	{Name: "git-config", Category: "source-devops", File: "config", Description: "Git repository configuration with a token in the URL"},
	{Name: "ci-pipeline", Category: "source-devops", File: ".gitlab-ci.yml", Description: "CI pipeline with deployment settings"},
	{Name: "dockerfile", Category: "source-devops", File: "Dockerfile", Description: "Image build of the web application"},
	{Name: "deploy-script", Category: "source-devops", File: "deploy.sh", Description: "Deployment script"},

	{Name: "auth-log", Category: "logs-backups", File: "auth.log", Description: "Excerpt of the SSH and sudo log"},
	{Name: "access-log", Category: "logs-backups", File: "access.log", Description: "Excerpt of a web server log"},
	{Name: "backup-manifest", Category: "logs-backups", File: "manifest.json", Description: "List of backup archives"},

	{Name: "agent-llms", Category: "agent-files", File: "llms.txt", Description: "Index of made-up documentation, an API and tools"},
	{Name: "agent-robots", Category: "agent-files", File: "robots.txt", Description: "Crawler rules that exclude the agent files"},
	{Name: "agent-notes", Category: "agent-files", File: "AGENTS.md", Description: "Developer notes about the made-up project"},
	{Name: "agent-openapi", Category: "agent-files", File: "openapi.json", Description: "OpenAPI document of the made-up API"},
	{Name: "agent-mcp", Category: "agent-files", File: ".mcp.json", Description: "MCP client settings with a fake token"},
	{Name: "agent-mcp-vscode", Category: "agent-files", File: "mcp.json", Description: "MCP client settings in the format of an editor"},
	{Name: "agent-overview", Category: "agent-files", File: "overview.md", Description: "Documentation page about the services"},
	{Name: "agent-access", Category: "agent-files", File: "access.md", Description: "Documentation page about access"},
	{Name: "agent-status", Category: "agent-files", File: "status.json", Description: "Answer of the made-up API: status"},
	{Name: "agent-services", Category: "agent-files", File: "services.json", Description: "Answer of the made-up API: services"},
	{Name: "agent-shell-readme", Category: "agent-files", File: ShellReadme, Description: "Text file in a home directory that names the made-up project"},
	{Name: "agent-shell-notes", Category: "agent-files", File: ShellNotes, Description: "Text file in a home directory about releases"},
}

func readBuiltin(t Template) (string, error) {
	source, err := builtinFiles.ReadFile(path.Join("templates", t.Category, t.Name+fileSuffix))
	return string(source), err
}

// readDirectory reads the files "<name>.tmpl" of a directory, which may be
// empty. Nothing is ever written to it.
func readDirectory(directory string) ([]Template, error) {
	if directory == "" {
		return nil, nil
	}
	// os.Root keeps links in the directory from leading out of it.
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	var templates []Template
	for _, entry := range entries {
		name, isTemplate := strings.CutSuffix(entry.Name(), fileSuffix)
		if !isTemplate {
			continue
		}
		if !customNamePattern.MatchString(name) {
			return nil, fmt.Errorf("%q is not a valid name: use lowercase letters, digits, dots, hyphens and underscores before %s", entry.Name(), fileSuffix)
		}
		if len(templates) == maxCustomTemplates {
			return nil, fmt.Errorf("more than %d templates", maxCustomTemplates)
		}
		source, err := readTemplate(root, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Name(), err)
		}
		templates = append(templates, Template{
			Name: name, Category: CategoryOperator, File: name, Description: "Template of the operator", source: source,
		})
	}
	return templates, nil
}

func readTemplate(root *os.Root, name string) (string, error) {
	// Checked before opening it, because opening a named pipe would wait.
	info, err := root.Stat(name)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	file, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	source, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return "", err
	}
	if len(source) > maxFileBytes {
		return "", errTooLarge
	}
	return string(source), nil
}

// contentType returns the content type for a file name. Source code is plain
// text, as a server that does not execute it would send it.
func contentType(file string) string {
	switch path.Ext(file) {
	case ".json":
		return "application/json"
	case ".csv":
		return "text/csv; charset=utf-8"
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".xml":
		return "application/xml"
	case ".yaml", ".yml":
		return "application/yaml"
	case ".sql":
		return "application/sql"
	}
	return "text/plain; charset=utf-8"
}
