package MCP

import (
	"fmt"

	"github.com/harperaa/gideon/v3/internal/parser"
)

type MCPValidator struct{}

func (v *MCPValidator) Name() string {
	return "mcp"
}

func (v *MCPValidator) Validate(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	if config.Protocol != "mcp" {
		return nil
	}

	issues := validateTools(config.Tools)

	if len(config.Tools) == 0 {
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelWarning,
			Message: "MCP service has no tools defined",
		})
	}

	return issues
}

// ValidateMount checks the MCP server of a web service.
func ValidateMount(mount parser.MCPMount) []parser.ValidationIssue {
	issues := validateTools(mount.Tools)
	for _, tool := range mount.Tools {
		if IsDeployTool(tool.Name) {
			issues = append(issues, parser.ValidationIssue{
				Level:   parser.LevelError,
				Message: fmt.Sprintf("mounts.mcp: tool %q is only for MCP services", tool.Name),
			})
		}
	}
	return issues
}

func validateTools(tools []parser.Tool) []parser.ValidationIssue {
	var issues []parser.ValidationIssue
	for _, tool := range tools {
		if tool.Name == "" {
			issues = append(issues, parser.ValidationIssue{
				Level:   parser.LevelWarning,
				Message: "tool has no name defined",
			})
		}
		if len(tool.Params) == 0 {
			issues = append(issues, parser.ValidationIssue{
				Level:   parser.LevelWarning,
				Message: fmt.Sprintf("tool %q has no parameters defined", tool.Name),
			})
		}
	}
	return issues
}

func init() {
	parser.RegisterServiceValidator(&MCPValidator{})
}
