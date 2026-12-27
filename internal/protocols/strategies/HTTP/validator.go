package HTTP

import (
	"regexp"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
)

type HTTPValidator struct{}

func (v *HTTPValidator) Name() string {
	return "http"
}

func (v *HTTPValidator) Validate(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	if config.Protocol != "http" {
		return nil
	}

	var issues []parser.ValidationIssue

	issues = append(issues, parser.ValidateTLSConfig(config.TLSCertPath, config.TLSKeyPath, config.Filename)...)

	if len(config.Commands) > 0 && config.FallbackCommand.Handler == "" && config.FallbackCommand.Plugin == "" && config.FallbackCommand.Bait == "" && !hasCatchAllCommand(config.Commands) {
		issues = append(issues, parser.ValidationIssue{
			Level:   parser.LevelWarning,
			Message: "HTTP service has commands but no fallbackCommand — unmatched requests will return empty 200 OK",
		})
	}

	if config.Mounts != nil && config.Mounts.MCP != nil {
		issues = append(issues, MCP.ValidateMount(*config.Mounts.MCP)...)
	}

	return issues
}

func hasCatchAllCommand(commands []parser.Command) bool {
	for _, command := range commands {
		if _, err := regexp.Compile(command.RegexStr); err != nil {
			continue
		}
		switch command.RegexStr {
		case ".*", "^.*$", "^(.*)$":
			return true
		}
	}
	return false
}

func init() {
	parser.RegisterServiceValidator(&HTTPValidator{})
}
