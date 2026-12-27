package HTTP

import (
	"fmt"
	"regexp"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
	"github.com/harperaa/gideon/v3/internal/webapps"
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

	issues = append(issues, mountCollisions(config)...)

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

// mountCollisions warns about paths that both a rule of the service and a
// mounted product answer. A rule that matches everything owns no path.
func mountCollisions(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	var issues []parser.ValidationIssue
	site := plugins.GatedPlugin(config)
	for _, app := range config.Apps {
		if site != "" {
			issues = append(issues, parser.ValidationIssue{
				Level:   parser.LevelWarning,
				Message: fmt.Sprintf("plugin %s answers every path itself: mounts.%s takes its own paths from it", site, app.Name),
			})
		}
		paths := app.Paths()
		if app.Name == webapps.AIGateway {
			paths = append(paths, webapps.ListingPaths()...)
			paths = append(paths, webapps.InferencePaths()...)
		}
		for i, command := range config.Commands {
			owned := ownedPaths([]parser.Command{command})
			for _, target := range paths {
				if !ownsPath(owned, target) {
					continue
				}
				outcome := "the rule keeps it"
				if app.Name == webapps.AIGateway && webapps.ModelAPIOf(target) == webapps.Inference {
					outcome = "the product refuses it, because it must never accept a prompt"
				}
				issues = append(issues, parser.ValidationIssue{
					Level:   parser.LevelWarning,
					Message: fmt.Sprintf("command[%d] and mounts.%s both answer %s: %s", i, app.Name, target, outcome),
				})
			}
		}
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
