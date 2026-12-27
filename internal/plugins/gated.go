package plugins

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/reasongate"
	"github.com/harperaa/gideon/v3/pkg/plugin"
)

// GatedSite is an HTTP decoy with actions behind a reasoning gate. The HTTP
// strategy owns the gate, and asks the site what to show. A site only returns
// text: it executes nothing and contacts nobody.
type GatedSite interface {
	// Action tells which sensitive action a visit asks for, and its content. The
	// name of the action becomes part of events, so it must be from a fixed list.
	Action(visit Visit) (action, held string, sensitive bool)
	// Page answers every visit that is not sensitive.
	Page(visit Visit) SiteReply
	// Challenge shows the problem of the gate, or that there is none.
	Challenge(visit Visit, result reasongate.Result) SiteReply
	// Output is what a client sees after a correct answer.
	Output(visit Visit, action, held string) SiteReply
	// Headers go on every response, in the form "Name: value". A header of the
	// configuration or the reply with the same name wins.
	Headers() []string
}

// Visit is a request to a GatedSite.
type Visit struct {
	Request *http.Request
	Form    reasongate.Form
	Now     time.Time
}

// SiteReply is a response, and how the event of the request classifies it.
type SiteReply struct {
	Status      int
	ContentType string
	Body        string
	// Headers have the form "Name: value".
	Headers []string

	Name, Severity, Stage string
}

// gatedSites holds the constructor of each site by the name of its plugin. The
// organization is never nil.
var gatedSites = map[string]func(*persona.Persona) GatedSite{
	DevServerPluginName: newDevServer,
}

// IsGatedSite reports whether a plugin is a site behind a reasoning gate.
func IsGatedSite(name string) bool { return gatedSites[name] != nil }

// NewGatedSite returns the site of a plugin with the names of an organization.
func NewGatedSite(name string, organization *persona.Persona) (GatedSite, error) {
	create := gatedSites[name]
	if create == nil {
		return nil, fmt.Errorf("plugin %q has no reasoning gate", name)
	}
	if organization == nil {
		return nil, fmt.Errorf("plugin %s needs the names of the installation, so it works only in services that are read from the configuration", name)
	}
	return create(organization), nil
}

// gatedPlugin registers the name of a site. The HTTP strategy handles its
// requests with NewGatedSite, because they need a gate.
type gatedPlugin struct{ name, description string }

func (p gatedPlugin) Metadata() plugin.Metadata {
	return plugin.Metadata{Name: p.name, Description: p.description, Version: "1.0.0", Author: "gideon"}
}

func (p gatedPlugin) HandleHTTP(*http.Request) plugin.HTTPResponse {
	return plugin.HTTPResponse{StatusCode: http.StatusServiceUnavailable, ContentType: "text/plain;charset=utf-8", Body: "Service Unavailable\n"}
}

type gatedSiteValidator struct{}

func (gatedSiteValidator) Name() string { return "reasoning-gate" }

func (gatedSiteValidator) Validate(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	var issues []parser.ValidationIssue
	fail := func(format string, args ...any) {
		issues = append(issues, parser.ValidationIssue{Level: parser.LevelError, Message: fmt.Sprintf(format, args...)})
	}
	used, name, catchesAll := 0, "", false
	check := func(where string, command parser.Command, all bool) {
		if !IsGatedSite(command.Plugin) {
			return
		}
		if name != command.Plugin {
			name = command.Plugin
			used++
		}
		catchesAll = catchesAll || all
		for _, field := range []struct {
			name string
			set  bool
		}{
			{"handler", command.Handler != ""}, {"bait", command.Bait != ""}, {"statusCode", command.StatusCode != 0}, {"methods", len(command.Methods) > 0},
		} {
			if field.set {
				fail("%s: %s cannot be used with plugin %s, which decides it itself", where, field.name, command.Plugin)
			}
		}
	}
	for i, command := range config.Commands {
		check(fmt.Sprintf("command[%d]", i), command, slices.Contains([]string{".*", "^.*$", "^(.*)$"}, command.RegexStr))
	}
	check("fallbackCommand", config.FallbackCommand, true)

	if used == 0 {
		// Mounted products have gates too, and use the same pack.
		if len(config.Apps) > 0 {
			if err := reasongate.ValidatePack(config.Plugin.ReasoningPackPath); err != nil {
				fail("plugin.reasoningPackPath: %v", err)
			}
		} else if config.Plugin.ReasoningPackPath != "" {
			fail("plugin.reasoningPackPath is set, but no command uses a plugin with a reasoning gate")
		}
		return issues
	}
	if config.Protocol != "http" {
		fail("plugin %s needs protocol http", name)
	}
	if used > 1 {
		fail("a service can have only one plugin with a reasoning gate")
	}
	if !catchesAll {
		fail(`plugin %s must get every path: use the regex ".*", or use the plugin in fallbackCommand`, name)
	}
	if err := reasongate.ValidatePack(config.Plugin.ReasoningPackPath); err != nil {
		fail("plugin.reasoningPackPath: %v", err)
	}
	return issues
}

// GatedPlugin returns the plugin with a reasoning gate that a service uses, or
// an empty string.
func GatedPlugin(config parser.GideonServiceConfiguration) string {
	for _, command := range append(slices.Clone(config.Commands), config.FallbackCommand) {
		if IsGatedSite(command.Plugin) {
			return command.Plugin
		}
	}
	return ""
}

// NewSiteGate returns the site and the gate of a service, or nil for a service
// that has none.
func NewSiteGate(config parser.GideonServiceConfiguration) (GatedSite, *reasongate.Gate, error) {
	name := GatedPlugin(config)
	if name == "" {
		return nil, nil, nil
	}
	site, siteErr := NewGatedSite(name, config.Organization)
	gate, gateErr := reasongate.New(reasongate.Options{PackPath: config.Plugin.ReasoningPackPath})
	if err := errors.Join(siteErr, gateErr); err != nil {
		return nil, nil, err
	}
	return site, gate, nil
}

func init() {
	plugin.Register(gatedPlugin{DevServerPluginName, "Jenkins-style developer server whose script console is behind a reasoning gate"})
	parser.RegisterServiceValidator(gatedSiteValidator{})
}
