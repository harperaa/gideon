package parser

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/persona"
	"gopkg.in/yaml.v3"
)

// PersonaConfig selects the organization that all decoys pretend to belong to.
// It is off while Name is empty.
type PersonaConfig struct {
	// Name is a built-in persona or the name of a file in Directory without
	// ".yaml".
	Name string `yaml:"name"`
	// Directory holds the persona files of the operator.
	Directory string `yaml:"directory"`
	// Overrides has the format of a persona file and replaces single values.
	Overrides yaml.Node `yaml:"overrides"`

	// Resolved is set by ReadConfigurationsCore. Nil means no persona.
	Resolved *persona.Persona `yaml:"-"`
	// implicit fills the variables of services while no persona is selected.
	implicit *persona.Persona
}

// ForServices returns what the service readers need: the selected persona, or
// an implicit one that only fills the variables in the service files.
func (c *PersonaConfig) ForServices() *persona.Persona {
	if c.Resolved != nil {
		return c.Resolved
	}
	return c.implicit
}

func (c *PersonaConfig) applyEnv() {
	resolveEnvSetting(&c.Name, "GIDEON_PERSONA_NAME")
	resolveEnvSetting(&c.Directory, "GIDEON_PERSONA_DIRECTORY")
}

// resolve loads the selected persona. profile has the names of the
// installation, and is nil while there are none.
func (c *PersonaConfig) resolve(profile *persona.Profile) error {
	c.Resolved, c.implicit = nil, nil

	overrides, err := c.overridesDocument()
	if err != nil {
		return fmt.Errorf("core.persona.overrides: %w", err)
	}
	if c.Name == "" {
		if len(overrides) > 0 {
			return errors.New("core.persona.overrides needs core.persona.name")
		}
		c.implicit, err = persona.ImplicitFor(profile)
		return err
	}
	resolved, err := persona.LoadFor(c.Name, c.Directory, overrides, profile)
	if err != nil {
		return fmt.Errorf("core.persona: %w", err)
	}
	c.Resolved = resolved
	return nil
}

// overridesDocument returns Overrides as YAML, or nothing when it has no fields.
func (c *PersonaConfig) overridesDocument() ([]byte, error) {
	node := &c.Overrides
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	isScalar := node.Kind == yaml.ScalarNode && node.Tag != "!!null"
	if !isScalar && len(node.Content) == 0 {
		return nil, nil
	}
	return yaml.Marshal(node)
}

// UsePersona makes the service readers apply p. Nil, the default, applies none.
func (bp *configurationsParser) UsePersona(p *persona.Persona) {
	bp.persona = p
}

// personaFields are the keys of the service fields that may contain persona
// variables. They are unique within the format of a service. All other fields
// control how a service runs, or are regular expressions.
var personaFields = map[string]bool{
	"description":            true,
	"banner":                 true,
	"serverVersion":          true,
	"serverName":             true,
	"handler":                true,
	"headers":                true,
	"prompt":                 true,
	"inputValidationPrompt":  true,
	"outputValidationPrompt": true,
	"path":                   true,
	"content":                true,
	"modified":               true,
}

// clockFields are the ones that are filled again for every reply, by protocol.
var clockFields = map[string][]string{
	"ssh":    {"handler"},
	"telnet": {"handler"},
	"http":   {"handler", "headers"},
	"tcp":    {"handler"},
	"ftp":    {"handler", "path", "content", "modified"},
	"mcp":    {"handler"},
}

// checkLive refuses live variables where nothing would fill them.
func checkLive(protocol, key, text string) error {
	use := persona.UsesLive(text)
	switch {
	case !use.Any():
		return nil
	case !slices.Contains(clockFields[protocol], key):
		return fmt.Errorf("%s: {{.Clock}}, {{.Request}} and {{.Reply}} are not supported in this field", key)
	case use.Request && protocol != "http":
		return fmt.Errorf("%s: {{.Request}} is supported only in HTTP services", key)
	case use.Reply && protocol != "tcp":
		return fmt.Errorf("%s: {{.Reply}} is supported only in TCP services", key)
	}
	return nil
}

var errNoPersona = errors.New("persona variables are used, but the core configuration that provides them was not loaded")

// applyDeception applies the persona and the bait templates to services that
// were read successfully. In lenient mode a service that fails is reported as an
// issue and dropped.
func applyDeception(services []GideonServiceConfiguration, issues []ValidationIssue, p *persona.Persona, engine *bait.Engine, strict bool) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	kept := services[:0]
	for i := range services {
		err := services[i].ApplyPersona(p)
		if err == nil {
			err = services[i].ApplyBait(engine)
		}
		if err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in %s: %w", services[i].Filename, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: services[i].Filename})
			continue
		}
		kept = append(kept, services[i])
	}
	return kept, issues, nil
}

// ApplyPersona replaces the persona variables of a service configuration and
// fills the names and versions it leaves empty. It is meant for configuration
// that is being loaded: nothing calls it while a client is served.
//
// Without a persona it changes nothing, and reports variables as an error so
// that they are never shown to a client. An implicit persona only replaces the
// variables.
func (c *GideonServiceConfiguration) ApplyPersona(p *persona.Persona) error {
	raw, err := c.rawDocument()
	if err != nil {
		return err
	}
	protocol := strings.ToLower(strings.TrimSpace(c.Protocol))
	usesVariables := c.UsesPersona()
	hasRole, hostName := c.HostRole != "", ""
	if p != nil && hasRole {
		p, hostName = c.moveToHost(p)
	}
	rendered, err := renderPersona(raw, "", protocol, p)
	if err != nil {
		return err
	}
	if err := c.buildApps(p); err != nil {
		return err
	}
	if p == nil {
		return nil
	}
	c.Live = p.Live()
	c.Organization = p
	c.Placeholders = p.Placeholder && (usesVariables || hasRole)
	if p.Implicit && !usesVariables && !hasRole {
		return nil
	}

	texts := []*string{
		&c.Description, &c.Banner, &c.ServerVersion, &c.ServerName,
		&c.Plugin.Prompt, &c.Plugin.InputValidationPrompt, &c.Plugin.OutputValidationPrompt,
	}
	addCommand := func(command *Command) {
		texts = append(texts, &command.Handler)
		for i := range command.Headers {
			texts = append(texts, &command.Headers[i])
		}
	}
	for i := range c.Commands {
		addCommand(&c.Commands[i])
	}
	addCommand(&c.FallbackCommand)
	addTools := func(tools []Tool) {
		for i := range tools {
			texts = append(texts, &tools[i].Description, &tools[i].Handler)
			for j := range tools[i].Params {
				texts = append(texts, &tools[i].Params[j].Description)
			}
		}
	}
	addTools(c.Tools)
	if c.Mounts != nil && c.Mounts.MCP != nil {
		texts = append(texts, &c.Mounts.MCP.ServerName)
		addTools(c.Mounts.MCP.Tools)
	}
	if c.FTP != nil {
		for i := range c.FTP.Files {
			texts = append(texts, &c.FTP.Files[i].Path, &c.FTP.Files[i].Content, &c.FTP.Files[i].Modified)
		}
	}
	for _, text := range texts {
		if *text, err = p.Render(*text); err != nil {
			return err
		}
	}
	// The schema validates the raw document, so it gets the defaults as well.
	document, _ := rendered.(map[string]any)
	if hasRole {
		c.ServerName = hostName
		if document != nil {
			document["serverName"] = hostName
		}
		// A language model must know which host it plays, also when no persona
		// is selected.
		c.Persona = p
	}
	if p.Implicit {
		if c.RawConfig != nil {
			c.RawConfig = rendered
		}
		return nil
	}

	fill := func(target *string, key, value string) {
		if *target != "" || value == "" {
			return
		}
		*target = value
		if document != nil {
			document[key] = value
		}
	}
	switch protocol {
	case "ssh":
		fill(&c.ServerVersion, "serverVersion", p.Versions.SSH)
		fill(&c.ServerName, "serverName", p.Hostname)
	case "telnet":
		fill(&c.Banner, "banner", p.Versions.Telnet)
		fill(&c.ServerName, "serverName", p.Hostname)
	case "ftp":
		// Either field is the greeting, so one that is set wins.
		if strings.TrimSpace(c.Banner) == "" {
			fill(&c.ServerVersion, "serverVersion", p.Versions.FTP)
		}
	case "http":
		fill(&c.ServerVersion, "serverVersion", p.Versions.HTTP)
		fill(&c.ServerName, "serverName", p.FQDN)
		if c.Mounts != nil && c.Mounts.MCP != nil {
			usePersonaDomain(c.Mounts.MCP.Tools, p)
		}
	case "tcp":
		// No default banner: many TCP protocols let the client speak first, and
		// an unexpected line would break them.
		if _, port, err := net.SplitHostPort(strings.TrimSpace(c.Address)); err == nil {
			fill(&c.ServerVersion, "serverVersion", p.Versions.ForPort(port))
		}
		fill(&c.ServerName, "serverName", p.Hostname)
	case "mcp":
		usePersonaDomain(c.Tools, p)
	}
	if c.RawConfig != nil {
		c.RawConfig = rendered
	}
	c.Persona = p
	return nil
}

// usePersonaDomain moves the people in tool results to the persona. The results
// use neutral addresses, because persona variables would make it mandatory.
func usePersonaDomain(tools []Tool, p *persona.Persona) {
	for i := range tools {
		tools[i].Handler = strings.ReplaceAll(tools[i].Handler, "@example.com", "@"+p.Domain)
	}
}

// moveToHost returns p as seen from the host that HostRole selects, and the name
// of that host. A serverName in the file wins over the name of the role, and
// everything else then follows it. The decoy host itself keeps its host key, so
// its role is cleared.
func (c *GideonServiceConfiguration) moveToHost(p *persona.Persona) (*persona.Persona, string) {
	host := p.OnRole(c.HostRole)
	if c.ServerName != "" {
		name, err := host.Render(c.ServerName)
		if err != nil || persona.HasReference(name) {
			// renderPersona reports it together with the name of the field.
			return host, c.ServerName
		}
		host = p.OnHost(name)
		if host == p {
			c.HostRole = ""
		}
		return host, name
	}
	if host == p {
		c.HostRole = ""
	}
	return host, host.Hostname
}

// UsesPersona reports whether any field contains a persona variable, or a
// mounted product does.
func (c GideonServiceConfiguration) UsesPersona() bool {
	if len(c.Mounts.apps()) > 0 {
		return true
	}
	raw, err := c.rawDocument()
	if err != nil {
		return false
	}
	_, err = renderPersona(raw, "", "", nil)
	return err != nil
}

// rawDocument returns the parsed document of the service, or an equivalent one
// when the configuration does not carry it.
func (c GideonServiceConfiguration) rawDocument() (any, error) {
	if c.RawConfig != nil {
		return c.RawConfig, nil
	}
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	var document any
	err = json.Unmarshal(data, &document)
	return document, err
}

// renderPersona returns a copy of a parsed document with its variables
// replaced. key is the name of the field that contains value.
func renderPersona(value any, key, protocol string, p *persona.Persona) (any, error) {
	switch value := value.(type) {
	case map[string]any:
		object := make(map[string]any, len(value))
		for name, item := range value {
			protocol := protocol
			if key == "mounts" {
				protocol = name // the product fills its own live variables
			}
			rendered, err := renderPersona(item, name, protocol, p)
			if err != nil {
				return nil, err
			}
			object[name] = rendered
		}
		return object, nil
	case []any:
		items := make([]any, len(value))
		for i, item := range value {
			rendered, err := renderPersona(item, key, protocol, p)
			if err != nil {
				return nil, err
			}
			items[i] = rendered
		}
		return items, nil
	case string:
		if !persona.HasReference(value) {
			return value, nil
		}
		if p == nil {
			return nil, fmt.Errorf("%s: %w", key, errNoPersona)
		}
		if !personaFields[key] {
			return nil, fmt.Errorf("%s: persona variables are not supported in this field", key)
		}
		rendered, err := p.Render(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		if err := checkLive(protocol, key, rendered); err != nil {
			return nil, err
		}
		return rendered, nil
	}
	return value, nil
}
