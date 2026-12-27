package parser

import (
	"cmp"
	"errors"
	"fmt"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/persona"
)

// BaitConfig configures the templates that services can use as file content or
// as an HTTP response body. Nothing uses them unless a service sets "bait".
type BaitConfig struct {
	// Seed selects the generated values. Empty means a value derived from the
	// install seed.
	Seed string `yaml:"seed"`
	// TemplatesDirectory holds the templates of the operator, "<name>.tmpl".
	TemplatesDirectory string `yaml:"templatesDirectory"`
	// AgentFiles makes every HTTP service answer the paths of files that AI
	// agents read, such as /llms.txt, and every SSH service show notes about
	// them, see bait.AgentFiles.
	AgentFiles bool `yaml:"agentFiles"`

	// Engine is set by ReadConfigurationsCore.
	Engine *bait.Engine `yaml:"-"`
}

// resolve applies the environment and loads the templates.
func (c *BaitConfig) resolve(p *persona.Persona, install *identity.Install) error {
	resolveEnvSetting(&c.Seed, "GIDEON_BAIT_SEED")
	resolveEnvSetting(&c.TemplatesDirectory, "GIDEON_BAIT_TEMPLATES_DIRECTORY")
	if err := resolveEnvBool(&c.AgentFiles, "GIDEON_BAIT_AGENT_FILES"); err != nil {
		return err
	}
	if IsEnvRefSyntax(c.Seed) {
		// As a literal seed it would be the same in every deployment.
		return errors.New("core.bait.seed is not expanded: only ${GIDEON_BAIT_SEED} is read from the environment")
	}
	engine, err := bait.New(bait.Options{
		Seed:               cmp.Or(c.Seed, install.BaitSeed()),
		Persona:            p,
		Profile:            install.Profile(),
		TemplatesDirectory: c.TemplatesDirectory,
	})
	if err != nil {
		return fmt.Errorf("core.bait: %w", err)
	}
	c.Engine = engine
	return nil
}

// UseBait makes the service readers render bait templates with engine. Without
// it, a service that uses one is an error.
func (bp *configurationsParser) UseBait(engine *bait.Engine) {
	bp.bait = engine
}

// ApplyBait renders the bait templates that a service configuration names. Like
// ApplyPersona it is meant for configuration that is being loaded: nothing calls
// it while a client is served.
func (c *GideonServiceConfiguration) ApplyBait(engine *bait.Engine) error {
	render := func(field, name string, target **bait.File) error {
		if engine == nil {
			return fmt.Errorf("%s: bait templates are used, but the core configuration that provides them was not loaded", field)
		}
		file, err := engine.Render(name)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		*target = file
		engine.WarnRandomSeed()
		return nil
	}
	isHTTP := strings.EqualFold(strings.TrimSpace(c.Protocol), "http")
	renderCommand := func(field string, command *Command) error {
		switch {
		case command.Bait == "":
			return nil
		case !isHTTP:
			return fmt.Errorf("%s: bait is supported only in HTTP commands and FTP files", field)
		case command.Handler != "" || command.Plugin != "":
			return fmt.Errorf("%s: bait cannot be combined with handler or plugin", field)
		}
		return render(field, command.Bait, &command.BaitFile)
	}

	for i := range c.Commands {
		if err := renderCommand(fmt.Sprintf("commands[%d]", i), &c.Commands[i]); err != nil {
			return err
		}
	}
	if err := renderCommand("fallbackCommand", &c.FallbackCommand); err != nil {
		return err
	}
	if c.FTP == nil {
		return nil
	}
	for i := range c.FTP.Files {
		file := &c.FTP.Files[i]
		if file.Bait == "" {
			continue
		}
		field := fmt.Sprintf("ftp.files[%d]", i)
		if file.Directory || file.Content != "" || file.Size != 0 {
			return fmt.Errorf("%s: bait cannot be combined with directory, content or size", field)
		}
		if err := render(field, file.Bait, &file.BaitFile); err != nil {
			return err
		}
	}
	return nil
}

// UsesBait reports whether any field names a bait template.
func (c GideonServiceConfiguration) UsesBait() bool {
	used, _ := c.baitState()
	return used
}

// baitState reports whether the service names bait templates, and whether all
// of them were rendered.
func (c GideonServiceConfiguration) baitState() (used, rendered bool) {
	rendered = true
	check := func(name string, file *bait.File) {
		if name != "" {
			used = true
			rendered = rendered && file != nil
		}
	}
	for _, command := range c.Commands {
		check(command.Bait, command.BaitFile)
	}
	check(c.FallbackCommand.Bait, c.FallbackCommand.BaitFile)
	if c.FTP != nil {
		for _, file := range c.FTP.Files {
			check(file.Bait, file.BaitFile)
		}
	}
	return used, rendered
}
