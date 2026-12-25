package parser

import (
	"context"
	"fmt"
	"strings"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/persona"
)

// IdentityConfig says where this installation keeps its seed, the names of its
// persona and its keys. The seed itself is never part of the configuration.
type IdentityConfig struct {
	// Directory defaults to identity.DefaultDirectory.
	Directory string `yaml:"directory"`

	// Install is set by ReadConfigurationsCore. Nil means that the installation
	// has no identity yet.
	Install *identity.Install `yaml:"-"`
}

func (c *IdentityConfig) resolve() {
	resolveEnvSetting(&c.Directory, "GIDEON_IDENTITY_DIRECTORY")
	if c.Directory == "" {
		c.Directory = identity.DefaultDirectory
	}
}

// OpenInstall opens the identity of the installation for a configuration.
type OpenInstall func(*GideonCoreConfigurations) (*identity.Install, error)

// UseInstall replaces how ReadConfigurationsCore gets the identity. By default
// it reads the existing one and never creates anything.
func (bp *configurationsParser) UseInstall(open OpenInstall) {
	bp.openInstall = open
}

func readInstall(core *GideonCoreConfigurations) (*identity.Install, error) {
	return identity.Open(context.Background(), core.IdentityOptions())
}

// IdentityOptions returns the options for package identity.
func (c *GideonCoreConfigurations) IdentityOptions() identity.Options {
	return identity.Options{
		Directory: c.Core.Identity.Directory,
		Persona:   strings.TrimSpace(c.Core.Persona.Name),
		OwnNames:  c.Core.Persona.hasOwnNames(),
	}
}

// hasOwnNames reports whether the operator wrote every name that a decoy shows,
// in a persona file or in the overrides. A persona that cannot be loaded has
// none here, and is reported when it is resolved.
func (c *PersonaConfig) hasOwnNames() bool {
	if c.Name == "" {
		return false
	}
	overrides, err := c.overridesDocument()
	if err != nil {
		return false
	}
	p, err := persona.LoadFor(c.Name, c.Directory, overrides, nil)
	return err == nil && !p.Placeholder
}

// NameWarnings says what is wrong with the names that the decoys use. It never
// contains the names.
func (c *GideonCoreConfigurations) NameWarnings() []string {
	p := c.Core.Persona.ForServices()
	if p == nil {
		return nil
	}
	var warnings []string
	if !c.Core.Persona.hasOwnNames() && c.Core.Identity.Install.Origin() != identity.OriginModel {
		warnings = append(warnings, "The decoys use fallback names, which look less real than those of a language model. "+
			"Use `gideon identity regenerate --llm`, or set your own names in core.persona")
	}
	if persona.GeneratedDomain(p.Domain) {
		warnings = append(warnings, "The domain of the decoys has a reserved ending that no real organization uses. "+
			"Set a domain that you own in core.persona.overrides")
	}
	return warnings
}

// ReadInstall reads the identity that the core configuration points to, and
// ignores everything else in it. It returns nil when there is none.
func (bp configurationsParser) ReadInstall() (*identity.Install, error) {
	core, err := bp.ReadSettings()
	if err != nil {
		return nil, err
	}
	return readInstall(core)
}

// LoadPersona resolves a persona with the names of the installation. It refuses
// placeholders, because its callers write the names into files.
func LoadPersona(name, directory string, overrides []byte, install *identity.Install) (*persona.Persona, error) {
	p, err := persona.LoadFor(name, directory, overrides, install.Profile())
	if err != nil {
		return nil, err
	}
	if p.Placeholder {
		return nil, fmt.Errorf("persona %q gets its names from the identity of this installation, which does not exist yet: run `gideon init` first", name)
	}
	return p, nil
}
