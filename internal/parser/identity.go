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
	return identity.Options{Directory: c.Core.Identity.Directory, Persona: strings.TrimSpace(c.Core.Persona.Name)}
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
