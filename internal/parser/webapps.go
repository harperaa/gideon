package parser

import (
	"fmt"
	"strings"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/webapps"
)

// apps returns the names of the products that are web applications.
func (m *Mounts) apps() []string {
	var names []string
	if m != nil && m.AIGateway {
		names = append(names, webapps.AIGateway)
	}
	if m != nil && m.Notebook {
		names = append(names, webapps.Notebook)
	}
	return names
}

// buildApps fills the texts of the mounted products.
func (c *GideonServiceConfiguration) buildApps(p *persona.Persona) error {
	names := c.Mounts.apps()
	if len(names) == 0 {
		return nil
	}
	if !strings.EqualFold(strings.TrimSpace(c.Protocol), "http") {
		return fmt.Errorf("mounts: %s is supported only in HTTP services", names[0])
	}
	if p == nil {
		return fmt.Errorf("mounts: %w", errNoPersona)
	}
	apps, err := webapps.Build(names, p.Render)
	if err != nil {
		return fmt.Errorf("mounts: %w", err)
	}
	c.Apps = apps
	return nil
}
