package infra

import (
	"github.com/harperaa/gideon/v3/internal/persona"
)

// service holds the fields of a service configuration that can name generic
// software.
type service struct {
	Protocol        string    `yaml:"protocol"`
	Banner          string    `yaml:"banner"`
	ServerVersion   string    `yaml:"serverVersion"`
	Commands        []command `yaml:"commands"`
	FallbackCommand command   `yaml:"fallbackCommand"`
}

type command struct {
	Headers []string `yaml:"headers"`
}

// personalize fills the persona variables of an embedded service configuration
// with the values of p, wherever they are in the file, and keeps its comments
// and layout. Variables that change while a service runs stay in the file.
func personalize(data []byte, p *persona.Persona) ([]byte, error) {
	text, err := p.Render(string(data))
	return []byte(text), err
}
