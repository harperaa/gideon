package infra

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"gopkg.in/yaml.v3"
)

const (
	// APIVersion is the only version of the spec format.
	APIVersion = "v1"
	// MaxSpecBytes bounds the size of a spec.
	MaxSpecBytes = 1 << 20

	schemaFile = "infra-spec.schema.json"
)

// Spec describes an environment. specs/infra-spec.schema.json is its schema.
type Spec struct {
	APIVersion string            `yaml:"apiVersion"`
	Persona    PersonaRef        `yaml:"persona"`
	Ports      PortPlan          `yaml:"ports"`
	Modules    []ModuleSpec      `yaml:"modules"`
	Bait       []BaitPlacement   `yaml:"bait"`
	Canaries   []CanaryPlacement `yaml:"canaries"`
}

// PersonaRef selects a persona, with the fields of core.persona.
type PersonaRef struct {
	Name      string         `yaml:"name"`
	Directory string         `yaml:"directory,omitempty"`
	Overrides map[string]any `yaml:"overrides,omitempty"`
}

// PortPlan assigns ports to the entries that do not set one.
type PortPlan struct {
	BasePort int            `yaml:"basePort"`
	Services map[string]int `yaml:"services"`
	Reserved []int          `yaml:"reserved"`
}

// ModuleSpec is an entry of modules: one or more services of the same module.
type ModuleSpec struct {
	Module string     `yaml:"module"`
	Name   string     `yaml:"name"`
	Count  int        `yaml:"count"`
	Port   int        `yaml:"port"`
	Banner string     `yaml:"banner"`
	Bait   []BaitFile `yaml:"bait"`
}

// BaitFile is a bait template and the path that it is served at.
type BaitFile struct {
	Template string `yaml:"template"`
	// Path is empty for the usual name of the template.
	Path string `yaml:"path"`
}

// BaitPlacement is a bait file in the services of the entry called Service.
type BaitPlacement struct {
	BaitFile `yaml:",inline"`
	Service  string `yaml:"service"`
}

// CanaryPlacement refers to a canary, by ID or by label, that a file mentions.
// It never contains the value of the canary.
type CanaryPlacement struct {
	ID      string `yaml:"id"`
	Label   string `yaml:"label"`
	Type    string `yaml:"type"`
	Service string `yaml:"service"`
	Path    string `yaml:"path"`
}

// ParseSpec reads and checks a spec. Unknown fields are an error.
func ParseSpec(data []byte) (*Spec, error) {
	if len(data) > MaxSpecBytes {
		return nil, fmt.Errorf("the spec is larger than %d bytes", MaxSpecBytes)
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document any
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the spec is empty")
		}
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the spec must be a single YAML document")
	}
	if issues := parser.ValidateDocument(schemaFile, document); len(issues) > 0 {
		messages := make([]string, len(issues))
		for i, issue := range issues {
			messages[i] = issue.Message
		}
		return nil, fmt.Errorf("invalid spec:\n  %s", strings.Join(messages, "\n  "))
	}

	var spec Spec
	strict := yaml.NewDecoder(bytes.NewReader(data))
	strict.KnownFields(true)
	if err := strict.Decode(&spec); err != nil {
		return nil, fmt.Errorf("invalid spec: %w", err)
	}
	return &spec, nil
}

// LoadPersona resolves the persona of the spec with the names of the
// installation. It returns nil when the spec selects none.
func (s *Spec) LoadPersona(install *identity.Install) (*persona.Persona, error) {
	if s.Persona.Name == "" {
		return nil, nil
	}
	var overrides []byte
	if len(s.Persona.Overrides) > 0 {
		var err error
		if overrides, err = yaml.Marshal(s.Persona.Overrides); err != nil {
			return nil, err
		}
	}
	return parser.LoadPersona(s.Persona.Name, s.Persona.Directory, overrides, install)
}

//go:embed examples/*.yaml
var examples embed.FS

// Example returns a commented starter spec for a built-in persona.
func Example(personaName string) ([]byte, error) {
	data, err := examples.ReadFile("examples/" + personaName + ".yaml")
	if err != nil {
		return nil, fmt.Errorf("no example for persona %q, available: %s", personaName, strings.Join(persona.Names(), ", "))
	}
	return data, nil
}
