// Package infra builds a synthetic environment from a spec: a set of decoy
// service files, the bait templates they use and a core configuration that
// connects them.
//
// Render works in memory and runs every service through the validator that
// `gideon validate` uses. Write puts the result into one directory, all files or
// none. The package opens no network connection, starts nothing, and never
// contains the value of a secret or a canary.
package infra

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"gopkg.in/yaml.v3"

	// Without these, their services would pass without being validated.
	_ "github.com/harperaa/gideon/v3/internal/plugins"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/FTP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/HTTP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/MCP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/SSH"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/TCP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/TELNET"
)

// Names inside the output directory.
const (
	CoreFile    = "gideon.yaml"
	ServicesDir = "services"
	BaitDir     = "bait"
)

// Service is a generated service configuration.
type Service struct {
	Name   string
	Module Module
	Port   int
	// Bait are the bait files that the builder added.
	Bait []BaitFile
	Data []byte
}

// File is a file to write. Name is relative to the output directory and uses
// forward slashes.
type File struct {
	Name string
	Data []byte
}

// Environment is a rendered and validated spec.
type Environment struct {
	Services []Service
	// Templates maps the names of generated bait templates to their text.
	Templates map[string]string
	// Canaries are the canaries that the files refer to.
	Canaries []Canary
	// Warnings are findings of the validator that do not stop the build.
	Warnings []string

	persona PersonaRef
}

// Render builds the environment. identity is the resolved persona of the spec,
// or nil. The same input always gives the same files.
func Render(spec *Spec, identity *persona.Persona) (*Environment, error) {
	env := &Environment{Templates: map[string]string{}, persona: spec.Persona}
	files, err := env.collectBait(spec)
	if err != nil {
		return nil, err
	}
	instances, err := plan(spec, files)
	if err != nil {
		return nil, err
	}
	for _, planned := range instances {
		data, err := planned.render(identity)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", planned.name, err)
		}
		env.Services = append(env.Services, Service{
			Name: planned.name, Module: planned.module, Port: planned.port, Bait: planned.bait, Data: data,
		})
	}
	if err := env.validate(spec, identity); err != nil {
		return nil, err
	}
	return env, nil
}

// collectBait returns the bait files of every module entry, and adds the
// templates of the canaries to env.
func (env *Environment) collectBait(spec *Spec) (map[string][]BaitFile, error) {
	usual, err := usualPaths()
	if err != nil {
		return nil, err
	}
	files := map[string][]BaitFile{}
	place := func(entry string, file BaitFile) error {
		usualPath, known := usual[file.Template]
		if !known {
			return fmt.Errorf("%s: unknown bait template %q (use `gideon bait --list` to see them)", entry, file.Template)
		}
		if file.Path == "" {
			file.Path = usualPath
		}
		files[entry] = append(files[entry], file)
		return nil
	}
	for _, entry := range spec.Modules {
		for _, file := range entry.Bait {
			if err := place(entry.entryName(), file); err != nil {
				return nil, err
			}
		}
	}
	for _, placement := range spec.Bait {
		if err := place(placement.Service, placement.BaitFile); err != nil {
			return nil, err
		}
	}

	canaries, err := canaryFiles(spec.Canaries)
	if err != nil {
		return nil, err
	}
	for _, file := range canaries {
		env.Templates[file.template] = file.text.String()
		files[file.service] = append(files[file.service], BaitFile{Template: file.template, Path: file.path})
	}
	for entry, list := range files {
		if err := checkFiles(entry, list); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// usualPaths maps the built-in bait templates to the path that each gets by
// default.
func usualPaths() (map[string]string, error) {
	engine, err := bait.New(bait.Options{Seed: "names"})
	if err != nil {
		return nil, err
	}
	paths := map[string]string{}
	for _, template := range engine.Templates() {
		paths[template.Name] = "/" + template.File
	}
	return paths, nil
}

// render returns the embedded configuration with the changes of the spec. It
// edits single lines, so that comments and everything else stay as they are.
func (s instance) render(identity *persona.Persona) ([]byte, error) {
	data, err := configurations.Services.ReadFile(s.module.source)
	if err != nil {
		return nil, fmt.Errorf("reading embedded %s: %w", s.module.source, err)
	}
	if identity != nil {
		if data, err = personalize(data, identity); err != nil {
			return nil, fmt.Errorf("applying persona: %w", err)
		}
	}
	if s.banner != "" {
		if data, err = setBanner(data, s.banner, identity != nil); err != nil {
			return nil, err
		}
	}
	if s.port != s.module.Port {
		data = setField(data, "address", ":"+strconv.Itoa(s.port))
	}
	if s.passive > firstPassivePort {
		data = setField(data, "  passivePorts", fmt.Sprintf("%d-%d", s.passive, s.passive+passivePortsCount-1))
	}
	if len(s.bait) > 0 {
		return addBait(data, s.module.Protocol, s.bait)
	}
	return data, nil
}

// setField replaces the line of a field, or adds it below the description. key
// contains the indentation. value must be plain ASCII.
func setField(data []byte, key, value string) []byte {
	line := []byte(key + ": " + strconv.Quote(value))
	pattern := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(key) + `: .*$`)
	if at := pattern.FindIndex(data); at != nil {
		return slices.Concat(data[:at[0]], line, data[at[1]:])
	}
	at := descriptionPattern.FindIndex(data)
	if at == nil {
		at = []int{0, 0}
	}
	return slices.Concat(data[:at[1]], line, []byte("\n"), data[at[1]:])
}

var descriptionPattern = regexp.MustCompile(`(?m)^description: .*\n`)

// setBanner replaces the software version that clients see.
func setBanner(data []byte, banner string, hasPersona bool) ([]byte, error) {
	var svc service
	if err := yaml.Unmarshal(data, &svc); err != nil {
		return nil, fmt.Errorf("parsing the embedded configuration: %w", err)
	}
	field, current := "serverVersion", []string{svc.ServerVersion}
	switch svc.Protocol {
	case "tcp":
		field, current = "banner", []string{svc.Banner}
	case "telnet":
		field = "banner"
	case "http":
		current = append(current, serverHeaders(svc)...)
	}
	// Without a persona, these protocols do not send the field on their own.
	if !hasPersona && (svc.Protocol == "telnet" || svc.Protocol == "http" && len(current) == 1) {
		return nil, errors.New("the banner of this module is only shown when the spec has a persona")
	}
	var pairs []string
	for _, old := range current {
		if old != "" {
			pairs = append(pairs, old, banner)
		}
	}
	data = []byte(strings.NewReplacer(pairs...).Replace(string(data)))
	return setField(data, field, banner), nil
}

// serverHeaders returns the values of all Server headers of svc.
func serverHeaders(svc service) []string {
	var servers []string
	for _, cmd := range append(svc.Commands, svc.FallbackCommand) {
		for _, header := range cmd.Headers {
			name, value, _ := strings.Cut(header, ":")
			if value = strings.TrimSpace(value); strings.EqualFold(name, "Server") && !slices.Contains(servers, value) {
				servers = append(servers, value)
			}
		}
	}
	return servers
}

// addBait puts bait files into an HTTP or FTP service. Over HTTP they come
// before the rules of the module, so they win over them.
func addBait(data []byte, protocol string, files []BaitFile) ([]byte, error) {
	var svc service
	if err := yaml.Unmarshal(data, &svc); err != nil {
		return nil, fmt.Errorf("parsing the embedded configuration: %w", err)
	}
	var added strings.Builder
	anchor := "\ncommands:\n"
	if protocol == "ftp" {
		anchor = "\n  files:\n"
		for _, file := range files {
			fmt.Fprintf(&added, "    - path: %q\n      bait: %q\n", file.Path, file.Template)
		}
	} else {
		// The bait files come from the same server as the other responses.
		server := ""
		if headers := serverHeaders(service{FallbackCommand: svc.FallbackCommand}); len(headers) > 0 {
			server = headers[0]
		} else if headers := serverHeaders(svc); len(headers) > 0 {
			server = headers[0]
		}
		for _, file := range files {
			fmt.Fprintf(&added, "  - regex: '^%s(?:\\?.*)?$'\n", regexp.QuoteMeta(file.Path))
			fmt.Fprintf(&added, "    name: %q\n    severity: \"high\"\n    methods: [GET, HEAD]\n    bait: %q\n", "bait-"+file.Template, file.Template)
			if server != "" {
				fmt.Fprintf(&added, "    headers:\n      - %q\n", "Server: "+server)
			}
			added.WriteString("    statusCode: 200\n")
		}
	}
	if !bytes.Contains(data, []byte(anchor)) {
		return nil, fmt.Errorf("the module has no place for bait files")
	}
	return bytes.Replace(data, []byte(anchor), []byte(anchor+added.String()), 1), nil
}

// validate runs the services through the validator, and records its warnings
// and the canaries that the files ask for.
func (env *Environment) validate(spec *Spec, identity *persona.Persona) error {
	recorder := canaryRecorder{}
	// The seed only affects this check: the files contain template names.
	engine, err := bait.New(bait.Options{Seed: "validation", Persona: identity, Templates: env.Templates, Canaries: recorder})
	if err != nil {
		return err
	}
	files := make(map[string][]byte, len(env.Services))
	for _, svc := range env.Services {
		files[svc.Name+".yaml"] = svc.Data
	}
	// Without a persona, gideon fills the variables of the files when it starts.
	filler := identity
	if filler == nil {
		if filler, err = persona.ImplicitFor(nil); err != nil {
			return err
		}
	}
	services, issues, err := parser.ParseServices(files, filler, engine)
	if err != nil {
		return err
	}
	result := parser.Validate(services, issues)
	var failures []string
	for _, file := range result.Results {
		for _, issue := range file.Issues {
			message := file.Filename + ": " + issue.Message
			if issue.Level == parser.LevelError {
				failures = append(failures, message)
			} else {
				env.Warnings = append(env.Warnings, message)
			}
		}
	}
	slices.Sort(env.Warnings)
	env.Canaries = recorder.list(spec.Canaries)
	if len(failures) > 0 {
		slices.Sort(failures)
		return fmt.Errorf("the generated services are not valid:\n  %s", strings.Join(failures, "\n  "))
	}
	return nil
}

const coreHeader = `# Generated by "gideon infra build". Everything that is not set here keeps its
# default: metrics, operator endpoints and all outgoing connections are off.
`

// Files returns everything to write to the output directory out. The core
// configuration refers to the bait templates by a path that starts with out.
func (env *Environment) Files(out string) ([]File, error) {
	type baitSettings struct {
		Seed               string `yaml:"seed"`
		TemplatesDirectory string `yaml:"templatesDirectory,omitempty"`
	}
	var core struct {
		Core struct {
			Persona *PersonaRef  `yaml:"persona,omitempty"`
			Bait    baitSettings `yaml:"bait"`
		} `yaml:"core"`
	}
	if env.persona.Name != "" {
		core.Core.Persona = &env.persona
	}
	// Read from the environment when Gideon starts: never a value.
	core.Core.Bait.Seed = "${GIDEON_BAIT_SEED}"
	if len(env.Templates) > 0 {
		core.Core.Bait.TemplatesDirectory = filepath.Join(out, BaitDir)
	}
	var document bytes.Buffer
	document.WriteString(coreHeader)
	encoder := yaml.NewEncoder(&document)
	encoder.SetIndent(2)
	if err := errors.Join(encoder.Encode(core), encoder.Close()); err != nil {
		return nil, err
	}

	files := []File{{Name: CoreFile, Data: document.Bytes()}}
	for name, text := range env.Templates {
		files = append(files, File{Name: BaitDir + "/" + name + ".tmpl", Data: []byte(text)})
	}
	for _, svc := range env.Services {
		files = append(files, File{Name: ServicesDir + "/" + svc.Name + ".yaml", Data: svc.Data})
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Name, b.Name) })
	return files, nil
}
