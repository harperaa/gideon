package identity

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"

	"github.com/harperaa/gideon/v3/internal/jsonreply"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/safefile"
	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"
)

// Model answers one request to the language model of the operator.
type Model func(ctx context.Context, system, user string) (string, error)

const (
	// modelAttempts is the first request and one retry.
	modelAttempts = 2
	// MaxModelTokens limits one answer.
	MaxModelTokens = 1500

	maxReplyBytes = 16 << 10

	profileFormat = "gideon-identity-v1"

	// firstGenerator made the derived names of files without a version.
	firstGenerator = 1
)

// Origin says who made the names of an installation.
type Origin string

const (
	// OriginModel is the language model of the operator.
	OriginModel Origin = "llm"
	// OriginFallback are names that were derived without a model.
	OriginFallback Origin = "fallback"
	// OriginOverrides means that the persona of the operator had all names when
	// the identity was made. Derived names are stored too, but not used.
	OriginOverrides Origin = "overrides"
)

// legacyOrigins are what the first version wrote.
var legacyOrigins = map[Origin]Origin{"model": OriginModel, "seed": OriginFallback}

// storedProfile is the content of the profile file.
type storedProfile struct {
	Format string `json:"format"`
	// Install is the ID of the seed that the profile belongs to.
	Install string `json:"install"`
	Source  Origin `json:"source"`
	// Generator is the version of the rules that derived the names.
	Generator int `json:"generator,omitempty"`
	// Reason says why the names of the language model were not used. It never
	// has a part of its answer.
	Reason  string          `json:"reason,omitempty"`
	Profile persona.Profile `json:"profile"`
}

//go:embed profile.schema.json
var profileSchemaSource []byte

var profileSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(profileSchemaSource))
	if err != nil {
		return nil, err
	}
	const url = "https://harperaa.github.io/gideon/internal/identity-profile.schema.json"
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(url, document); err != nil {
		return nil, err
	}
	return compiler.Compile(url)
})

// readProfile returns nil when there is no profile for the current seed.
func (i *Install) readProfile() (*storedProfile, error) {
	data, err := i.readPrivate(profileFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	damaged := func(err error) error {
		return fmt.Errorf("%s is damaged: %w: correct it, or remove it to create a new one", profileFile, err)
	}
	var stored storedProfile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&stored); err != nil {
		return nil, damaged(errors.New("it is not valid JSON of this version"))
	}
	if origin, isLegacy := legacyOrigins[stored.Source]; isLegacy {
		stored.Source = origin
	}
	switch stored.Source {
	case OriginModel:
	case OriginFallback, OriginOverrides:
		stored.Generator = max(stored.Generator, firstGenerator)
	default:
		return nil, damaged(errors.New("the format is unknown"))
	}
	if stored.Format != profileFormat {
		return nil, damaged(errors.New("the format is unknown"))
	}
	if stored.Install != i.id() {
		return nil, nil
	}
	if err := checkProfile(&stored.Profile); err != nil {
		return nil, damaged(err)
	}
	return &stored, nil
}

// storeProfile writes new names, and uses them once they are stored. reason is
// empty unless the language model failed.
func (i *Install) storeProfile(profile *persona.Profile, source Origin, reason string) error {
	stored := storedProfile{Format: profileFormat, Install: i.id(), Source: source, Reason: reason, Profile: *profile}
	if source != OriginModel {
		stored.Generator = persona.Generator
	}
	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return err
	}
	if err := safefile.WriteAtomic(i.root, profileFile, append(data, '\n'), fileMode); err != nil {
		return err
	}
	i.source, i.generator, i.reason = source, stored.Generator, reason
	i.use(profile)
	return nil
}

// createProfile stores the derived names, and then replaces them with those of
// the language model when there is one. In this order the model is asked only
// when its answer can be stored, and never a second time.
func (i *Install) createProfile(ctx context.Context, options Options) error {
	if options.OwnNames {
		if err := i.storeProfile(i.profile, OriginOverrides, ""); err != nil {
			return err
		}
		log.Info("Created the install identity. The names come from the persona in the configuration")
		return nil
	}
	if err := i.storeProfile(i.profile, OriginFallback, ""); err != nil {
		return err
	}
	if options.Model == nil {
		log.Info("Created the install identity from the seed. `gideon identity show` prints it")
		return nil
	}
	template, err := persona.TemplateFor(options.Persona)
	if err != nil {
		return err
	}
	profile, err := askModel(ctx, options.Model, template)
	if err != nil {
		log.Warnf("The language model gave no usable names, so they are derived from the install seed: %s", err)
		return i.storeProfile(i.profile, OriginFallback, err.Error())
	}
	if err := i.storeProfile(profile, OriginModel, ""); err != nil {
		return err
	}
	log.Info("Created the install identity with the language model. `gideon identity show` prints it")
	return nil
}

const systemPrompt = `You invent the names of one fictional organization. Reply with exactly one JSON object with these keys. The first character of the reply is { and the last one is }: no text before or after the object, no code fences and no comments.

{"company": "", "domainLabel": "", "hostnamePattern": "", "hosts": [], "departments": [], "employees": [{"name": "", "username": "", "department": ""}]}

- company: an unusual, believable name that no real organization has. ASCII letters, digits, spaces and & ' . , - only, up to 60 characters. Avoid the first names that come to mind.
- domainLabel: the first part of its domain, without a dot or ending. Lowercase letters, digits and single hyphens, 3 to 40 characters.
- hostnamePattern: how its servers are named. It contains {role} exactly once, otherwise lowercase letters, digits and hyphens, up to 30 characters, such as an abbreviation, {role} and a number.
- hosts: up to 8 further server roles that fit the industry, each up to 16 lowercase letters and digits.
- departments: 3 to 8 short names. The first one administers the systems.
- employees: 4 to 12 invented people from varied backgrounds with first and last name in ASCII letters. The first one works in the first department. username is unique, starts with a letter, uses a-z 0-9 . _ - only and follows one scheme for everybody. department is one of departments.

Never use the name of a real person, company or brand. No value may contain the words honeypot, canary, decoy, example, test, placeholder, sample, demo, dummy or fake, not even inside another word.`

// userPrompt has only fields of the industry template, which are public. It
// never has the seed, a token or a setting of the operator.
func userPrompt(template persona.Template) string {
	return fmt.Sprintf("Industry: %s\nDescription: %s\nOperating system: %s\nTypical departments: %s\nServer roles it already has: %s\n",
		template.Industry, template.Description, template.OS,
		strings.Join(template.Departments, ", "), strings.Join(template.Roles, ", "))
}

// askModel returns validated names. The error never repeats the answer.
func askModel(ctx context.Context, model Model, template persona.Template) (*persona.Profile, error) {
	var failure error
	for range modelAttempts {
		reply, err := model(ctx, systemPrompt, userPrompt(template))
		if err != nil {
			failure = err
			continue
		}
		profile, err := parseReply(reply, template)
		if err == nil {
			return profile, nil
		}
		failure = err
	}
	return nil, failure
}

func parseReply(reply string, template persona.Template) (*persona.Profile, error) {
	object, err := extractObject(reply)
	if err != nil {
		return nil, err
	}
	document, err := jsonschema.UnmarshalJSON(strings.NewReader(object))
	if err != nil {
		return nil, jsonreply.ErrInvalid
	}
	if err := checkSchema(document); err != nil {
		return nil, err
	}
	profile := &persona.Profile{}
	if err := json.Unmarshal([]byte(object), profile); err != nil {
		return nil, jsonreply.ErrInvalid
	}
	profile.Template = template.Name
	if err := checkProfile(profile); err != nil {
		return nil, err
	}
	return profile, nil
}

// checkSchema does not pass on the error of the schema, which has the values.
func checkSchema(document any) error {
	schema, err := profileSchema()
	if err != nil {
		return err
	}
	if err := schema.Validate(document); err != nil {
		return schemaReason(err)
	}
	return nil
}

// checkProfile refuses names that could not be used or that give a decoy away.
// It applies to every source, also to a file that somebody edited.
func checkProfile(profile *persona.Profile) error {
	document := map[string]any{
		"company":         profile.Company,
		"domainLabel":     profile.DomainLabel,
		"hostnamePattern": profile.HostnamePattern,
		"hosts":           anySlice(profile.HostRoles, func(s string) any { return s }),
		"departments":     anySlice(profile.Departments, func(s string) any { return s }),
		"employees": anySlice(profile.Employees, func(e persona.ProfileEmployee) any {
			return map[string]any{"name": e.Name, "username": e.Username, "department": e.Department}
		}),
	}
	if err := checkSchema(document); err != nil {
		return err
	}
	if strings.Count(profile.HostnamePattern, "{role}") != 1 {
		return errors.New("schema: hostnamePattern must contain {role} once")
	}

	departments := make(map[string]bool)
	for _, department := range profile.Departments {
		departments[department] = true
	}
	names, usernames := make(map[string]bool), make(map[string]bool)
	type field struct{ name, text string }
	fields := []field{
		{"company", profile.Company}, {"domainLabel", profile.DomainLabel}, {"hostnamePattern", profile.HostnamePattern},
	}
	for i, role := range profile.HostRoles {
		fields = append(fields, field{fmt.Sprintf("hosts[%d]", i), role})
	}
	for i, department := range profile.Departments {
		fields = append(fields, field{fmt.Sprintf("departments[%d]", i), department})
	}
	for i, employee := range profile.Employees {
		name, location := strings.ToLower(employee.Name), fmt.Sprintf("employees[%d]", i)
		switch {
		case names[name]:
			return fmt.Errorf("schema: %s.name duplicate", location)
		case usernames[employee.Username]:
			return fmt.Errorf("schema: %s.username duplicate", location)
		case !departments[employee.Department]:
			return fmt.Errorf("schema: %s.department unknown", location)
		}
		names[name], usernames[employee.Username] = true, true
		fields = append(fields, field{location + ".name", employee.Name}, field{location + ".username", employee.Username})
	}
	for _, f := range fields {
		if persona.Suspicious(f.text) {
			return fmt.Errorf("banned word in %s", f.name)
		}
	}
	// The persona has its own rules, such as the length of a host name.
	if _, err := persona.LoadFor(profile.Template, "", nil, profile); err != nil {
		return errors.New("names do not give a valid persona")
	}
	return nil
}

func anySlice[T any](items []T, convert func(T) any) []any {
	result := make([]any, len(items))
	for i, item := range items {
		result[i] = convert(item)
	}
	return result
}
