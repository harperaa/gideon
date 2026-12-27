// Package persona describes the organization that the decoys pretend to belong
// to: its name, hosts, people and software versions.
//
// Load returns a resolved Persona. TemplateData exposes the same values as a
// map for text/template, and Render substitutes "{{.Persona.X}}" variables in a
// configuration string. Render is a plain substitution: it runs no template
// engine, and it must only be given text from the configuration, never input of
// a honeypot client.
package persona

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

//go:embed builtin/*.yaml
var builtinFiles embed.FS

const (
	fileSuffix      = ".yaml"
	rolePlaceholder = "{role}"
	// maxFileBytes bounds the size of a custom persona file.
	maxFileBytes = 256 << 10
	// maxValueBytes bounds the length of every single value.
	maxValueBytes = 1024
)

var (
	namePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	rolePattern     = regexp.MustCompile(`^[a-z][a-z0-9]{0,30}$`)
	usernamePattern = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)
	labelPattern    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Persona is a resolved persona. It is read-only once Load has returned it, so
// it can be shared between goroutines.
type Persona struct {
	// Name is the name the persona was loaded by.
	Name string `yaml:"-"`

	Company string `yaml:"company"`
	Domain  string `yaml:"domain"`
	// Description is a sentence or two about the organization, for the prompts
	// of language models.
	Description string `yaml:"description"`
	// OS is the operating system of the decoy host.
	OS string `yaml:"os"`

	// HostnamePattern builds host names from a role, such as "{role}-prod-01".
	HostnamePattern string `yaml:"hostnamePattern"`
	// HostRole is the role of the decoy host itself.
	HostRole string `yaml:"hostRole"`
	// HostRoles are the roles of other hosts that content can mention.
	HostRoles []string `yaml:"hosts"`

	Departments List     `yaml:"departments"`
	Employees   People   `yaml:"employees"`
	Versions    Versions `yaml:"versions"`

	// Hostname is the name of the decoy host, and FQDN the same with Domain.
	Hostname string `yaml:"-"`
	FQDN     string `yaml:"-"`
	// Hosts maps every role, including HostRole, to its host name.
	Hosts map[string]string `yaml:"-"`

	// Network is the internal network of the installation, in CIDR notation.
	Network string `yaml:"-"`
	// Placeholder is set when the company, the domain, the host names or the
	// employees are placeholders, because the installation has no names yet.
	Placeholder bool `yaml:"-"`
	// Install selects the values of the "{{.Install.X}}" and "{{.Clock.X}}"
	// variables. It is derived from the install seed, and is not the seed.
	Install string `yaml:"-"`
	// Implicit marks the organization of an installation that selected no
	// persona. It only fills the variables of a service: everything else stays
	// as its configuration says.
	Implicit bool `yaml:"-"`
	// otherHost is set by OnHost: Hostname is not the one of HostRole.
	otherHost bool
}

// Employee is a synthetic person. Email is derived from Username and the domain.
type Employee struct {
	Name       string `yaml:"name"`
	Username   string `yaml:"username"`
	Department string `yaml:"department"`
	Email      string `yaml:"-"`
}

// Versions holds what each kind of service says about its software.
type Versions struct {
	// SSH is the software version without the "SSH-2.0-" prefix.
	SSH string `yaml:"ssh"`
	// HTTP is the value of the Server header.
	HTTP string `yaml:"http"`
	// FTP is the text of the greeting, and Telnet the line above the login.
	FTP        string `yaml:"ftp"`
	Telnet     string `yaml:"telnet"`
	MySQL      string `yaml:"mysql"`
	PostgreSQL string `yaml:"postgresql"`
	Redis      string `yaml:"redis"`
	MSSQL      string `yaml:"mssql"`
}

// ForPort returns the version of the database that usually listens on a TCP
// port, or an empty string.
func (v Versions) ForPort(port string) string {
	switch port {
	case "1433":
		return v.MSSQL
	case "3306":
		return v.MySQL
	case "5432":
		return v.PostgreSQL
	case "6379":
		return v.Redis
	}
	return ""
}

// List prints as its comma-separated items.
type List []string

func (l List) String() string {
	return strings.Join(l, ", ")
}

// People prints as the comma-separated names.
type People []Employee

func (p People) String() string {
	names := make(List, len(p))
	for i, employee := range p {
		names[i] = employee.Name
	}
	return names.String()
}

// Names returns the names of the built-in personas in alphabetical order.
func Names() []string {
	// The pattern is constant and valid.
	files, _ := fs.Glob(builtinFiles, "builtin/*"+fileSuffix)
	names := make([]string, len(files))
	for i, file := range files {
		names[i] = strings.TrimSuffix(strings.TrimPrefix(file, "builtin/"), fileSuffix)
	}
	return names
}

// document is a persona file.
type document struct {
	Persona `yaml:",inline"`
	// Industry says in a few words what the organization does.
	Industry string `yaml:"industry"`
	// CompanyWords are generic words that end an invented company name.
	CompanyWords []string `yaml:"companyWords"`
	// VersionSets are alternatives to os and versions. Each one replaces the
	// values it has.
	VersionSets []yaml.Node `yaml:"versionSets"`
}

// Load is LoadFor without the profile of an installation. Placeholders take the
// place of the names that nobody wrote.
func Load(name, directory string, overrides []byte) (*Persona, error) {
	return LoadFor(name, directory, overrides, nil)
}

// LoadFor resolves the persona called name: a built-in one, or the file
// "<name>.yaml" in directory, which may be empty. The YAML document overrides,
// which may be empty too, has the format of a persona file and replaces single
// values.
//
// The overrides win over a file of the operator, which wins over profile, which
// wins over a built-in persona. A nil profile gives placeholders.
func LoadFor(name, directory string, overrides []byte, profile *Profile) (*Persona, error) {
	if !namePattern.MatchString(name) {
		return nil, fmt.Errorf("invalid persona name %q: use lowercase letters, digits and hyphens", name)
	}
	source, isBuiltin, err := readSource(name, directory)
	if err != nil {
		return nil, err
	}
	var d document
	if err := decode(source, &d); err != nil {
		return nil, fmt.Errorf("persona %q: %w", name, err)
	}
	p := &d.Persona
	p.Name = name
	if err := d.selectVersions(profile); err != nil {
		return nil, fmt.Errorf("persona %q: versionSets: %w", name, err)
	}

	written := make(map[string]bool)
	if !isBuiltin {
		if err := addKeys(written, source); err != nil {
			return nil, fmt.Errorf("persona %q: %w", name, err)
		}
	}
	if len(bytes.TrimSpace(overrides)) > 0 {
		if err := decode(overrides, p); err != nil {
			return nil, fmt.Errorf("persona %q: overrides: %w", name, err)
		}
		if err := addKeys(written, overrides); err != nil {
			return nil, fmt.Errorf("persona %q: overrides: %w", name, err)
		}
	}
	p.complete(profile, written)
	if err := p.resolve(); err != nil {
		return nil, fmt.Errorf("persona %q: %w", name, err)
	}
	return p, nil
}

// ImplicitFor returns the organization of an installation that selected no
// persona, see Persona.Implicit.
func ImplicitFor(profile *Profile) (*Persona, error) {
	p, err := LoadFor(DefaultTemplate, "", nil, profile)
	if err != nil {
		return nil, err
	}
	p.Implicit = true
	return p, nil
}

// selectVersions applies the version set of the profile. The first set is the
// one in os and versions.
func (d *document) selectVersions(profile *Profile) error {
	if profile == nil || profile.VersionSet < 0 {
		return nil
	}
	selected := profile.VersionSet % (len(d.VersionSets) + 1)
	if selected == 0 {
		return nil
	}
	data, err := yaml.Marshal(&d.VersionSets[selected-1])
	if err != nil {
		return err
	}
	return decode(data, &d.Persona)
}

// addKeys adds the top-level keys of a YAML document.
func addKeys(keys map[string]bool, data []byte) error {
	var fields map[string]any
	if err := yaml.Unmarshal(data, &fields); err != nil {
		return err
	}
	for key := range fields {
		keys[key] = true
	}
	return nil
}

// decode sets the fields present in data and keeps the others.
func decode(data []byte, target any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	err := decoder.Decode(target)
	if errors.Is(err, io.EOF) {
		return errors.New("the document is empty")
	}
	return err
}

func readSource(name, directory string) (data []byte, isBuiltin bool, err error) {
	builtin, builtinErr := builtinFiles.ReadFile("builtin/" + name + fileSuffix)
	custom, customErr := readCustom(name, directory)
	switch {
	case customErr != nil && !errors.Is(customErr, fs.ErrNotExist):
		return nil, false, fmt.Errorf("reading persona %q: %w", name, customErr)
	case builtinErr == nil && customErr == nil:
		return nil, false, fmt.Errorf("persona %q in %s has the name of a built-in persona: rename the file", name, directory)
	case builtinErr == nil:
		return builtin, true, nil
	case customErr == nil:
		return custom, false, nil
	}
	return nil, false, fmt.Errorf("unknown persona %q, available: %s", name, strings.Join(available(directory), ", "))
}

func readCustom(name, directory string) ([]byte, error) {
	if directory == "" {
		return nil, fs.ErrNotExist
	}
	// os.Root keeps links in the directory from leading out of it.
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(name + fileSuffix)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("the file is larger than %d bytes", maxFileBytes)
	}
	return data, nil
}

// available lists the built-in personas and the ones in directory.
func available(directory string) []string {
	names := Names()
	if directory == "" {
		return names
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return names
	}
	for _, entry := range entries {
		name, isYAML := strings.CutSuffix(entry.Name(), fileSuffix)
		if isYAML && !entry.IsDir() && namePattern.MatchString(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// resolve validates the persona and fills the derived fields.
func (p *Persona) resolve() error {
	for _, field := range []struct{ name, value string }{
		{"company", p.Company},
		{"domain", p.Domain},
		{"description", p.Description},
		{"os", p.OS},
		{"hostnamePattern", p.HostnamePattern},
		{"hostRole", p.HostRole},
	} {
		if err := checkText(field.name, field.value, true); err != nil {
			return err
		}
	}
	for _, field := range []struct {
		name, value string
		required    bool
	}{
		{"versions.ssh", p.Versions.SSH, true},
		{"versions.http", p.Versions.HTTP, true},
		{"versions.ftp", p.Versions.FTP, true},
		{"versions.telnet", p.Versions.Telnet, true},
		{"versions.mysql", p.Versions.MySQL, false},
		{"versions.postgresql", p.Versions.PostgreSQL, false},
		{"versions.redis", p.Versions.Redis, false},
		{"versions.mssql", p.Versions.MSSQL, false},
	} {
		if err := checkVersion(field.name, field.value, field.required); err != nil {
			return err
		}
	}
	if strings.HasPrefix(p.Versions.SSH, "SSH-") {
		return errors.New("versions.ssh must not contain the SSH-2.0- prefix")
	}
	// The HTTP decoy reads a header value up to its next colon.
	if strings.Contains(p.Versions.HTTP, ":") {
		return errors.New("versions.http must not contain a colon")
	}

	for _, label := range strings.Split(p.Domain, ".") {
		if !labelPattern.MatchString(label) {
			return fmt.Errorf("domain %q is not a domain name", p.Domain)
		}
	}
	if err := p.resolveHosts(); err != nil {
		return err
	}

	for i, department := range p.Departments {
		if err := checkText(fmt.Sprintf("departments[%d]", i), department, true); err != nil {
			return err
		}
	}
	for i := range p.Employees {
		employee := &p.Employees[i]
		if err := checkText(fmt.Sprintf("employees[%d].name", i), employee.Name, true); err != nil {
			return err
		}
		if err := checkText(fmt.Sprintf("employees[%d].department", i), employee.Department, false); err != nil {
			return err
		}
		if !usernamePattern.MatchString(employee.Username) {
			return fmt.Errorf("employees[%d].username %q is not a user name", i, employee.Username)
		}
		employee.Email = employee.Username + "@" + p.Domain
	}
	return nil
}

func (p *Persona) resolveHosts() error {
	if !strings.Contains(p.HostnamePattern, rolePlaceholder) {
		return fmt.Errorf("hostnamePattern %q must contain %s", p.HostnamePattern, rolePlaceholder)
	}
	p.Hosts = make(map[string]string)
	for _, role := range append([]string{p.HostRole}, p.HostRoles...) {
		if !rolePattern.MatchString(role) {
			return fmt.Errorf("host role %q must be lowercase letters and digits", role)
		}
		host := strings.ReplaceAll(p.HostnamePattern, rolePlaceholder, role)
		if !labelPattern.MatchString(host) {
			return fmt.Errorf("hostnamePattern %q gives the invalid host name %q", p.HostnamePattern, host)
		}
		p.Hosts[role] = host
	}
	p.Hostname = p.Hosts[p.HostRole]
	p.FQDN = p.Hostname + "." + p.Domain
	return nil
}

// checkText accepts one line of printable text. Line breaks would let a value
// add headers or protocol lines, and "{{" would look like an open variable.
func checkText(field, value string, required bool) error {
	switch {
	case strings.TrimSpace(value) == "":
		if required {
			return fmt.Errorf("%s is empty", field)
		}
	case len(value) > maxValueBytes:
		return fmt.Errorf("%s is longer than %d bytes", field, maxValueBytes)
	case strings.Contains(value, "{{"):
		return fmt.Errorf("%s must not contain {{", field)
	case strings.ContainsFunc(value, func(r rune) bool { return !unicode.IsPrint(r) }):
		return fmt.Errorf("%s must be one line of printable text", field)
	}
	return nil
}

// checkVersion also limits the value to ASCII without quotes and backslashes,
// which is safe in a protocol greeting and inside a quoted YAML string.
func checkVersion(field, value string, required bool) error {
	if err := checkText(field, value, required); err != nil {
		return err
	}
	if strings.ContainsFunc(value, func(r rune) bool { return r > unicode.MaxASCII || r == '"' || r == '\\' }) {
		return fmt.Errorf("%s must be ASCII without double quotes and backslashes", field)
	}
	return nil
}

// PromptContext describes the persona to a language model. It is empty for a
// nil persona.
func (p *Persona) PromptContext() string {
	if p == nil {
		return ""
	}
	return fmt.Sprintf("The system is the host %s, runs %s and belongs to %s (%s). %s "+
		"Stay consistent with these facts, also where they differ from the instructions above.",
		p.FQDN, p.OS, p.Company, p.Domain, p.Description)
}
