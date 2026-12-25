package persona

import (
	"fmt"
	"slices"
	"strings"
)

// DefaultTemplate is the built-in persona that gives the industry when none is
// selected, or when the operator wrote the persona.
const DefaultTemplate = "startup"

// generatedTopLevelDomain follows every generated domain label. It is reserved,
// so no generated domain can belong to anybody. This is the only place that
// decides it.
const generatedTopLevelDomain = "example"

// Profile holds the names that turn an industry template into the organization
// of one installation. It is created on that installation, and is never part of
// the repository.
type Profile struct {
	// Template is the built-in persona the names were made for.
	Template string `json:"template"`

	Company     string `json:"company"`
	DomainLabel string `json:"domainLabel"`
	// HostnamePattern contains {role}, like in a persona file.
	HostnamePattern string `json:"hostnamePattern"`
	// HostRoles are added to those of the template.
	HostRoles   []string          `json:"hosts"`
	Departments []string          `json:"departments"`
	Employees   []ProfileEmployee `json:"employees"`

	// Network is an internal network in CIDR notation, and VersionSet selects
	// one of the version sets of the template.
	Network    string `json:"-"`
	VersionSet int    `json:"-"`
	// Install becomes Persona.Install.
	Install string `json:"-"`
}

// ProfileEmployee is an Employee of a Profile.
type ProfileEmployee struct {
	Name       string `json:"name"`
	Username   string `json:"username"`
	Department string `json:"department"`
}

// Domain returns the full domain.
func (p *Profile) Domain() string {
	return p.DomainLabel + "." + generatedTopLevelDomain
}

// placeholders stand in where an installation has no names yet, for example
// when a configuration is validated before `gideon init`. A decoy never runs
// with them: `gideon run` always opens an identity, and the builder refuses to
// start with a persona that has Placeholder set.
func placeholders() *Profile {
	return &Profile{
		Company:         "Placeholder Company",
		DomainLabel:     "placeholder",
		HostnamePattern: "placeholder-" + rolePlaceholder,
		Employees:       []ProfileEmployee{{Name: "Placeholder Person", Username: "placeholder.person"}},
		Network:         "192.0.2.0/24",
	}
}

// Template is what the repository knows about a built-in persona: the kind of
// organization, but no names.
type Template struct {
	Name        string
	Industry    string
	Description string
	OS          string
	// Departments are hints. The first one administers the systems.
	Departments []string
	// Roles are the roles of the hosts.
	Roles []string
	// CompanyWords are generic words for the industry, such as "Logistics".
	CompanyWords []string
}

// TemplateFor returns the template of a built-in persona, and the default one
// for every other name.
func TemplateFor(name string) (Template, error) {
	if !slices.Contains(Names(), name) {
		name = DefaultTemplate
	}
	source, err := builtinFiles.ReadFile("builtin/" + name + fileSuffix)
	if err != nil {
		return Template{}, err
	}
	var d document
	if err := decode(source, &d); err != nil {
		return Template{}, fmt.Errorf("persona %q: %w", name, err)
	}
	return Template{
		Name:         name,
		Industry:     d.Industry,
		Description:  d.Description,
		OS:           d.OS,
		Departments:  d.Departments,
		Roles:        append([]string{d.HostRole}, d.HostRoles...),
		CompanyWords: d.CompanyWords,
	}, nil
}

// complete fills the fields that the operator did not write. written has the
// top-level keys of the persona file and of the overrides of the operator.
func (p *Persona) complete(profile *Profile, written map[string]bool) {
	if profile == nil {
		profile = placeholders()
		p.Placeholder = !written["company"] || !written["domain"] || !written["hostnamePattern"] || !written["employees"]
	}
	if !written["company"] {
		p.Company = profile.Company
	}
	if !written["domain"] {
		p.Domain = profile.Domain()
	}
	if !written["hostnamePattern"] {
		p.HostnamePattern = profile.HostnamePattern
	}
	if !written["hosts"] {
		for _, role := range profile.HostRoles {
			if role != p.HostRole && !slices.Contains(p.HostRoles, role) {
				p.HostRoles = append(p.HostRoles, role)
			}
		}
	}
	// Names that were made for another industry have departments that do not fit.
	if !written["departments"] && len(profile.Departments) > 0 && (len(p.Departments) == 0 || profile.Template == p.Name) {
		p.Departments = slices.Clone(profile.Departments)
	}
	if !written["employees"] {
		p.Employees = make(People, len(profile.Employees))
		for i, employee := range profile.Employees {
			department := employee.Department
			if len(p.Departments) > 0 && !slices.Contains(p.Departments, department) {
				department = p.Departments[i%len(p.Departments)]
			}
			p.Employees[i] = Employee{Name: employee.Name, Username: employee.Username, Department: department}
		}
	}
	p.Network = profile.Network
	p.Install = profile.Install
}

// GeneratedDomain reports whether domain has the ending of generated domains,
// which nobody can register.
func GeneratedDomain(domain string) bool {
	return strings.HasSuffix(strings.ToLower(domain), "."+generatedTopLevelDomain)
}
