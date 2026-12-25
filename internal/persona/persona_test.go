package persona

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const customPersona = `
company: "Example Clinic"
domain: "clinic.example"
description: "A clinic."
os: "Example OS 1"
hostnamePattern: "{role}-01"
hostRole: "front"
employees: []
versions: { ssh: "OpenSSH_9.0", http: "nginx/1.24.0", ftp: "(vsFTPd 3.0.5)", telnet: "Example OS 1" }
`

func mustLoad(t *testing.T, name, directory, overrides string) *Persona {
	t.Helper()
	p, err := Load(name, directory, []byte(overrides))
	require.NoError(t, err)
	return p
}

func writePersona(t *testing.T, name, content string) (directory string) {
	t.Helper()
	directory = t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(directory, name+".yaml"), []byte(content), 0o600))
	return directory
}

// variables returns every variable below data in template notation.
func variables(path string, data map[string]any) []string {
	var found []string
	for key, value := range data {
		if group, isGroup := value.(map[string]any); isGroup {
			found = append(found, variables(path+"."+key, group)...)
		} else {
			found = append(found, "{{"+path+"."+key+"}}")
		}
	}
	return found
}

func TestBuiltins(t *testing.T) {
	require.Equal(t, []string{"crypto-exchange", "ecommerce", "fintech", "healthcare", "manufacturing", "startup"}, Names())
	for _, name := range Names() {
		t.Run(name, func(t *testing.T) {
			industry, err := TemplateFor(name)
			require.NoError(t, err)
			assert.Equal(t, name, industry.Name)
			assert.NotEmpty(t, industry.Industry)
			assert.True(t, mustLoad(t, name, "", "").Placeholder, "the repository has no names")

			p, err := LoadFor(name, "", nil, Invent(picker(1), industry))
			require.NoError(t, err)
			assert.False(t, p.Placeholder)
			assert.Equal(t, name, p.Name)
			assert.True(t, strings.HasSuffix(p.Domain, ".example"), "the domain must be reserved: %s", p.Domain)
			assert.Equal(t, p.Hostname+"."+p.Domain, p.FQDN)
			assert.Greater(t, len(p.Hosts), 1)
			assert.NotEmpty(t, p.Departments)
			require.NotEmpty(t, p.Employees)
			for _, employee := range p.Employees {
				assert.Contains(t, p.Departments, employee.Department)
				assert.Equal(t, employee.Username+"@"+p.Domain, employee.Email)
			}
			assert.Contains(t, p.PromptContext(), p.Company)

			// Every variable has a value, and text/template agrees with Render.
			p.Network = "10.1.2.0/24"
			for _, variable := range variables("", p.TemplateData()) {
				got, err := p.Render(variable)
				require.NoError(t, err)
				assert.NotEmpty(t, got)
				var want strings.Builder
				require.NoError(t, template.Must(template.New("").Option("missingkey=error").Parse(variable)).Execute(&want, p.TemplateData()))
				assert.Equal(t, want.String(), got, variable)
			}
		})
	}
}

func TestLoad_Overrides(t *testing.T) {
	original := mustLoad(t, "startup", "", "")
	p := mustLoad(t, "startup", "", `
company: "Example Ltd"
domain: "ltd.example"
hosts: [mail]
versions:
  redis: 7.0
`)
	assert.Equal(t, "Example Ltd", p.Company)
	assert.Equal(t, "placeholder-app.ltd.example", p.FQDN)
	assert.Equal(t, map[string]string{"app": "placeholder-app", "mail": "placeholder-mail"}, p.Hosts)
	assert.Equal(t, "placeholder.person@ltd.example", p.Employees[0].Email)
	assert.Equal(t, "7.0", p.Versions.Redis, "a number keeps its notation")
	assert.Equal(t, original.Versions.SSH, p.Versions.SSH)
	assert.Equal(t, original.OS, p.OS)
}

func TestLoad_Custom(t *testing.T) {
	directory := writePersona(t, "clinic", customPersona)
	p := mustLoad(t, "clinic", directory, "")
	assert.Equal(t, "front-01.clinic.example", p.FQDN)

	// The built-in personas stay available, also when the directory is missing.
	mustLoad(t, "startup", directory, "")
	mustLoad(t, "startup", filepath.Join(directory, "missing"), "")

	_, err := Load("clinics", directory, nil)
	require.ErrorContains(t, err, `unknown persona "clinics"`)
	assert.ErrorContains(t, err, "startup, clinic")
	_, err = Load("clinic", filepath.Join(directory, "missing"), nil)
	assert.ErrorContains(t, err, `unknown persona "clinic"`)

	shadowing := writePersona(t, "startup", customPersona)
	_, err = Load("startup", shadowing, nil)
	assert.ErrorContains(t, err, "name of a built-in persona")

	large := writePersona(t, "clinic", customPersona+strings.Repeat("#", maxFileBytes))
	_, err = Load("clinic", large, nil)
	assert.ErrorContains(t, err, "larger than")
}

func TestLoad_StaysInDirectory(t *testing.T) {
	outside := filepath.Join(writePersona(t, "clinic", customPersona), "clinic.yaml")
	directory := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(directory, "linked.yaml")))
	_, err := Load("linked", directory, nil)
	require.Error(t, err)

	for _, name := range []string{"", "../clinic", "a/b", "Startup", "clinic.yaml", "-x"} {
		_, err := Load(name, directory, nil)
		assert.ErrorContains(t, err, "invalid persona name", name)
	}
}

func TestLoad_Invalid(t *testing.T) {
	for name, test := range map[string]struct{ overrides, want string }{
		"unknown field":        {`compny: "x"`, "compny"},
		"not a mapping":        {`text`, "overrides"},
		"empty company":        {`company: ""`, "company is empty"},
		"line break":           {`company: "a\r\nb"`, "one line of printable text"},
		"nested variable":      {`description: "{{.Persona.Company}}"`, "must not contain {{"},
		"too long":             {`description: "` + strings.Repeat("a", maxValueBytes+1) + `"`, "longer than"},
		"domain":               {`domain: "not a domain"`, "is not a domain name"},
		"pattern without role": {`hostnamePattern: "host"`, "must contain {role}"},
		"pattern with dot":     {`hostnamePattern: "{role}.x"`, "invalid host name"},
		"role":                 {`hosts: ["my-db"]`, "host role"},
		"department":           {`departments: [""]`, "departments[0] is empty"},
		"employee name":        {`employees: [{username: "a"}]`, "employees[0].name is empty"},
		"employee department":  {`employees: [{name: "A", username: "a", department: "a\nb"}]`, "employees[0].department"},
		"employee username":    {`employees: [{name: "A", username: "a b"}]`, "is not a user name"},
		"empty version":        {`versions: {ssh: ""}`, "versions.ssh is empty"},
		"version with quote":   {`versions: {ftp: 'a"b'}`, "ASCII without double quotes"},
		"ssh prefix":           {`versions: {ssh: "SSH-2.0-OpenSSH_9.0"}`, "SSH-2.0- prefix"},
		"http colon":           {`versions: {http: "a:b"}`, "must not contain a colon"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load("startup", "", []byte(test.overrides))
			assert.ErrorContains(t, err, test.want)
		})
	}

	_, err := Load("clinic", writePersona(t, "clinic", ""), nil)
	assert.ErrorContains(t, err, "the document is empty")
}

func TestRender(t *testing.T) {
	p, err := LoadFor("startup", "", nil, &Profile{
		Template: "startup", Company: "Placeholder Labs", DomainLabel: "labs", HostnamePattern: "{role}-prod-01",
		Departments: []string{"Engineering"},
		Employees: []ProfileEmployee{
			{Name: "Placeholder One", Username: "one", Department: "Engineering"},
			{Name: "Placeholder Two", Username: "two", Department: "Engineering"},
		},
	})
	require.NoError(t, err)
	for name, test := range map[string]struct{ text, want string }{
		"no variable":      {"plain $1 {role}", "plain $1 {role}"},
		"value":            {"Welcome to {{.Persona.Company}}!", "Welcome to Placeholder Labs!"},
		"spaces":           {"{{ .Persona.Hostname }}", "app-prod-01"},
		"several":          {"{{.Persona.Versions.SSH}} on {{.Persona.OS}}", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5 on Ubuntu 24.04.1 LTS"},
		"list":             {"{{.Persona.Users}}", "one, two"},
		"people":           {"{{.Persona.Employees}}", "Placeholder One, Placeholder Two"},
		"host":             {"{{.Persona.Hosts.db}}", "db-prod-01"},
		"admin":            {"{{.Persona.Admin.Email}}", "one@labs.example"},
		"other templates":  {"{{ 7*7 }} {{.Values.x}} {{ user.persona }} {% x %}", "{{ 7*7 }} {{.Values.x}} {{ user.persona }} {% x %}"},
		"template at edge": {"{{x}}{{.Persona.Domain}}{{y}}", "{{x}}labs.example{{y}}"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := p.Render(test.text)
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestRender_Errors(t *testing.T) {
	p := mustLoad(t, "clinic", writePersona(t, "clinic", customPersona), "")
	for _, text := range []string{
		"{{.Persona}}",
		"{{.Persona.Compny}}",
		"{{.Persona.Company.Name}}",
		"{{.Persona.Versions}}",
		"{{.Persona.Versions.SMTP}}",
		"{{.Persona.Versions.MySQL}}", // not set in this persona
		"{{.Persona.Employees}}",      // none in this persona
		"{{.persona.Company}}",
		"{{Persona.Company}}",
		"{{.Persona.Company",
		"{{- .Persona.Company -}}",
		"{{.Persona.Company | printf \"%s\"}}",
		"{{index .Persona.Hosts \"front\"}}",
		"{{range .Persona.Users}}x{{end}}",
		"{{.Persona.Company " + strings.Repeat("é", 100),
	} {
		assert.True(t, HasReference(text), text)
		_, err := p.Render(text)
		assert.Error(t, err, text)
	}
}

func TestTemplateData_IsIndependent(t *testing.T) {
	p := mustLoad(t, "startup", "", "")
	data := p.TemplateData()["Persona"].(map[string]any)
	data["Company"] = "changed"
	data["Employees"].(People)[0].Name = "changed"
	data["Hosts"].(map[string]any)["db"] = "changed"
	assert.Equal(t, mustLoad(t, "startup", "", ""), p)
}

func TestVersions_ForPort(t *testing.T) {
	versions := mustLoad(t, "startup", "", "").Versions
	assert.Equal(t, versions.MySQL, versions.ForPort("3306"))
	assert.Equal(t, versions.PostgreSQL, versions.ForPort("5432"))
	assert.Equal(t, versions.Redis, versions.ForPort("6379"))
	assert.Equal(t, versions.MSSQL, versions.ForPort("1433"))
	assert.Empty(t, versions.ForPort("3389"))
}

func TestPromptContext_NilPersona(t *testing.T) {
	var p *Persona
	assert.Empty(t, p.PromptContext())
}
