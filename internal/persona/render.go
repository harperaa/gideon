package persona

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var (
	// referencePattern finds everything that is meant to be a persona variable,
	// including misspelled and unfinished ones. Other "{{" text, such as a
	// template that a decoy shows on purpose, does not match.
	// The other namespaces are common words, so only their exact names count.
	referencePattern = regexp.MustCompile(`(?i:\{\{(?:[^{}]*[^\w)\]{}])?\.persona\b|\{\{-?\s*persona\.)|\{\{-?\s*\.(?:Install|Clock|Request|Reply)\b`)
	// variablePattern is the only accepted form.
	variablePattern = regexp.MustCompile(`^\{\{\s*\.(Persona|Install|Clock|Request|Reply)\.([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*)\s*\}\}`)
)

// maxQuotedRunes bounds how much of a configuration string an error repeats.
const maxQuotedRunes = 60

// HasReference reports whether text contains a variable, valid or not.
func HasReference(text string) bool {
	return strings.Contains(text, "{{") && referencePattern.MatchString(text)
}

// Render replaces every "{{.Persona.X}}" and "{{.Install.X}}" variable in text,
// which must come from the configuration. A variable that is unknown, empty or
// malformed is an error. Substituted values are not searched again, and all
// other text is kept. So are the variables that Live fills later, after a check
// that they exist.
func (p *Persona) Render(text string) (string, error) {
	if !HasReference(text) {
		return text, nil
	}
	data := p.TemplateData()
	var out strings.Builder
	for {
		location := referencePattern.FindStringIndex(text)
		if location == nil {
			out.WriteString(text)
			return out.String(), nil
		}
		out.WriteString(text[:location[0]])
		text = text[location[0]:]

		match := variablePattern.FindStringSubmatch(text)
		if match == nil {
			return "", fmt.Errorf("%q is not a persona variable: write {{.Persona.Name}} without functions or pipes", excerpt(text))
		}
		var value string
		var err error
		switch namespace, path := match[1], match[2]; namespace {
		case "Persona":
			value, err = lookup(data, "Persona."+path)
		case "Install":
			value, err = p.installValue(path)
		default:
			value, err = match[0], checkLive(namespace, path)
		}
		if err != nil {
			return "", err
		}
		out.WriteString(value)
		text = text[len(match[0]):]
	}
}

func excerpt(text string) string {
	if runes := []rune(text); len(runes) > maxQuotedRunes {
		return string(runes[:maxQuotedRunes]) + "..."
	}
	return text
}

func lookup(data map[string]any, path string) (string, error) {
	var current any = data
	for _, key := range strings.Split(path, ".") {
		group, isGroup := current.(map[string]any)
		if !isGroup {
			return "", fmt.Errorf("unknown persona variable {{.%s}}", path)
		}
		value, found := group[key]
		if !found {
			return "", fmt.Errorf("unknown persona variable {{.%s}}, available here: %s", path, strings.Join(slices.Sorted(maps.Keys(group)), ", "))
		}
		current = value
	}
	if group, isGroup := current.(map[string]any); isGroup {
		return "", fmt.Errorf("persona variable {{.%s}} is a group, use one of its fields: %s", path, strings.Join(slices.Sorted(maps.Keys(group)), ", "))
	}
	value := fmt.Sprint(current)
	if value == "" {
		return "", fmt.Errorf("persona variable {{.%s}} has no value in this persona", path)
	}
	return value, nil
}

// TemplateData returns the persona under the key "Persona", in the form that
// text/template expects: {{.Persona.Company}}, {{.Persona.Versions.SSH}},
// {{range .Persona.Employees}}{{.Email}}{{end}}. Every call returns a new map.
func (p *Persona) TemplateData() map[string]any {
	hosts := make(map[string]any, len(p.Hosts))
	for role, host := range p.Hosts {
		hosts[role] = host
	}
	users := make(List, len(p.Employees))
	for i, employee := range p.Employees {
		users[i] = employee.Username
	}
	// The first employee administers the systems.
	var admin Employee
	if len(p.Employees) > 0 {
		admin = p.Employees[0]
	}
	return map[string]any{"Persona": map[string]any{
		"Name":        p.Name,
		"Company":     p.Company,
		"Domain":      p.Domain,
		"Description": p.Description,
		"OS":          p.OS,
		"Hostname":    p.Hostname,
		"FQDN":        p.FQDN,
		"Hosts":       hosts,
		"Network":     p.Network,
		"Departments": slices.Clone(p.Departments),
		"Employees":   slices.Clone(p.Employees),
		"Users":       users,
		"Admin": map[string]any{
			"Name":       admin.Name,
			"Username":   admin.Username,
			"Email":      admin.Email,
			"Department": admin.Department,
		},
		"Versions": map[string]any{
			"SSH":        p.Versions.SSH,
			"HTTP":       p.Versions.HTTP,
			"FTP":        p.Versions.FTP,
			"Telnet":     p.Versions.Telnet,
			"MySQL":      p.Versions.MySQL,
			"PostgreSQL": p.Versions.PostgreSQL,
			"Redis":      p.Versions.Redis,
			"MSSQL":      p.Versions.MSSQL,
		},
		"Kernel":   p.kernelData(),
		"Software": p.software(),
		"Slug":     p.slug(),
		"HTML":     p.escaped(escapeHTML),
		"JSON":     p.escaped(escapeJSON),
	}}
}
