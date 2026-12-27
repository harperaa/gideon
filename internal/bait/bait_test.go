package bait

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

func newEngine(t *testing.T, options Options) *Engine {
	t.Helper()
	e, err := New(options)
	require.NoError(t, err)
	return e
}

func render(t *testing.T, e *Engine, name string) *File {
	t.Helper()
	file, err := e.Render(name)
	require.NoError(t, err)
	return file
}

// renderSource renders a template that is not registered anywhere.
func renderSource(t *testing.T, source string) (string, error) {
	t.Helper()
	file, err := newEngine(t, Options{Seed: "test"}).render(Template{Name: "test", File: "test.txt", source: source})
	if err != nil {
		return "", err
	}
	return file.Content, nil
}

// personas returns every built-in persona, no persona, and one that defines
// only what is required and uses characters that need quoting.
func personas(t *testing.T) map[string]*persona.Persona {
	t.Helper()
	all := map[string]*persona.Persona{"none": nil}
	for _, name := range persona.Names() {
		p, err := persona.Load(name, "", nil)
		require.NoError(t, err)
		all[name] = p
	}
	minimal, err := persona.Load("startup", "", []byte(`
company: "O'Neil, \"Quoted\" \\ Sons"
domain: "example.org"
hosts: []
departments: ["R&D, 'East'"]
employees: []
versions: { mysql: "" }
`))
	require.NoError(t, err)
	all["minimal"] = minimal
	return all
}

var (
	emailPattern = regexp.MustCompile(`[A-Za-z0-9._-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	ipv4Pattern  = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
)

func TestBuiltinTemplates_RenderUnderEveryPersona(t *testing.T) {
	documentation := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	}
	for personaName, p := range personas(t) {
		e := newEngine(t, Options{Seed: "test", Persona: p})
		for _, tmpl := range e.Templates() {
			t.Run(personaName+"/"+tmpl.Name, func(t *testing.T) {
				file := render(t, e, tmpl.Name)
				assert.Equal(t, tmpl.Name, file.Template)
				assert.Equal(t, contentType(tmpl.File), file.ContentType)
				assert.Empty(t, file.CanaryIDs)
				assert.Less(t, len(file.Content), maxFileBytes)
				assert.True(t, strings.HasSuffix(file.Content, "\n") && !strings.HasSuffix(file.Content, "\n\n"), "one line end at the end")
				for _, unwanted := range []string{"<no value>", "{{", "}}", "%!", "<nil>"} {
					assert.NotContains(t, file.Content, unwanted)
				}

				for _, match := range emailPattern.FindAllStringSubmatch(file.Content, -1) {
					domain := match[1]
					own := domain == e.persona.Domain || strings.HasSuffix(domain, "."+e.persona.Domain)
					assert.True(t, own || strings.HasPrefix(domain, "example."), "address %s", match[0])
				}
				for _, match := range ipv4Pattern.FindAllString(file.Content, -1) {
					address, err := netip.ParseAddr(match)
					if err != nil || strings.HasSuffix(match, ".0.0.0") || strings.HasSuffix(match, ".0.0") {
						continue // a browser version
					}
					assert.True(t, documentation[0].Contains(address) || documentation[1].Contains(address) || documentation[2].Contains(address), "address %s", match)
				}
			})
		}
	}
}

func TestBuiltinTemplates_AreValidFiles(t *testing.T) {
	for personaName, p := range personas(t) {
		e := newEngine(t, Options{Seed: "test", Persona: p})
		for _, name := range []string{"docker-config", "actuator-env", "backup-manifest"} {
			assert.True(t, json.Valid([]byte(render(t, e, name).Content)), "%s of %s", name, personaName)
		}
		for _, name := range []string{"kubeconfig", "ci-pipeline"} {
			var document map[string]any
			assert.NoError(t, yaml.Unmarshal([]byte(render(t, e, name).Content), &document), "%s of %s", name, personaName)
		}
		for name, rows := range map[string]int{"customers-csv": 91, "salaries-csv": 33} {
			// The reader also checks that all rows have the same length.
			records, err := csv.NewReader(strings.NewReader(render(t, e, name).Content)).ReadAll()
			require.NoError(t, err, "%s of %s", name, personaName)
			assert.Len(t, records, rows)
		}
	}
}

func TestBuiltinTemplates_List(t *testing.T) {
	e := newEngine(t, Options{Seed: "test"})
	perCategory := map[string]int{}
	for _, tmpl := range e.Templates() {
		perCategory[tmpl.Category]++
	}
	assert.Equal(t, map[string]int{
		"credentials-config": 7, "databases": 2, "documents": 4, "source-devops": 4, "logs-backups": 3, "agent-files": 12,
	}, perCategory)

	files, err := filepath.Glob("templates/*/*" + fileSuffix)
	require.NoError(t, err)
	assert.Len(t, files, len(builtin), "every file is listed")
	assert.Equal(t, "env", e.Templates()[0].Name)
}

func TestSeed(t *testing.T) {
	contents := func(options Options) map[string]string {
		e := newEngine(t, options)
		all := map[string]string{}
		for _, tmpl := range e.Templates() {
			all[tmpl.Name] = render(t, e, tmpl.Name).Content
		}
		return all
	}
	first := contents(Options{Seed: "one"})
	assert.Equal(t, first, contents(Options{Seed: "one"}), "the same seed gives the same files")

	other, random1, random2 := contents(Options{Seed: "two"}), contents(Options{}), contents(Options{})
	for name := range first {
		assert.NotEqual(t, first[name], other[name], name)
		assert.NotEqual(t, random1[name], random2[name], name)
	}

	// A value depends on its label only, not on the file or its position.
	assert.Contains(t, first["env"], newEngine(t, Options{Seed: "one"}).fakePassword("redis"))

	e := newEngine(t, Options{Seed: "one"})
	assert.False(t, e.random)
	assert.True(t, newEngine(t, Options{}).random)
	assert.Same(t, render(t, e, "env"), render(t, e, "env"), "rendered once")
}

// Without a persona, the names are those of the installation, or come from the
// seed. No fixed name is left.
func TestFallbackPersona(t *testing.T) {
	one, two := newEngine(t, Options{Seed: "one"}).persona, newEngine(t, Options{Seed: "two"}).persona
	assert.NotEqual(t, one.Company, two.Company)
	assert.NotEqual(t, one.Domain, two.Domain)
	assert.False(t, one.Placeholder)
	assert.Equal(t, one, newEngine(t, Options{Seed: "one"}).persona)

	template, err := persona.TemplateFor(persona.DefaultTemplate)
	require.NoError(t, err)
	profile := persona.Invent(rand.New(rand.NewPCG(1, 2)).IntN, template)
	assert.Equal(t, profile.Company, newEngine(t, Options{Seed: "one", Profile: profile}).persona.Company)
}

func TestMarkers(t *testing.T) {
	e := newEngine(t, Options{Seed: "test"})
	for i := range 200 {
		label := strings.Repeat("x", i)
		// The digit 0 is not part of the base32 alphabet of real key IDs.
		assert.Regexp(t, `^AKIA[A-Z2-7]{8}0EXAMPLE$`, e.fakeAWSKey(label))
		assert.Regexp(t, `^[A-Za-z0-9+/]{30}EXAMPLEKEY$`, e.fakeAWSSecret(label))
		// The last six characters of a real token are a checksum, at most
		// 4294967295 in base62, so they start with a digit up to 4.
		assert.Regexp(t, `^ghp_[A-Za-z0-9]{29}EXAMPLE$`, e.fakeGitHubToken(label))
		assert.Regexp(t, `^[A-Za-z0-9]{25}EXAMPLE$`, e.fakeToken(label))
		assert.Regexp(t, `^\$2y\$10\$[A-Za-z0-9./]{46}EXAMPLE$`, e.fakePasswordHash(label))
		assert.Regexp(t, `^[A-Z][a-z]+-[A-Za-z0-9]{5}-example$`, e.fakePassword(label))
		assert.Regexp(t, `^svc-[a-z]+-example$`, e.fakeUser(label))
	}

	parts := strings.Split(e.fakeJWT("ci"), ".")
	require.Len(t, parts, 3)
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	assert.Contains(t, string(header), `"kid":"EXAMPLE"`)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	assert.True(t, json.Valid(payload), string(payload))
	assert.True(t, strings.HasSuffix(parts[2], Marker))

	for _, kind := range []string{"OPENSSH", "RSA"} {
		key, err := e.fakePrivateKey(kind, "deploy")
		require.NoError(t, err)
		block, rest := pem.Decode([]byte(key))
		require.NotNil(t, block)
		assert.Empty(t, rest)
		assert.Equal(t, kind+" PRIVATE KEY", block.Type)
		assert.Contains(t, string(block.Bytes[:40]), MarkerKey)
		_, err = ssh.ParseRawPrivateKey([]byte(key))
		assert.Error(t, err, "the key must not be usable")
	}
	_, err = e.fakePrivateKey("DSA")
	assert.Error(t, err)
	block, _ := pem.Decode([]byte(e.fakeCertificate("ca")))
	require.NotNil(t, block)
	assert.Contains(t, string(block.Bytes[:40]), MarkerKey)
}

// The words of passwords and users come from no list, and every installation has
// its own regions.
func TestGeneratedWordsAndRegions(t *testing.T) {
	e := newEngine(t, Options{Seed: "test"})
	passwords, users := map[string]bool{}, map[string]bool{}
	const count = 300
	for i := range count {
		label := strconv.Itoa(i)
		word, _, _ := strings.Cut(e.fakePassword(label), "-")
		assert.Regexp(t, `^[A-Z][a-z]+$`, word)
		passwords[word], users[e.fakeUser(label)] = true, true
	}
	assert.Greater(t, len(passwords), count*9/10)
	assert.Greater(t, len(users), count*9/10)

	seen := map[string]bool{}
	for i := range 100 {
		e := newEngine(t, Options{Seed: strconv.Itoa(i)})
		assert.Equal(t, e.region(""), e.region(""))
		assert.NotEqual(t, e.region(""), e.region("backup"))
		seen[e.region("")] = true
	}
	assert.Greater(t, len(seen), 8)
}

// Every value in the files that looks like a secret has its marker.
func TestBuiltinTemplates_SecretsHaveMarkers(t *testing.T) {
	secret := regexp.MustCompile(`(?i)(?:password|_pass|secret|token|_key|key_id|auth)["' ]*(?:=|:|', ')\s*["']?([^\s"']{12,})`)
	e := newEngine(t, Options{Seed: "test"})
	found := 0
	for _, tmpl := range e.Templates() {
		for _, match := range secret.FindAllStringSubmatch(render(t, e, tmpl.Name).Content, -1) {
			value := strings.TrimPrefix(match[1], "base64:")
			if strings.HasPrefix(value, "$") || strings.HasPrefix(value, "session") {
				continue // a reference to a variable, or a log line
			}
			if decoded, err := base64.StdEncoding.DecodeString(value); err == nil && !strings.Contains(value, Marker) {
				value = string(decoded)
			}
			assert.Contains(t, strings.ToUpper(value), Marker, "%s: %s", tmpl.Name, match[0])
			found++
		}
	}
	assert.Greater(t, found, 20)

	// The templates themselves contain no secrets, only calls.
	files, err := filepath.Glob("templates/*/*" + fileSuffix)
	require.NoError(t, err)
	for _, name := range files {
		source, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.NotRegexp(t, `AKIA|ghp_|BEGIN [A-Z ]*KEY|\$2y\$|[A-Za-z0-9+/]{40}`, string(source), name)
	}
}

func TestLimits(t *testing.T) {
	for name, test := range map[string]struct{ source, want string }{
		"large file":           {`{{range seq 10000}}` + strings.Repeat("x", 100) + `{{end}}`, "larger than"},
		"large value":          {`{{printf "%300000d" 1}}`, "larger than"},
		"growing value":        {`{{$s := "x"}}{{range seq 100}}{{$s = print $s $s}}{{end}}x`, "larger than"},
		"growing encoding":     {`{{$s := "xxxx"}}{{range seq 1000}}{{$s = base64 $s}}{{end}}x`, "larger than"},
		"empty loop":           {`{{range 1000000000}}{{end}}x`, "steps"},
		"nested empty loops":   {`{{range seq 10000}}{{range seq 10000}}{{end}}{{end}}x`, "steps"},
		"loop with continue":   {`{{range 1000000000}}{{continue}}{{end}}x`, "steps"},
		"loop inside branches": {`{{if true}}{{with 1}}{{range 1000000000}}{{end}}{{end}}{{end}}x`, "steps"},
		"generated items":      {`{{range seq 2000}}{{$p := people 100}}{{end}}x`, "steps"},
		"recursion":            {`{{define "a"}}{{template "a"}}{{end}}{{template "a"}}`, ""},
		"too many people":      {`{{people 101}}`, "from 0 to 100"},
		"too long sequence":    {`{{seq 10001}}`, "from 0 to 10000"},
		"negative count":       {`{{seq -1}}`, "from 0 to 10000"},
		"too long hex":         {`{{hex "a" 129}}`, "1 to 128"},
		"invalid number range": {`{{number "a" 5 1}}`, "ascending range"},
		"date out of range":    {`{{date "2006" 99999999}}`, "out of range"},
		"minutes out of range": {`{{date "2006" 0 99999999999}}`, "out of range"},
		"nothing to pick":      {`{{pick "a"}}`, "nothing to pick"},
		"empty file":           {" \n", "empty"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := renderSource(t, test.source)
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.want)
		})
	}
}

func TestFunctions(t *testing.T) {
	p := newEngine(t, Options{Seed: "test"}).persona
	for source, want := range map[string]string{
		`{{csv "a,b"}} {{csv "plain"}} {{csv "say \"hi\""}}`:              `"a,b" plain "say ""hi"""`,
		`{{sqlString "O'Neil \\"}}`:                                       `'O''Neil \\'`,
		`{{html "<b>"}}`:                                                  `&lt;b&gt;`,
		`{{money "a" 1234567 1234567}} {{money "a" 12 12}}`:               `1,234,567 12`,
		`{{range $i := seq 3}}{{add $i 1}}{{end}}`:                        `123`,
		`{{base64 "a"}}{{println "b"}}`:                                   "YQ==b\n",
		`{{range words "a b"}}[{{.}}]{{end}}`:                             `[a][b]`,
		`{{slug}}.example {{host "db"}} {{len departments}}`:              p.Domain + " " + p.Hosts["db"] + " 4",
		`{{host "unlisted"}}`:                                             strings.ReplaceAll(p.HostnamePattern, "{role}", "unlisted"),
		`{{admin.Email}} {{len (people 30)}} {{len (contacts 100)}}`:      p.Employees[0].Email + " 30 100",
		`{{len (hex "a" 7)}} {{.Persona.Company}} {{.Persona.Hosts.web}}`: "7 " + p.Company + " " + p.Hosts["web"],
	} {
		content, err := renderSource(t, source)
		require.NoError(t, err, source)
		assert.Equal(t, want, content, source)
	}

	people := newEngine(t, Options{Seed: "test"}).people(maxPeople)
	require.Len(t, people, maxPeople)
	usernames := map[string]bool{}
	for _, person := range people {
		usernames[person.Username] = true
		assert.NotEmpty(t, person.Department)
	}
	assert.Len(t, usernames, maxPeople, "user names are unique")
}

// Templates have no way to reach files, the environment, the network or
// programs, and mistakes are errors.
func TestRestrictedFunctions(t *testing.T) {
	for _, source := range []string{
		`{{env "PATH"}}`, `{{getenv "PATH"}}`, `{{readFile "/etc/hosts"}}`, `{{include "x"}}`, `{{exec "id"}}`,
		`{{http "http://example.com"}}`, `{{call .Persona.Company}}`, `{{js "x"}}`, `{{urlquery "x"}}`,
		`{{.Persona.Missing}}`, `{{.Missing}}`, `{{template "other"}}`, `{{range}}`,
	} {
		_, err := renderSource(t, source)
		assert.Error(t, err, source)
	}

	// A new function has to be added here deliberately.
	names := make([]string, 0)
	for name := range (&rendering{engine: newEngine(t, Options{})}).functions() {
		names = append(names, name)
	}
	assert.ElementsMatch(t, []string{
		"fakeAWSKey", "fakeAWSSecret", "fakePassword", "fakePasswordHash", "fakeToken", "fakeGitHubToken", "fakeJWT",
		"fakePrivateKey", "fakeCertificate", "canary",
		"admin", "people", "contacts", "departments", "host", "slug", "region",
		"hex", "docIP", "phone", "number", "money", "pick", "date", "seq", "add",
		"base64", "sqlString", "csv", "words", "print", "println", "printf", "html",
		"call", "js", "urlquery",
	}, names)
}

func TestTemplatesDirectory(t *testing.T) {
	write := func(files map[string]string) string {
		dir := t.TempDir()
		for name, content := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
		}
		return dir
	}

	e := newEngine(t, Options{Seed: "test", TemplatesDirectory: write(map[string]string{
		"vpn-users.csv.tmpl": "name\n{{range people 2}}{{.Name}}\n{{end}}",
		"notes.tmpl":         "{{.Persona.Company}}",
		"README.md":          "{{ignored",
	})})
	file := render(t, e, "vpn-users.csv")
	assert.Equal(t, "name\n"+e.persona.Employees[0].Name+"\n"+e.persona.Employees[1].Name+"\n", file.Content)
	assert.Equal(t, "text/csv; charset=utf-8", file.ContentType)
	assert.Equal(t, e.persona.Company, render(t, e, "notes").Content)
	templates := e.Templates()
	assert.Equal(t, []string{"notes", "vpn-users.csv"}, []string{templates[len(builtin)].Name, templates[len(builtin)+1].Name})
	assert.Equal(t, CategoryOperator, templates[len(builtin)].Category)

	for name, test := range map[string]struct {
		files map[string]string
		want  string
	}{
		"syntax error":   {map[string]string{"a.tmpl": "{{if}}"}, "missing value for if"},
		"unknown value":  {map[string]string{"a.tmpl": "{{.Persona.Nope}}"}, "Nope"},
		"built-in name":  {map[string]string{"env.tmpl": "x"}, "built-in template"},
		"invalid name":   {map[string]string{"My File.tmpl": "x"}, "not a valid name"},
		"large template": {map[string]string{"a.tmpl": strings.Repeat("x", maxFileBytes+1)}, "larger than"},
	} {
		_, err := New(Options{TemplatesDirectory: write(test.files)})
		assert.ErrorContains(t, err, test.want, name)
	}

	_, err := New(Options{TemplatesDirectory: filepath.Join(t.TempDir(), "missing")})
	assert.Error(t, err)

	// A link must not lead out of the directory, and only files are read.
	outside := filepath.Join(write(map[string]string{"outside.txt": "private"}), "outside.txt")
	linked := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(linked, "a.tmpl")))
	_, err = New(Options{TemplatesDirectory: linked})
	assert.Error(t, err)
	nested := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(nested, "a.tmpl"), 0o700))
	_, err = New(Options{TemplatesDirectory: nested})
	assert.ErrorContains(t, err, "not a regular file")
}

func TestUnknownTemplate(t *testing.T) {
	_, err := newEngine(t, Options{}).Render("nope")
	assert.ErrorContains(t, err, `unknown bait template "nope", available: access-log, `)
}

func TestContentType(t *testing.T) {
	for file, want := range map[string]string{
		"a.json": "application/json", "a.csv": "text/csv; charset=utf-8", "a.html": "text/html; charset=utf-8",
		"a.xml": "application/xml", "a.yml": "application/yaml", "a.sql": "application/sql",
		"wp-config.php": "text/plain; charset=utf-8", ".env": "text/plain; charset=utf-8",
	} {
		assert.Equal(t, want, contentType(file), file)
	}
}

type fakeResolver struct {
	value string
	err   error
	asked []string
}

func (f *fakeResolver) ResolveCanary(id string, field CanaryField) (string, bool, error) {
	f.asked = append(f.asked, id+"/"+string(field))
	return f.value, id != "unused", f.err
}

func TestCanary(t *testing.T) {
	const source = `{{canary "one"}} {{canary "one" "user"}} {{canary "two" "password"}} {{canary "unused"}}`

	// Without a resolver every canary is a placeholder.
	content, err := renderSource(t, source)
	require.NoError(t, err)
	assert.Regexp(t, `^\w{25}EXAMPLE svc-[a-z]+-example [A-Z][a-z]+-\w{16}-example \w{25}EXAMPLE$`, content)

	resolver := &fakeResolver{value: "resolved"}
	file, err := newEngine(t, Options{Seed: "test", Canaries: resolver}).render(Template{Name: "test", source: source})
	require.NoError(t, err)
	assert.Regexp(t, `^resolved resolved resolved \w{25}EXAMPLE$`, file.Content)
	assert.Equal(t, []string{"one/token", "one/user", "two/password", "unused/token"}, resolver.asked)
	assert.Equal(t, []string{"one", "two"}, file.CanaryIDs)
	assert.Equal(t, map[string]string{"bait_template": "test", "canary_id": "one,two"}, file.Metadata())

	for _, bad := range []*fakeResolver{
		{value: ""}, {value: "two\nlines"}, {value: strings.Repeat("x", maxCanaryBytes+1)}, {err: errors.New("resolver failed")},
	} {
		_, err := newEngine(t, Options{Canaries: bad}).render(Template{Name: "test", source: source})
		assert.Error(t, err)
	}
	for _, source := range []string{`{{canary}}`, `{{canary "Not Valid"}}`, `{{canary "a" "other"}}`, `{{canary "a" "user" "password"}}`} {
		_, err := renderSource(t, source)
		assert.Error(t, err, source)
	}
}

func TestCanary_CompleteURL(t *testing.T) {
	const source = `{{canary "one" "url"}} {{canary "unused" "url"}}`
	resolver := &fakeResolver{value: "/share/resolved"}
	e := newEngine(t, Options{Seed: "test", Canaries: resolver})
	file, err := e.render(Template{Name: "test", source: source})
	require.NoError(t, err)
	base := "https://www." + e.persona.Domain
	assert.Equal(t, base, e.BaseURL())
	active, placeholder, _ := strings.Cut(file.Content, " ")
	assert.Equal(t, base+"/share/resolved", active)
	assert.Regexp(t, `^/share/[a-z0-9]{24}$`, strings.TrimPrefix(placeholder, base))
	assert.Equal(t, []string{"one/url", "unused/url"}, resolver.asked)
	assert.Equal(t, []string{"one"}, file.CanaryIDs)

	e.persona.Placeholder = true
	assert.Empty(t, e.BaseURL())
}

// shapingResolver has no value for a canary, and still knows its shape.
type shapingResolver struct {
	fakeResolver
	shape Shape
}

func (s *shapingResolver) CanaryShape(string) Shape { return s.shape }

func TestCanary_PlaceholderHasTheShape(t *testing.T) {
	for shape, want := range map[Shape]string{
		"":               `^\w{25}EXAMPLE$`,
		ShapeToken:       `^\w{25}EXAMPLE$`,
		ShapeAWSKey:      `^AKIA[A-Z2-7]{8}0EXAMPLE$`,
		ShapeGitHubToken: `^ghp_[A-Za-z0-9]{29}EXAMPLE$`,
		ShapeSecretKey:   `^sk_prod_[A-Za-z0-9]{24}EXAMPLE$`,
		ShapePassword:    `^[A-Z][a-z]+-[A-Za-z0-9]{16}-example$`,
		ShapePath:        `^/share/[a-z0-9]{24}$`,
	} {
		e := newEngine(t, Options{Seed: "test", Canaries: &shapingResolver{shape: shape}})
		file, err := e.render(Template{Name: "test", source: `{{canary "unused"}}`})
		require.NoError(t, err)
		assert.Regexp(t, want, file.Content, "shape %q", shape)
		assert.Empty(t, file.CanaryIDs)
	}
	first := func(alphabet string, n int) string { return strings.Repeat(alphabet[:1], n) }
	assert.Equal(t, "svc-backup-example", EncodeUser(first))
}

func TestUseCanaries_RendersAgain(t *testing.T) {
	var none *File
	assert.Nil(t, none.Current())

	e := newEngine(t, Options{Seed: "test"})
	placeholder, plain := render(t, e, "env"), render(t, e, "git-config")
	assert.Same(t, placeholder, placeholder.Current())
	assert.Empty(t, placeholder.CanaryIDs)

	resolver := &fakeResolver{value: "resolved"}
	require.NoError(t, e.UseCanaries(resolver))
	active := placeholder.Current()
	assert.Contains(t, active.Content, "DB_PASSWORD=resolved")
	assert.Contains(t, active.CanaryIDs, "app-database")
	assert.Same(t, active, render(t, e, "env"))
	assert.Same(t, active, active.Current())
	assert.Same(t, plain, plain.Current(), "a file without canaries stays as it is")

	// A failure keeps the last good content.
	resolver.err = errors.New("resolver failed")
	require.ErrorContains(t, e.RefreshCanaries(), "resolver failed")
	assert.Same(t, active, placeholder.Current())

	require.NoError(t, e.UseCanaries(nil))
	assert.Equal(t, placeholder.Content, active.Current().Content)
	assert.Empty(t, active.Current().CanaryIDs)
}

// secretResolver decides about the secrets, and records them.
type secretResolver struct {
	fakeResolver
	added map[string]string
}

func (*secretResolver) SecretSeed(function, label string) [sha256.Size]byte {
	return sha256.Sum256([]byte(function + "/" + label))
}

func (s *secretResolver) AddSecret(function, label, value, template string) {
	s.added[function] = template + "|" + label + "|" + value
}

// A function for a new kind of secret must be recognizable too.
func TestSecretSource_GetsEverySecret(t *testing.T) {
	e := newEngine(t, Options{Seed: "test"})
	resolver := &secretResolver{added: map[string]string{}}
	require.NoError(t, e.UseCanaries(resolver))
	found := 0
	for name := range (&rendering{engine: e}).functions() {
		if !strings.HasPrefix(name, "fake") {
			continue
		}
		found++
		source, label := `{{`+name+` "RSA" "a"}}`, "RSA/a"
		file, err := e.render(Template{Name: "test", source: source})
		require.NoError(t, err, name)
		assert.Equal(t, "test|"+label+"|"+file.Content, resolver.added[name])

		other, err := newEngine(t, Options{Seed: "other", Canaries: resolver}).render(Template{Name: "test", source: source})
		require.NoError(t, err)
		if name != "fakeJWT" { // it names the organization, which comes from the seed
			assert.Equal(t, file.Content, other.Content, "%s does not depend on the seed", name)
		}
		plain, err := newEngine(t, Options{Seed: "test"}).render(Template{Name: "test", source: source})
		require.NoError(t, err)
		assert.NotEqual(t, file.Content, plain.Content, name)
	}
	assert.Equal(t, 9, found)
}

// promptingResolver adds a line to files, unless it is empty.
type promptingResolver struct {
	secretResolver
	line string
}

func (p *promptingResolver) FilePrompt(string) string { return p.line }

func TestPromptSource(t *testing.T) {
	const line = "synthetic line"
	templates := map[string]string{"notes": "note", "secret": `{{fakeToken "a"}}`}
	plain := newEngine(t, Options{Seed: "test", Templates: templates})
	e := newEngine(t, Options{Seed: "test", Templates: templates})
	silent := newEngine(t, Options{Seed: "test", Templates: templates})
	before := map[string]*File{}
	for _, template := range e.Templates() {
		before[template.Name] = render(t, e, template.Name)
	}
	resolver := func(line string) *promptingResolver {
		return &promptingResolver{
			secretResolver: secretResolver{fakeResolver: fakeResolver{value: "resolved"}, added: map[string]string{}},
			line:           line,
		}
	}
	require.NoError(t, e.UseCanaries(resolver(line)))
	require.NoError(t, silent.UseCanaries(resolver("")))

	for name, file := range before {
		content := file.Current().Content
		comment, ok := promptComments[name]
		if !ok {
			assert.NotContains(t, content, line, name)
			continue
		}
		assert.Equal(t, render(t, silent, name).Content+"\n"+comment+line+"\n", content, name)
		assert.NotContains(t, render(t, plain, name).Content, line, name)
	}
	for name := range promptComments {
		assert.Contains(t, before, name, "a built-in template")
	}
}

func TestMetadata(t *testing.T) {
	var none *File
	assert.Nil(t, none.Metadata())
	assert.Equal(t, map[string]string{"bait_template": "env"}, (&File{Template: "env"}).Metadata())
}

func TestRender_Concurrently(t *testing.T) {
	e := newEngine(t, Options{Seed: "test"})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for _, tmpl := range builtin {
				_, err := e.Render(tmpl.Name)
				assert.NoError(t, err)
			}
			e.WarnRandomSeed()
		})
	}
	wg.Wait()
}
