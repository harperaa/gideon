package infra

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// build parses and renders a spec without its apiVersion line.
func build(t *testing.T, body string) (*Environment, error) {
	t.Helper()
	spec, err := ParseSpec([]byte("apiVersion: v1\n" + body))
	if err != nil {
		return nil, err
	}
	selected, err := spec.LoadPersona(testInstall(t))
	if err != nil {
		return nil, err
	}
	return Render(spec, selected)
}

func mustBuild(t *testing.T, body string) *Environment {
	t.Helper()
	env, err := build(t, body)
	require.NoError(t, err)
	return env
}

func ports(env *Environment) map[string]int {
	result := map[string]int{}
	for _, svc := range env.Services {
		result[svc.Name] = svc.Port
	}
	return result
}

func parsed(t *testing.T, data []byte) parser.GideonServiceConfiguration {
	t.Helper()
	var svc parser.GideonServiceConfiguration
	require.NoError(t, yaml.Unmarshal(data, &svc))
	return svc
}

func TestModules_MatchTheirTemplates(t *testing.T) {
	names := map[string]bool{}
	sources := map[string]bool{}
	for _, module := range Modules() {
		assert.False(t, names[module.Name], module.Name)
		names[module.Name] = true
		sources[module.source] = true
		assert.Regexp(t, entryNamePattern, module.Name)
		assert.NotEmpty(t, module.Description)

		data, err := configurations.Services.ReadFile(module.source)
		require.NoError(t, err)
		svc := parsed(t, data)
		assert.Equal(t, svc.Protocol, module.Protocol, module.Name)
		assert.Equal(t, svc.Address, fmt.Sprintf(":%d", module.Port), module.Name)
	}
	decoys, err := fs.Glob(configurations.Services, "services/decoys/*.yaml")
	require.NoError(t, err)
	for _, source := range decoys {
		assert.True(t, sources[source], "%s is in no module", source)
	}
}

func TestModules_RenderAndValidate(t *testing.T) {
	for _, module := range Modules() {
		t.Run(module.Name, func(t *testing.T) {
			want, err := configurations.Services.ReadFile(module.source)
			require.NoError(t, err)
			assert.Equal(t, string(want), renderModule(t, ModuleSpec{Module: module.Name}, ""), "unchanged without settings")

			for _, name := range append([]string{""}, persona.Names()...) {
				entry := ModuleSpec{Module: module.Name, Port: 20000}
				if module.SupportsBait() {
					entry.Bait = []BaitFile{{Template: "env"}, {Template: "database-dump", Path: "/backup/db-1.sql"}}
				}
				if module.SupportsBanner() && name != "" {
					entry.Banner = "Example 1.2 (test)"
				}
				svc := parsed(t, []byte(renderModule(t, entry, name)))
				assert.Equal(t, ":20000", svc.Address)
				// An environment must work offline.
				assert.Empty(t, svc.Plugin)
				for _, command := range append(svc.Commands, svc.FallbackCommand) {
					assert.NotEqual(t, "LLMHoneypot", command.Plugin)
				}
			}
		})
	}
}

func TestRender_Count(t *testing.T) {
	env := mustBuild(t, `
modules:
  - {module: redis, count: 3}
  - {module: ftp-fileserver, count: 2}
  - {module: ftp-fileserver, name: archive, port: 2200}
`)
	assert.Equal(t, map[string]int{
		"redis-1": 6379, "redis-2": 6380, "redis-3": 6381,
		"ftp-fileserver-1": 2121, "ftp-fileserver-2": 2122, "archive": 2200,
	}, ports(env))
	var passive []string
	for _, svc := range env.Services {
		if svc.Module.Protocol == "ftp" {
			passive = append(passive, parsed(t, svc.Data).FTP.PassivePorts)
		}
	}
	assert.Equal(t, []string{"50000-50019", "50020-50039", "50040-50059"}, passive)
}

func TestRender_PortPlan(t *testing.T) {
	env := mustBuild(t, `
ports:
  basePort: 20000
  services: {ssh-jumphost: 2222}
modules:
  - {module: jenkins}
  - {module: ssh-jumphost}
  - {module: redis, count: 2}
  - {module: mysql, port: 3306}
  - {module: vnc}
`)
	assert.Equal(t, map[string]int{
		"jenkins": 20000, "ssh-jumphost": 2222, "redis-1": 20001, "redis-2": 20002, "mysql": 3306, "vnc": 20003,
	}, ports(env))
	for _, svc := range env.Services {
		assert.Equal(t, fmt.Sprintf(":%d", svc.Port), parsed(t, svc.Data).Address)
	}
}

func TestRender_PortProblems(t *testing.T) {
	for name, test := range map[string]struct{ body, want string }{
		"same port": {
			"modules: [{module: jenkins}, {module: grafana, port: 8080}]", "grafana: port 8080 is already used by jenkins",
		},
		"different protocols": {
			"modules: [{module: redis, port: 5000}, {module: jenkins, port: 5000}]", "port 5000 is already used by redis",
		},
		"count runs into another": {
			"modules: [{module: redis, count: 3, port: 7000}, {module: mysql, port: 7002}]", "port 7002 is already used by redis-3",
		},
		"passive ports": {
			"modules: [{module: ftp-fileserver}, {module: mysql, port: 50007}]", "ftp-fileserver (passive FTP ports)",
		},
		"base port runs into reserved": {
			"ports: {basePort: 2111}\nmodules: [{module: redis, count: 2}]", "redis-2: port 2112 is already used by Prometheus metrics (reserved)",
		},
		"own reserved": {
			"ports: {reserved: [9100]}\nmodules: [{module: redis, port: 9100}]", "ports.reserved",
		},
		"too high": {
			"modules: [{module: redis, count: 2, port: 65535}]", "port 65536 is not between",
		},
		"set twice": {
			"ports: {services: {redis: 7000}}\nmodules: [{module: redis, port: 7001}]", "both modules and ports.services",
		},
		"unknown in the plan": {
			"ports: {services: {nope: 7000}}\nmodules: [{module: redis}]", `no module is called "nope"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := build(t, test.body)
			assert.ErrorContains(t, err, test.want)
		})
	}

	// All conflicts are reported together.
	_, err := build(t, "modules: [{module: redis, port: 2113}, {module: mysql, port: 2114}]")
	require.ErrorContains(t, err, "redis: port 2113")
	require.ErrorContains(t, err, "mysql: port 2114")
}

func TestRender_OperatorPortsAreReserved(t *testing.T) {
	for port := 2112; port <= 2117; port++ {
		_, err := build(t, fmt.Sprintf("modules: [{module: redis, port: %d}]", port))
		assert.ErrorContains(t, err, "(reserved)", port)
	}
	for _, address := range []string{
		parser.DefaultLiveEventsListenAddress, parser.DefaultAnalystChatListenAddress,
		parser.DefaultDetonationAPIListenAddress, parser.DefaultUploadListenAddress,
	} {
		_, port, _ := strings.Cut(address, ":")
		_, err := build(t, "modules: [{module: redis, port: "+port+"}]")
		assert.ErrorContains(t, err, "(reserved)", address)
	}
}

func TestRender_Banner(t *testing.T) {
	jenkins := renderModule(t, ModuleSpec{Module: "jenkins", Banner: "Jetty(12.0.1)"}, "")
	assert.Contains(t, jenkins, "Server: Jetty(12.0.1)")
	assert.NotContains(t, jenkins, "{{.Persona.Software.Jetty}}")
	assert.Equal(t, "Jetty(12.0.1)", parsed(t, []byte(jenkins)).ServerVersion)

	assert.Equal(t, "OpenSSH_9.9", parsed(t, []byte(renderModule(t, ModuleSpec{Module: "ssh-jumphost", Banner: "OpenSSH_9.9"}, "startup"))).ServerVersion)
	assert.Equal(t, "8.4.1", parsed(t, []byte(renderModule(t, ModuleSpec{Module: "mysql", Banner: "8.4.1"}, ""))).Banner)
	assert.Equal(t, "BusyBox v1.36", parsed(t, []byte(renderModule(t, ModuleSpec{Module: "telnet-iot", Banner: "BusyBox v1.36"}, "startup"))).Banner)

	for body, want := range map[string]string{
		"modules: [{module: rdp, banner: x}]":        "no banner that can be replaced",
		"modules: [{module: mcp, banner: x}]":        "no banner that can be replaced",
		"modules: [{module: telnet-iot, banner: x}]": "only shown when the spec has a persona",
		"modules: [{module: grafana, banner: x}]":    "only shown when the spec has a persona",
		`modules: [{module: redis, banner: "a\"b"}]`: "/modules/0/banner",
		`modules: [{module: redis, banner: "a\nb"}]`: "/modules/0/banner",
	} {
		_, err := build(t, body)
		assert.ErrorContains(t, err, want, body)
	}
}

func TestRender_Bait(t *testing.T) {
	env := mustBuild(t, `
modules:
  - module: exposed-files
    bait: [{template: env}]
  - {module: ftp-fileserver, name: files, count: 2}
bait:
  - {template: database-dump, service: files, path: /backups/shop.sql}
  - {template: passwords, service: files}
`)
	web := parsed(t, env.Services[0].Data)
	require.NotEmpty(t, web.Commands)
	first := web.Commands[0]
	assert.Equal(t, "env", first.Bait, "bait wins over the rules of the module")
	assert.Equal(t, []string{"Server: {{.Persona.Software.Apache}}"}, first.Headers)
	for url, want := range map[string]bool{"/.env": true, "/.env?x=1": true, "/aenv": false, "/.env.bak": false, "/x/.env": false} {
		assert.Equal(t, want, regexp.MustCompile(first.RegexStr).MatchString(url), url)
	}

	for _, svc := range env.Services[1:] {
		files := map[string]string{}
		for _, file := range parsed(t, svc.Data).FTP.Files {
			files[file.Path] = file.Bait
		}
		assert.Equal(t, "database-dump", files["/backups/shop.sql"])
		assert.Equal(t, "passwords", files["/passwords.txt"], "the usual name of the template")
		assert.Contains(t, files, "/README.txt", "the files of the module stay")
	}
	assert.Contains(t, env.Canaries, Canary{ID: "shared-vpn", Type: "credential"}, "canaries of the templates are listed")
}

func TestRender_PlacementProblems(t *testing.T) {
	for _, test := range []struct{ body, want string }{
		{"modules: [{module: redis, bait: [{template: env}]}]", "only modules with the protocol http or ftp"},
		{"modules: [{module: jenkins, bait: [{template: nope}]}]", "unknown bait template"},
		{"modules: [{module: jenkins}]\nbait: [{template: env, service: nope}]", "no module is called that"},
		{"modules: [{module: jenkins, bait: [{template: env}, {template: passwords, path: /.env}]}]", "two files have the path /.env"},
		{"modules: [{module: jenkins, bait: [{template: env, path: /a/../../b}]}]", "is not an absolute path"},
		{"modules: [{module: jenkins, bait: [{template: env, path: /./b}]}]", "is not an absolute path"},
		{"modules: [{module: jenkins, bait: [{template: env, path: relative}]}]", "/modules/0/bait/0/path"},
		{"modules: [{module: jenkins, bait: [{template: env, path: \"/a'b\"}]}]", "/modules/0/bait/0/path"},
		{"modules: [{module: ftp-fileserver, bait: [{template: env, path: /README.txt}]}]", "declared more than once"},
		{"modules: [{module: ftp-fileserver, bait: [{template: env, path: /README.txt/x}]}]", "is a file"},
		{"modules: [{module: redis}]\ncanaries: [{id: a, type: url, service: redis, path: /a}]", "only modules with the protocol http or ftp"},
		{"modules: [{module: jenkins}]\ncanaries: [{id: a, label: a, type: url, service: jenkins, path: /a}]", "/canaries/0"},
		{"modules: [{module: jenkins}]\ncanaries: [{label: \"!!\", type: url, service: jenkins, path: /a}]", "does not give a valid ID"},
		{"modules: [{module: jenkins}]\ncanaries: [{id: a, type: url, service: jenkins, path: /a, value: secret}]", "value"},
		{"modules: [{module: jenkins}]\ncanaries: [{id: '{{x}}', type: url, service: jenkins, path: /a}]", "/canaries/0/id"},
		{"modules: [{module: jenkins}]\ncanaries: [{id: a--b, type: url, service: jenkins, path: /a}]", "/canaries/0/id"},
		{"modules: [{module: jenkins}]\ncanaries: [{id: a-, type: url, service: jenkins, path: /a}]", "/canaries/0/id"},
		{"modules: [{module: jenkins}]\ncanaries: [&c {id: a, type: url, service: jenkins, path: /a}, *c]", "placed twice"},
		{"modules: [{module: jenkins}, {module: jenkins, port: 81}]", "two modules are called"},
		{"modules: [{module: redis, count: 2}, {module: mysql, name: redis-1}]", "two services are called"},
		{"modules: [{module: nope}]", "unknown module"},
		{"persona: {name: nobody}\nmodules: [{module: redis}]", "unknown persona"},
		{"persona: {name: startup, overrides: {nope: 1}}\nmodules: [{module: redis}]", "nope"},
	} {
		_, err := build(t, test.body)
		assert.ErrorContains(t, err, test.want, test.body)
	}

	_, err := build(t, `
modules: [{module: jenkins}]
canaries:
  - {id: a, type: url, service: jenkins, path: /a}
  - {id: a, type: api_key, service: jenkins, path: /b}
`)
	assert.ErrorContains(t, err, "has the types url and api_key")

	spec := &Spec{}
	for i := range 11 {
		spec.Modules = append(spec.Modules, ModuleSpec{Module: "redis", Name: fmt.Sprintf("r%d", i), Count: 20, Port: 10000 + 100*i})
	}
	_, err = Render(spec, nil)
	assert.ErrorContains(t, err, "more than 200 services")
	_, err = Render(&Spec{Modules: []ModuleSpec{{Module: "redis", Name: "../../escape"}}}, nil)
	assert.ErrorContains(t, err, "invalid name")
}

// Canaries appear only as references, inside templates that services name.
func TestRender_Canaries(t *testing.T) {
	env := mustBuild(t, `
persona: {name: fintech}
modules:
  - {module: ftp-fileserver, name: files}
  - {module: exposed-files, name: web}
canaries:
  - {id: vpn-login, type: credential, service: files, path: /it/access.txt}
  - {label: "Backup  API (v2)", type: api_key, service: files, path: /it/access.txt}
  - {id: vpn-login, type: credential, service: web, path: /.env.old}
  - {id: shared-report, type: url, service: web, path: /.env.old}
`)
	assert.Equal(t, map[string]string{
		"canaries-1": `# {{.Persona.Company}} - internal use only

vpn-login
  user: {{canary "vpn-login" "user"}}
  password: {{canary "vpn-login" "password"}}

backup-api-v2
  key: {{canary "backup-api-v2"}}
`,
		"canaries-2": `# {{.Persona.Company}} - internal use only

VPN_LOGIN_USER={{canary "vpn-login" "user"}}
VPN_LOGIN_PASSWORD={{canary "vpn-login" "password"}}

SHARED_REPORT_HOST=https://www.{{.Persona.Domain}}
SHARED_REPORT_PATH={{canary "shared-report"}}
`,
	}, env.Templates)
	assert.Equal(t, []Canary{
		// Two are in the .env template that the exposed-files module uses.
		{ID: "app-database", Type: "credential"},
		{ID: "backup-api-v2", Type: "api_key"},
		{ID: "internal-api", Type: "api_key or url"},
		{ID: "shared-report", Type: "url"}, {ID: "vpn-login", Type: "credential"},
	}, env.Canaries)

	files := parsed(t, env.Services[0].Data).FTP.Files
	assert.Contains(t, files, parser.FTPFile{Path: "/it/access.txt", Bait: "canaries-1"})
	assert.Equal(t, "canaries-2", parsed(t, env.Services[1].Data).Commands[0].Bait)

	engine, err := bait.New(bait.Options{Seed: "test", Persona: loadPersona(t, "fintech"), Templates: env.Templates})
	require.NoError(t, err)
	rendered, err := engine.Render("canaries-1")
	require.NoError(t, err)
	assert.Contains(t, rendered.Content, loadPersona(t, "fintech").Company)
	for _, svc := range env.Services {
		assert.NotContains(t, string(svc.Data), "canary \"", "references are only in bait templates")
	}
}

// Canaries that are minted with the listed types and IDs fill every reference.
func TestRender_CanariesMatchTheRegistry(t *testing.T) {
	env := mustBuild(t, `
modules:
  - {module: ftp-fileserver, name: files, bait: [{template: env}]}
canaries:
  - {id: vpn-login, type: credential, service: files, path: /it/access.txt}
  - {label: "Backup  API (v2)", type: api_key, service: files, path: /it/access.txt}
  - {id: shared-report, type: url, service: files, path: /it/access.txt}
`)
	lab := canarytest.New(t)
	engine, err := bait.New(bait.Options{Seed: "test", Templates: env.Templates, Canaries: lab.Registry})
	require.NoError(t, err)

	values := map[string][]string{}
	for _, c := range env.Canaries {
		canaryType, label := c.Type, c.ID
		switch c.ID {
		case "internal-api": // a token of the built-in template
			canaryType = canary.TypeAPIKey
		case "backup-api-v2":
			label = "Backup  API (v2)"
		}
		minted := lab.Mint(canaryType, label)
		assert.Equal(t, c.ID, minted.ID)
		if canaryType == canary.TypeCredential {
			values[c.ID] = []string{minted.Username, minted.Password}
		} else {
			values[c.ID] = []string{minted.Value}
		}
	}
	require.NoError(t, engine.RefreshCanaries())

	for template, ids := range map[string][]string{
		"canaries-1": {"vpn-login", "backup-api-v2", "shared-report"},
		"env":        {"app-database", "internal-api"},
	} {
		file, err := engine.Render(template)
		require.NoError(t, err)
		assert.ElementsMatch(t, ids, file.CanaryIDs, template)
		for _, id := range ids {
			require.NotEmpty(t, values[id], id)
			for _, value := range values[id] {
				assert.Contains(t, file.Content, value, id)
			}
		}
	}
}

// The registry derives the same ID from a label.
func TestLabelID_MatchesTheRegistry(t *testing.T) {
	lab := canarytest.New(t)
	for _, label := range []string{
		"App database", "  AWS -- backup!", "Ünïcode 2", "a_b.c/d", strings.Repeat("a", 62) + " bcd", strings.Repeat("b1 ", 30) + "end",
	} {
		assert.Equal(t, lab.Mint(canary.TypeURL, label).ID, labelID(label), label)
	}
}

func TestLabelID(t *testing.T) {
	for label, want := range map[string]string{
		"App database":                   "app-database",
		"  AWS -- backup!":               "aws-backup",
		strings.Repeat("a", 62) + " bcd": strings.Repeat("a", 62),
		"é":                              "",
	} {
		assert.Equal(t, want, labelID(label), label)
	}
}

func TestParseSpec_Problems(t *testing.T) {
	for name, test := range map[string]struct{ data, want string }{
		"empty":         {"", "empty"},
		"only comments": {"# nothing\n", "empty"},
		"not a mapping": {"- a\n", "invalid spec"},
		"syntax":        {"modules: [", "yaml"},
		"no version":    {"modules: [{module: redis}]", "apiVersion"},
		"other version": {"apiVersion: v2\nmodules: [{module: redis}]", "/apiVersion"},
		"no modules":    {"apiVersion: v1", "modules"},
		"empty modules": {"apiVersion: v1\nmodules: []", "/modules"},
		"unknown field": {"apiVersion: v1\nmodules: [{module: redis, command: id}]", "command"},
		"service file":  {"apiVersion: v1\nprotocol: http\naddress: ':80'", "protocol"},
		"bad count":     {"apiVersion: v1\nmodules: [{module: redis, count: 21}]", "/modules/0/count"},
		"bad port":      {"apiVersion: v1\nmodules: [{module: redis, port: 70000}]", "/modules/0/port"},
		"traversal":     {"apiVersion: v1\nmodules: [{module: redis, name: ../../x}]", "/modules/0/name"},
		"two documents": {"apiVersion: v1\nmodules: [{module: redis}]\n---\na: 1", "single YAML document"},
		"number as key": {"apiVersion: v1\n1: x\nmodules: [{module: redis}]", "invalid spec"},
		"too large":     {strings.Repeat("#", MaxSpecBytes+1), "larger than"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSpec([]byte(test.data))
			assert.ErrorContains(t, err, test.want)
		})
	}
}

func TestExamples_BuildForEveryPersona(t *testing.T) {
	for _, name := range persona.Names() {
		t.Run(name, func(t *testing.T) {
			data, err := Example(name)
			require.NoError(t, err)
			spec, err := ParseSpec(data)
			require.NoError(t, err)
			assert.Equal(t, name, spec.Persona.Name)
			_, err = spec.LoadPersona(nil)
			require.ErrorContains(t, err, "run `gideon init` first")
			selected, err := spec.LoadPersona(testInstall(t))
			require.NoError(t, err)
			env, err := Render(spec, selected)
			require.NoError(t, err)
			assert.NotEmpty(t, env.Templates)
		})
	}
	_, err := Example("../startup")
	assert.ErrorContains(t, err, "available: ")
}

func TestRender_IsDeterministic(t *testing.T) {
	data, err := Example("healthcare")
	require.NoError(t, err)
	render := func() []File {
		spec, err := ParseSpec(data)
		require.NoError(t, err)
		selected, err := spec.LoadPersona(testInstall(t))
		require.NoError(t, err)
		env, err := Render(spec, selected)
		require.NoError(t, err)
		files, err := env.Files("out")
		require.NoError(t, err)
		return files
	}
	want := render()
	for range 10 {
		require.Equal(t, want, render())
	}
}

func TestRender_IgnoresServicesFromTheEnvironment(t *testing.T) {
	t.Setenv("GIDEON_SERVICES_CONFIG", "not JSON")
	assert.Len(t, mustBuild(t, "modules: [{module: redis}]").Services, 1)
}
