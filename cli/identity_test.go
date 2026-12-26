package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func execIdentity(cmd *cobra.Command, args ...string) (string, error) {
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// emptyInstallation points the commands at a machine without an identity.
func emptyInstallation(t *testing.T) (directory string) {
	t.Helper()
	dir := t.TempDir()
	core, services := rootConfCore, rootConfServices
	rootConfCore, rootConfServices = filepath.Join(dir, "missing.yaml"), filepath.Join(dir, "services")
	t.Cleanup(func() { rootConfCore, rootConfServices = core, services })
	directory = filepath.Join(dir, "identity")
	t.Setenv("GIDEON_IDENTITY_DIRECTORY", directory)
	for _, name := range []string{identity.SeedEnv, "GIDEON_ANALYST_ENABLED", "GIDEON_PERSONA_NAME", "GIDEON_BAIT_SEED"} {
		t.Setenv(name, "")
	}
	return directory
}

func seedText(t *testing.T, directory string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(directory, "install.seed"))
	require.NoError(t, err)
	return strings.TrimSpace(string(data))
}

func TestIdentity_Commands(t *testing.T) {
	for _, path := range [][]string{{"init"}, {"identity", "show"}, {"identity", "regenerate"}, {"identity", "reseed"}} {
		cmd, _, err := rootCmd.Find(path)
		require.NoError(t, err)
		assert.Equal(t, path[len(path)-1], cmd.Name())
	}
	directory := emptyInstallation(t)

	_, err := execIdentity(newIdentityCmd(), "show")
	require.ErrorIs(t, err, identity.ErrNotInitialized)
	_, err = execIdentity(newIdentityCmd(), "reseed", "--confirm")
	require.ErrorIs(t, err, identity.ErrNotInitialized)

	out, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Contains(t, out, "Created the identity")
	seed := seedText(t, directory)
	install, err := readInstall()
	require.NoError(t, err)
	company := install.Profile().Company
	require.NoError(t, install.Close())
	assert.NotContains(t, out, company, "only `identity show` prints names")

	out, err = execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Contains(t, out, "nothing was replaced")
	assert.Equal(t, seed, seedText(t, directory))

	t.Setenv("GIDEON_PERSONA_NAME", "healthcare")
	shown, err := execIdentity(newIdentityCmd(), "show")
	require.NoError(t, err)
	assert.Contains(t, shown, company)
	assert.Contains(t, shown, "Persona in use")
	assert.Contains(t, shown, "derived from the install seed")
	assert.NotContains(t, shown, strings.TrimPrefix(seed, "v1:"))
	t.Setenv("GIDEON_PERSONA_NAME", "")

	_, err = execIdentity(newIdentityCmd(), "reseed")
	require.ErrorContains(t, err, "--confirm")
	assert.Equal(t, seed, seedText(t, directory))

	running, err := identity.Open(context.Background(), identity.Options{Directory: directory, Create: true})
	require.NoError(t, err)
	_, err = execIdentity(newIdentityCmd(), "reseed", "--confirm")
	require.ErrorIs(t, err, identity.ErrRunning)
	out, err = execIdentity(newInitCmd())
	require.NoError(t, err, "init is harmless while gideon runs")
	assert.Contains(t, out, "nothing was replaced")
	require.NoError(t, running.Close())

	out, err = execIdentity(newIdentityCmd(), "reseed", "--confirm")
	require.NoError(t, err)
	assert.Contains(t, out, "Replaced the identity")
	assert.Contains(t, out, "canaries and generated files that are already placed refer to the old identity")
	assert.NotEqual(t, seed, seedText(t, directory))
	assert.NotContains(t, out, strings.TrimPrefix(seedText(t, directory), "v1:"))

	help, err := execIdentity(newIdentityCmd())
	require.NoError(t, err)
	assert.Contains(t, help, "reseed")
}

func TestIdentity_InvalidSettings(t *testing.T) {
	emptyInstallation(t)
	t.Setenv("GIDEON_LOGGING_DEBUG", "maybe")
	for _, cmd := range []*cobra.Command{newInitCmd(), newIdentityShowCmd()} {
		_, err := execIdentity(cmd)
		assert.ErrorContains(t, err, "GIDEON_LOGGING_DEBUG")
	}
	_, err := execIdentity(newIdentityReseedCmd(), "--confirm")
	assert.ErrorContains(t, err, "GIDEON_LOGGING_DEBUG")

	t.Setenv("GIDEON_LOGGING_DEBUG", "")
	t.Setenv(identity.SeedEnv, "short")
	_, err = execIdentity(newInitCmd())
	assert.ErrorContains(t, err, identity.SeedEnv)
}

const syntheticNames = `{"company":"Aaaa Bbbb","domainLabel":"aaaa-bbbb","hostnamePattern":"ab-{role}-01","hosts":[],` +
	`"departments":["Dept One","Dept Two","Dept Three"],"employees":[` +
	`{"name":"Aa Aaa","username":"a.aaa","department":"Dept One"},{"name":"Bb Bbb","username":"b.bbb","department":"Dept Two"},` +
	`{"name":"Cc Ccc","username":"c.ccc","department":"Dept Three"},{"name":"Dd Ddd","username":"d.ddd","department":"Dept One"}]}`

// useModel enables a language model that always invents the same names, and
// returns the requests it got.
func useModel(t *testing.T) *[]string {
	t.Helper()
	names, err := json.Marshal(syntheticNames)
	require.NoError(t, err)
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` + string(names) + `}}`))
	}))
	t.Cleanup(server.Close)
	t.Setenv("GIDEON_ANALYST_ENABLED", "true")
	t.Setenv("GIDEON_ANALYST_PROVIDER", "local")
	t.Setenv("GIDEON_ANALYST_HOST", server.URL)
	return &bodies
}

// The names come from the language model of the operator, with one request.
func TestInit_AsksTheOperatorModel(t *testing.T) {
	directory := emptyInstallation(t)
	requests := useModel(t)
	out, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Contains(t, out, "Names: language model")
	assert.NotContains(t, out, "Aaaa")
	shown, err := execIdentity(newIdentityCmd(), "show")
	require.NoError(t, err)
	assert.Contains(t, shown, "Aaaa Bbbb")
	_, err = execIdentity(newInitCmd())
	require.NoError(t, err)
	require.Len(t, *requests, 1)
	assert.NotContains(t, (*requests)[0], strings.TrimPrefix(seedText(t, directory), "v1:"))
}

// useGateway enables an OpenAI-compatible model that rejects response_format
// and gives the replies in order. It returns the number of requests.
func useGateway(t *testing.T, replies ...string) *int {
	t.Helper()
	requests, next := 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), `"response_format"`) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"unknown field response_format"}}`))
			return
		}
		if next == len(replies) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		content, _ := json.Marshal(replies[next])
		next++
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":` + string(content) + `}}]}`))
	}))
	t.Cleanup(server.Close)
	t.Setenv("GIDEON_ANALYST_ENABLED", "true")
	t.Setenv("GIDEON_ANALYST_PROVIDER", "openai")
	t.Setenv("GIDEON_ANALYST_HOST", server.URL+"/v1/chat/completions")
	t.Setenv("GIDEON_ANALYST_MODEL", "synthetic-model")
	t.Setenv("GIDEON_ANALYST_API_KEY", "synthetic-key")
	return &requests
}

// The request without response_format does not count as the retry for an answer
// that is not valid.
func TestInit_ResponseFormatIsRejected(t *testing.T) {
	emptyInstallation(t)
	requests := useGateway(t, "Aaaa Bbbb is a good name.", "Here it is:\n"+syntheticNames+"\nDone.")
	level := log.GetLevel()
	log.SetLevel(log.DebugLevel)
	hook := logtest.NewGlobal()
	t.Cleanup(func() {
		log.SetLevel(level)
		log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
	})
	out, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Contains(t, out, "Names: language model")
	assert.Equal(t, 3, *requests)
	var logged strings.Builder
	for _, entry := range hook.AllEntries() {
		logged.WriteString(entry.Message + "\n")
	}
	assert.Equal(t, 1, strings.Count(logged.String(), "provider rejected response_format"))
	assert.NotContains(t, logged.String(), "Aaaa")
}

func TestIdentity_ShowsWhyTheModelFailed(t *testing.T) {
	emptyInstallation(t)
	useGateway(t, "Aaaa", "Aaaa", "Aaaa", syntheticNames+syntheticNames)
	out, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Contains(t, out, "gave no usable names: no JSON object")
	shown, err := execIdentity(newIdentityCmd(), "show")
	require.NoError(t, err)
	assert.Regexp(t, `Fallback reason: +no JSON object`, shown)
	assert.NotContains(t, out+shown, "Aaaa")
	_, err = execIdentity(newIdentityCmd(), "regenerate", "--llm")
	require.ErrorContains(t, err, "nothing was changed: multiple objects")
}

func TestIdentity_Regenerate(t *testing.T) {
	directory := emptyInstallation(t)
	_, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	seed := seedText(t, directory)
	names := func() string {
		data, err := os.ReadFile(filepath.Join(directory, "identity.json"))
		require.NoError(t, err)
		return string(data)
	}
	before := names()

	_, err = execIdentity(newIdentityCmd(), "regenerate")
	require.ErrorContains(t, err, "--llm")
	_, err = execIdentity(newIdentityCmd(), "regenerate", "--llm")
	require.ErrorIs(t, err, identity.ErrNoModel)

	requests := useModel(t)
	running, err := identity.Open(context.Background(), identity.Options{Directory: directory, Create: true})
	require.NoError(t, err)
	_, err = execIdentity(newIdentityCmd(), "regenerate", "--llm")
	require.ErrorIs(t, err, identity.ErrRunning)
	require.NoError(t, running.Close())
	assert.Empty(t, *requests)
	assert.Equal(t, before, names())

	out, err := execIdentity(newIdentityCmd(), "regenerate", "--llm")
	require.NoError(t, err)
	assert.Contains(t, out, "Aaaa Bbbb")
	assert.Contains(t, out, "(llm)")
	assert.Contains(t, out, "canaries that are already placed")
	assert.Len(t, *requests, 1)
	assert.Equal(t, seed, seedText(t, directory))
	shown, err := execIdentity(newIdentityCmd(), "show")
	require.NoError(t, err)
	assert.Contains(t, shown, "(llm)")
	assert.Contains(t, shown, "Aaaa Bbbb")
}

// ownPersona writes a persona that has all names itself, and selects it.
func ownPersona(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "own.yaml"), []byte(`company: Eeee Ffff
domain: eeee.test
description: A small company.
os: "Ubuntu 24.04.1 LTS"
hostnamePattern: "ef-{role}-01"
hostRole: app
employees:
  - {name: Ee Eee, username: e.eee}
versions:
  ssh: "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
  http: "nginx/1.24.0 (Ubuntu)"
  ftp: "(vsFTPd 3.0.5)"
  telnet: "Ubuntu 24.04.1 LTS"
  mysql: "8.0.39-0ubuntu0.24.04.2"
`), 0o600))
	t.Setenv("GIDEON_PERSONA_DIRECTORY", dir)
	t.Setenv("GIDEON_PERSONA_NAME", "own")
}

func TestIdentity_OwnNames(t *testing.T) {
	emptyInstallation(t)
	ownPersona(t)
	requests := useModel(t)
	_, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Empty(t, *requests, "nobody needs invented names")
	shown, err := execIdentity(newIdentityCmd(), "show")
	require.NoError(t, err)
	assert.Contains(t, shown, "your persona (overrides)")
	_, err = execIdentity(newIdentityCmd(), "regenerate", "--llm")
	require.ErrorContains(t, err, "would not be used")
	assert.Empty(t, *requests)
}

// The start says that the names are weak, but the log never has them.
func TestRun_WarnsAboutNames(t *testing.T) {
	for name, test := range map[string]struct {
		prepare          func(t *testing.T)
		fallback, domain bool
	}{
		"derived names":  {func(*testing.T) {}, true, true},
		"language model": {func(t *testing.T) { useModel(t) }, false, true},
		"own names":      {ownPersona, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			emptyInstallation(t)
			t.Setenv("GIDEON_SERVICES_CONFIG", "")
			require.NoError(t, os.MkdirAll(rootConfServices, 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(rootConfServices, "http.yaml"),
				[]byte("apiVersion: v1\nprotocol: http\naddress: 127.0.0.1:0\ncommands: [{regex: '.*', handler: ok}]\n"), 0o600))
			test.prepare(t)
			hook := logtest.NewGlobal()
			t.Cleanup(func() { log.StandardLogger().ReplaceHooks(make(log.LevelHooks)) })
			signals := make(chan os.Signal, 1)
			signals <- syscall.SIGTERM
			testShutdownCh = signals
			defer func() { testShutdownCh = nil }()
			require.NoError(t, runGideon(runCmd, nil))

			var text strings.Builder
			for _, entry := range hook.AllEntries() {
				text.WriteString(entry.Message + "\n")
			}
			assert.Equal(t, test.fallback, strings.Contains(text.String(), "The decoys use fallback names"))
			assert.Equal(t, test.domain, strings.Contains(text.String(), "reserved ending"))
			install, err := readInstall()
			require.NoError(t, err)
			defer install.Close()
			profile := install.Profile()
			for _, secret := range []string{profile.Company, profile.DomainLabel, profile.Employees[0].Name, "Eeee"} {
				assert.NotContains(t, text.String(), secret)
			}
		})
	}
}

func TestIdentityModel_IncompleteSettings(t *testing.T) {
	assert.Nil(t, identityModel(parser.Analyst{Provider: "openai", Host: "http://127.0.0.1:1"}), "not enabled")
	assert.Nil(t, identityModel(parser.Analyst{Enabled: true, Provider: "none"}), "no model")
	model := identityModel(parser.Analyst{Enabled: true, Provider: "openai"})
	require.NotNil(t, model)
	_, err := model(context.Background(), "", "")
	assert.ErrorContains(t, err, "requires a host")
}

// The key of the canaries is independent: they stay valid after a reseed.
func TestReseed_KeepsCanaries(t *testing.T) {
	registryPath := useRegistry(t)
	emptyInstallation(t)
	_, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	_, err = execCanary("mint", "--type", "api_key", "--label", "internal-api")
	require.NoError(t, err)
	value := func() string {
		key, err := canary.KeyFromEnv()
		require.NoError(t, err)
		registry, err := canary.Open(registryPath, key)
		require.NoError(t, err)
		defer registry.Close()
		text, found, err := registry.ResolveCanary("internal-api", bait.CanaryToken)
		require.NoError(t, err)
		require.True(t, found)
		return text
	}
	before := value()
	_, err = execIdentity(newIdentityCmd(), "reseed", "--confirm")
	require.NoError(t, err)
	assert.Equal(t, before, value())
}

// serveNames runs gideon with a persona, and returns what a client receives
// from a page with persona variables and from a bait file.
func serveNames(t *testing.T) (page, file string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	require.NoError(t, os.WriteFile(filepath.Join(rootConfServices, "http.yaml"), []byte(`apiVersion: v1
protocol: http
address: "`+address+`"
commands:
  - {regex: "^/staff$", bait: employee-directory, statusCode: 200}
  - regex: ".*"
    statusCode: 200
    handler: "{{.Persona.Company}}|{{.Persona.FQDN}}|{{.Persona.Hosts.db}}|{{.Persona.Employees}}|{{.Persona.Admin.Email}}|{{.Persona.Network}}"
`), 0o600))

	signals, done := make(chan os.Signal, 1), make(chan error, 1)
	testShutdownCh = signals
	defer func() { testShutdownCh = nil }()
	go func() { done <- runGideon(runCmd, nil) }()

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(path string) string {
		for range 600 {
			response, err := client.Get("http://" + address + path)
			if err == nil {
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				require.NoError(t, err)
				return string(body)
			}
			select {
			case err := <-done:
				require.FailNow(t, "gideon stopped", "%v", err)
			case <-time.After(50 * time.Millisecond):
			}
		}
		require.FailNow(t, "gideon does not answer")
		return ""
	}
	page, file = get("/"), get("/staff")
	signals <- syscall.SIGTERM
	require.NoError(t, <-done)
	return page, file
}

// Whatever happens to the identity, a client never sees the placeholders that
// stand in while a configuration is validated.
func TestRun_NeverServesPlaceholders(t *testing.T) {
	readOnly := func(t *testing.T, dir string) {
		t.Helper()
		if os.Geteuid() == 0 {
			t.Skip("root ignores permissions")
		}
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
	}
	initialize := func(t *testing.T) {
		t.Helper()
		_, err := execIdentity(newInitCmd())
		require.NoError(t, err)
	}
	for name, prepare := range map[string]func(t *testing.T, directory string){
		"first start": func(*testing.T, string) {},
		"model is down": func(t *testing.T, _ string) {
			t.Setenv("GIDEON_ANALYST_ENABLED", "true")
			t.Setenv("GIDEON_ANALYST_PROVIDER", "local")
			t.Setenv("GIDEON_ANALYST_HOST", "http://127.0.0.1:1")
		},
		"names are missing": func(t *testing.T, directory string) {
			initialize(t)
			require.NoError(t, os.Remove(filepath.Join(directory, "identity.json")))
		},
		"seed is missing": func(t *testing.T, directory string) {
			initialize(t)
			require.NoError(t, os.Remove(filepath.Join(directory, "install.seed")))
		},
		"read-only and empty": func(t *testing.T, directory string) {
			require.NoError(t, os.Mkdir(directory, 0o700))
			readOnly(t, directory)
		},
		"read-only parent": func(t *testing.T, directory string) {
			t.Setenv("GIDEON_IDENTITY_DIRECTORY", filepath.Join(directory, "identity"))
			require.NoError(t, os.Mkdir(directory, 0o700))
			readOnly(t, directory)
		},
		"read-only with a seed from the environment": func(t *testing.T, directory string) {
			t.Setenv(identity.SeedEnv, strings.Repeat("0123456789abcdef", 4))
			require.NoError(t, os.Mkdir(directory, 0o700))
			readOnly(t, directory)
		},
		"read-only without names": func(t *testing.T, directory string) {
			initialize(t)
			require.NoError(t, os.Remove(filepath.Join(directory, "identity.json")))
			readOnly(t, directory)
		},
		"read-only and complete": func(t *testing.T, directory string) {
			initialize(t)
			readOnly(t, directory)
		},
	} {
		t.Run(name, func(t *testing.T) {
			directory := emptyInstallation(t)
			t.Setenv("GIDEON_SERVICES_CONFIG", "")
			t.Setenv("GIDEON_PERSONA_NAME", "healthcare")
			require.NoError(t, os.Mkdir(rootConfServices, 0o700))
			prepare(t, directory)

			page, file := serveNames(t)
			for _, text := range []string{page, file} {
				assert.NotContains(t, strings.ToLower(text), "placeholder")
				assert.NotContains(t, text, "192.0.2.")
			}
			fields := strings.Split(page, "|")
			require.Len(t, fields, 6)
			for _, field := range fields {
				assert.NotEmpty(t, field)
			}
			assert.Contains(t, file, fields[0], "the bait file has the same company")
		})
	}
}

// A damaged identity stops the start instead of being replaced.
func TestRun_RefusesADamagedIdentity(t *testing.T) {
	for _, name := range []string{"install.seed", "identity.json"} {
		directory := emptyInstallation(t)
		_, err := execIdentity(newInitCmd())
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(directory, name), []byte("damaged"), 0o600))
		assert.ErrorContains(t, runGideon(runCmd, nil), name+" is damaged")
	}
}

func TestRun_CreatesTheIdentity(t *testing.T) {
	directory := emptyInstallation(t)
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	require.NoError(t, os.MkdirAll(rootConfServices, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(rootConfServices, "http.yaml"),
		[]byte("apiVersion: v1\nprotocol: http\naddress: 127.0.0.1:0\ncommands: [{regex: '.*', handler: ok}]\n"), 0o600))
	require.NoError(t, runValidate(rootConfCore, rootConfServices))
	_, err := os.Stat(directory)
	require.ErrorIs(t, err, os.ErrNotExist, "validate creates nothing")

	start := func() {
		signals := make(chan os.Signal, 1)
		signals <- syscall.SIGTERM
		testShutdownCh = signals
		defer func() { testShutdownCh = nil }()
		require.NoError(t, runGideon(runCmd, nil))
	}
	start()
	seed := seedText(t, directory)
	start()
	assert.Equal(t, seed, seedText(t, directory))

	_, err = execIdentity(newIdentityCmd(), "reseed", "--confirm")
	assert.NoError(t, err, "the lock ends with the run")
}
