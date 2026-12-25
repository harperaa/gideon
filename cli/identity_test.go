package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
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
	for _, path := range [][]string{{"init"}, {"identity", "show"}, {"identity", "reseed"}} {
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

// The names come from the language model of the operator, with one request.
func TestInit_AsksTheOperatorModel(t *testing.T) {
	directory := emptyInstallation(t)
	names, err := json.Marshal(`{"company":"Aaaa Bbbb","domainLabel":"aaaa-bbbb","hostnamePattern":"ab-{role}-01","hosts":[],` +
		`"departments":["Dept One","Dept Two","Dept Three"],"employees":[` +
		`{"name":"Aa Aaa","username":"a.aaa","department":"Dept One"},{"name":"Bb Bbb","username":"b.bbb","department":"Dept Two"},` +
		`{"name":"Cc Ccc","username":"c.ccc","department":"Dept Three"},{"name":"Dd Ddd","username":"d.ddd","department":"Dept One"}]}`)
	require.NoError(t, err)
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` + string(names) + `}}`))
	}))
	defer server.Close()
	t.Setenv("GIDEON_ANALYST_ENABLED", "true")
	t.Setenv("GIDEON_ANALYST_PROVIDER", "local")
	t.Setenv("GIDEON_ANALYST_HOST", server.URL)

	out, err := execIdentity(newInitCmd())
	require.NoError(t, err)
	assert.Contains(t, out, "Names: language model")
	assert.NotContains(t, out, "Aaaa")
	shown, err := execIdentity(newIdentityCmd(), "show")
	require.NoError(t, err)
	assert.Contains(t, shown, "Aaaa Bbbb")
	_, err = execIdentity(newInitCmd())
	require.NoError(t, err)
	require.Len(t, bodies, 1)
	assert.NotContains(t, bodies[0], strings.TrimPrefix(seedText(t, directory), "v1:"))
}

func TestIdentityModel_IncompleteSettings(t *testing.T) {
	assert.Nil(t, identityModel(parser.Analyst{Provider: "openai", Host: "http://127.0.0.1:1"}), "not enabled")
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
