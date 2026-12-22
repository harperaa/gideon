package scaffold

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// Register the protocol and plugin validators.
	_ "github.com/harperaa/gideon/v3/internal/plugins"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/FTP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/HTTP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/SSH"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/TCP"
	_ "github.com/harperaa/gideon/v3/internal/protocols/strategies/TELNET"
)

func loadAndValidate(t *testing.T, dir string) ([]parser.GideonServiceConfiguration, parser.ValidateResult) {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	services, err := parser.Init("", dir).ReadConfigurationsServices()
	require.NoError(t, err)
	return services, parser.Validate(services, nil)
}

func mustFind(t *testing.T, name string) Profile {
	t.Helper()
	profile, err := Find(name)
	require.NoError(t, err)
	return profile
}

func TestProfiles_WriteValidStaticServices(t *testing.T) {
	require.Len(t, Profiles(), 4)
	for _, profile := range Profiles() {
		t.Run(profile.Name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "new", "services")
			files, err := profile.Write(dir, false)
			require.NoError(t, err)
			assert.Equal(t, profile.Files(), files)
			assert.NotEmpty(t, profile.Description)

			services, result := loadAndValidate(t, dir)
			assert.Len(t, services, len(files))
			assert.Zero(t, result.TotalErrors, "%+v", result.Results)
			for _, svc := range services {
				// A scaffold must work offline: no profile may call an LLM.
				assert.Empty(t, svc.Plugin, svc.Filename)
				for _, command := range append(svc.Commands, svc.FallbackCommand) {
					assert.NotEqual(t, "LLMHoneypot", command.Plugin, svc.Filename)
				}
			}
		})
	}
}

// Writing every profile to one directory must not produce port collisions.
func TestProfiles_CanBeCombined(t *testing.T) {
	dir := t.TempDir()
	total := 0
	for _, profile := range Profiles() {
		files, err := profile.Write(dir, false)
		require.NoError(t, err)
		total += len(files)
	}
	services, result := loadAndValidate(t, dir)
	assert.Len(t, services, total)
	assert.Zero(t, result.TotalErrors, "%+v", result.Results)
}

// Every content pack file must be clean and reachable through a profile.
func TestContentPack_HasNoWarningsAndIsUsed(t *testing.T) {
	used := map[string]bool{}
	for _, profile := range Profiles() {
		for _, source := range profile.sources {
			used[source] = true
		}
	}
	sources, err := fs.Glob(configurations.Services, "services/decoys/*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, sources)
	for _, source := range sources {
		assert.True(t, used[source], "%s is in no profile", source)
	}

	_, result := loadAndValidate(t, "../../configurations/services/decoys")
	assert.Zero(t, result.TotalErrors, "%+v", result.Results)
	assert.Zero(t, result.TotalWarnings, "%+v", result.Results)
}

func TestFind_UnknownProfile(t *testing.T) {
	for _, name := range []string{"", "nope", "../web-stack", "WEB-STACK"} {
		_, err := Find(name)
		assert.ErrorContains(t, err, "web-stack, database, devops, enterprise")
	}
}

func TestWrite_RefusesToOverwriteWithoutForce(t *testing.T) {
	dir := t.TempDir()
	profile := mustFind(t, "database")
	target := filepath.Join(dir, "tcp-3306.yaml")
	require.NoError(t, os.WriteFile(target, []byte("mine"), 0o600))

	_, err := profile.Write(dir, false)
	require.ErrorContains(t, err, "tcp-3306.yaml")
	require.ErrorContains(t, err, "--force")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "a refused scaffold must not write anything")
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "mine", string(got))

	_, err = profile.Write(dir, true)
	require.NoError(t, err)
	got, err = os.ReadFile(target)
	require.NoError(t, err)
	want, err := configurations.Services.ReadFile("services/tcp-3306.yaml")
	require.NoError(t, err)
	assert.Equal(t, string(want), string(got))
}

func TestWrite_NeverFollowsLinksOutOfTheDirectory(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	require.NoError(t, os.WriteFile(outside, []byte("untouched"), 0o600))
	link := filepath.Join(dir, "tcp-3306.yaml")
	require.NoError(t, os.Symlink(outside, link))

	profile := mustFind(t, "database")
	_, err := profile.Write(dir, false)
	require.ErrorContains(t, err, "refusing to overwrite")
	_, err = profile.Write(dir, true)
	require.NoError(t, err)

	got, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(got))
	info, err := os.Lstat(link)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
}

func TestWrite_InvalidTargets(t *testing.T) {
	profile := mustFind(t, "database")

	_, err := profile.Write(" ", false)
	require.ErrorContains(t, err, "output directory is empty")

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = profile.Write(file, true)
	require.ErrorContains(t, err, "creating output directory")

	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "tcp-3306.yaml"), 0o755))
	_, err = profile.Write(dir, true)
	require.ErrorContains(t, err, "not a regular file")
}

func TestWrite_MissingSourceAndTraversalName(t *testing.T) {
	_, err := Profile{sources: []string{"services/missing.yaml"}}.Write(t.TempDir(), false)
	require.ErrorContains(t, err, "reading embedded")

	// Even a hostile profile definition cannot leave the directory.
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	defer root.Close()
	require.Error(t, writeNew(root, "../escape.yaml", []byte("x"), false))
	require.Error(t, writeNew(root, "../escape.yaml", []byte("x"), true))
	_, err = existingFiles(root, []string{"../escape.yaml"})
	require.Error(t, err)
}
