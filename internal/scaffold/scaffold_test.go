package scaffold

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loadAndValidate(t *testing.T, dir string) ([]parser.GideonServiceConfiguration, parser.ValidateResult) {
	t.Helper()
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	// `gideon run` fills the variables that a scaffolded file still has.
	filler, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	reader := parser.Init("", dir)
	reader.UsePersona(filler)
	reader.UseBait(engine)
	services, err := reader.ReadConfigurationsServices()
	require.NoError(t, err)
	return services, parser.Validate(services, nil)
}

func mustFind(t *testing.T, name string) Profile {
	t.Helper()
	profile, err := Find(name)
	require.NoError(t, err)
	return profile
}

// The profiles are built by package infra. This list is what they contained
// before, and the files must still be exact copies.
func TestProfiles_WriteTheSameFilesAsBefore(t *testing.T) {
	want := map[string][]string{
		"web-stack": {
			"services/http-80.yaml",
			"services/decoys/http-8082-phpmyadmin.yaml",
			"services/decoys/http-8083-admin-login.yaml",
			"services/decoys/http-8084-router-login.yaml",
			"services/decoys/http-8089-actuator.yaml",
			"services/decoys/http-8090-exposed-files.yaml",
			"services/decoys/http-8180-tomcat-manager.yaml",
			"services/http-maze-8888.yaml",
		},
		"database": {
			"services/tcp-6379-redis.yaml",
			"services/tcp-3306.yaml",
			"services/decoys/tcp-5432-postgresql.yaml",
			"services/tcp-1433-mssql.yaml",
			"services/tcp-11211-memcached.yaml",
		},
		"devops": {
			"services/decoys/http-2375-docker-api.yaml",
			"services/decoys/http-8080-jenkins.yaml",
			"services/decoys/http-3000-grafana.yaml",
			"services/decoys/http-8001-kubernetes-api.yaml",
			"services/http-11434-ollama.yaml",
		},
		"enterprise": {
			"services/ftp-2121.yaml",
			"services/tcp-445-smb.yaml",
			"services/tcp-389-ldap.yaml",
			"services/tcp-3389-rdp.yaml",
			"services/tcp-5900-vnc.yaml",
			"services/ssh-22.yaml",
			"services/telnet-23.yaml",
		},
	}
	require.Len(t, Profiles(), len(want))
	for _, profile := range Profiles() {
		t.Run(profile.Name, func(t *testing.T) {
			dir := t.TempDir()
			files, err := profile.Write(dir, false)
			require.NoError(t, err)
			require.Len(t, files, len(want[profile.Name]))
			for i, source := range want[profile.Name] {
				assert.Equal(t, path.Base(source), files[i], "same names in the same order")
				original, err := configurations.Services.ReadFile(source)
				require.NoError(t, err)
				written, err := os.ReadFile(filepath.Join(dir, files[i]))
				require.NoError(t, err)
				assert.Equal(t, string(original), string(written), source)
			}
			entries, err := os.ReadDir(dir)
			require.NoError(t, err)
			assert.Len(t, entries, len(files), "nothing else is written")
		})
	}
}

func TestProfiles_WriteValidStaticServices(t *testing.T) {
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

// Writing every profile to one directory must not produce port collisions, with
// and without a persona.
func TestProfiles_CanBeCombined(t *testing.T) {
	for _, name := range append([]string{""}, persona.Names()...) {
		t.Run("persona "+name, func(t *testing.T) {
			var identity *persona.Persona
			if name != "" {
				var err error
				identity, err = persona.Load(name, "", nil)
				require.NoError(t, err)
			}
			dir := t.TempDir()
			total := 0
			for _, profile := range Profiles() {
				files, err := profile.WriteFor(identity, dir, false)
				require.NoError(t, err)
				total += len(files)
			}
			services, result := loadAndValidate(t, dir)
			assert.Len(t, services, total)
			assert.Zero(t, result.TotalErrors, "%+v", result.Results)
		})
	}
}

// Every content pack file must be clean and reachable through a profile.
func TestContentPack_HasNoWarningsAndIsUsed(t *testing.T) {
	used := map[string]bool{}
	for _, profile := range Profiles() {
		for _, file := range profile.Files() {
			used[file] = true
		}
	}
	sources, err := fs.Glob(configurations.Services, "services/decoys/*.yaml")
	require.NoError(t, err)
	require.NotEmpty(t, sources)
	// Files that replace another one on its port, so they are in no profile and
	// are loaded apart from the others.
	alternatives := map[string]bool{"http-8080-jenkins-dev.yaml": true}
	together := t.TempDir()
	dirs := []string{together}
	for _, source := range sources {
		name, dir := path.Base(source), together
		if alternatives[name] {
			dir = t.TempDir()
			dirs = append(dirs, dir)
		}
		assert.NotEqual(t, alternatives[name], used[name], "%s must be either in a profile or an alternative", source)
		data, err := configurations.Services.ReadFile(source)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
	}
	require.Len(t, dirs, len(alternatives)+1)

	for _, dir := range dirs {
		_, result := loadAndValidate(t, dir)
		assert.Zero(t, result.TotalErrors, "%+v", result.Results)
		assert.Zero(t, result.TotalWarnings, "%+v", result.Results)
	}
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

	_, err = Profile{modules: []string{"missing"}}.Write(t.TempDir(), false)
	require.ErrorContains(t, err, "unknown module")
}
