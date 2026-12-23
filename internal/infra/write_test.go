package infra

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// tree returns the content of all files below dir, and "/" for directories.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(name string, entry os.DirEntry, err error) error {
		if err != nil || name == dir {
			return err
		}
		relative, err := filepath.Rel(dir, name)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			files[relative] = "/"
			return nil
		}
		data, err := os.ReadFile(name)
		files[relative] = string(data)
		return err
	}))
	return files
}

var twoFiles = []File{{Name: "a.yaml", Data: []byte("new a")}, {Name: "services/b.yaml", Data: []byte("new b")}}

func TestWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "environment")
	require.NoError(t, Check(dir, twoFiles, false))
	require.NoError(t, Write(dir, twoFiles, false))
	want := map[string]string{"a.yaml": "new a", "services": "/", "services/b.yaml": "new b"}
	assert.Equal(t, want, tree(t, dir))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("mine"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.yaml"), []byte("other"), 0o600))
	before := tree(t, dir)
	for _, refused := range []error{Write(dir, twoFiles, false), Check(dir, twoFiles, false)} {
		require.ErrorContains(t, refused, "a.yaml, services/b.yaml")
		require.ErrorContains(t, refused, "--force")
	}
	assert.Equal(t, before, tree(t, dir), "a refused build changes nothing")

	require.NoError(t, Check(dir, twoFiles, true))
	require.NoError(t, Write(dir, twoFiles, true))
	want["other.yaml"] = "other"
	assert.Equal(t, want, tree(t, dir))
}

// The last file fails after the others are in place.
func TestWrite_AllOrNothing(t *testing.T) {
	failing := append(append([]File(nil), twoFiles...), File{Name: "a.yaml/impossible", Data: []byte("x")})

	dir := t.TempDir()
	require.Error(t, Write(dir, failing, false))
	assert.Empty(t, tree(t, dir))

	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("old a"), 0o600))
	root, err := os.OpenRoot(dir)
	require.NoError(t, err)
	defer root.Close()
	require.NoError(t, root.Mkdir("stage", 0o700))
	for i, file := range failing {
		require.NoError(t, writeNew(root, staged("stage", i), file.Data))
	}
	require.Error(t, commit(root, "stage", failing, true))
	require.NoError(t, root.RemoveAll("stage"))
	assert.Equal(t, map[string]string{"a.yaml": "old a"}, tree(t, dir), "the replaced file is back")
}

func TestWrite_StaysInTheDirectory(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "out")
	for _, name := range []string{"../escape.yaml", "/escape.yaml", "services/../../escape.yaml"} {
		for _, force := range []bool{false, true} {
			require.Error(t, Write(dir, []File{{Name: name, Data: []byte("x")}}, force), name)
		}
	}
	assert.Equal(t, map[string]string{"out": "/"}, tree(t, parent))

	// A link that is already there is replaced, never followed.
	outside := filepath.Join(parent, "outside.yaml")
	require.NoError(t, os.WriteFile(outside, []byte("untouched"), 0o600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "a.yaml")))
	require.ErrorContains(t, Write(dir, twoFiles, false), "refusing to overwrite")
	require.NoError(t, Write(dir, twoFiles, true))
	info, err := os.Lstat(filepath.Join(dir, "a.yaml"))
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular())
	data, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(data))

	// So is a linked subdirectory that leads out.
	linked := t.TempDir()
	elsewhere := t.TempDir()
	require.NoError(t, os.Symlink(elsewhere, filepath.Join(linked, "services")))
	require.Error(t, Write(linked, twoFiles, true))
	assert.Empty(t, tree(t, elsewhere))
	_, err = os.Lstat(filepath.Join(linked, "a.yaml"))
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestWrite_InvalidTargets(t *testing.T) {
	require.ErrorContains(t, Write(" ", twoFiles, false), "output directory is empty")
	require.ErrorContains(t, Check(" ", twoFiles, false), "output directory is empty")

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.ErrorContains(t, Write(file, twoFiles, true), "creating output directory")
	require.ErrorContains(t, Check(file, twoFiles, true), "opening output directory")

	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "a.yaml"), 0o755))
	require.ErrorContains(t, Write(dir, twoFiles, true), "not a regular file")
}

func TestPlace_NeverReplaces(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	require.NoError(t, err)
	defer root.Close()
	require.NoError(t, writeNew(root, "from", []byte("new")))
	require.NoError(t, writeNew(root, "to", []byte("old")))
	require.ErrorIs(t, place(root, "from", "to"), os.ErrExist)
	data, err := root.ReadFile("to")
	require.NoError(t, err)
	assert.Equal(t, "old", string(data))
}

// The written files load in the way that `gideon run` loads them, and leave
// everything that is off by default off.
func TestEnvironment_LoadsFromTheDirectory(t *testing.T) {
	for _, name := range []string{"GIDEON_SERVICES_CONFIG", "GIDEON_PERSONA_NAME", "GIDEON_PERSONA_DIRECTORY", "GIDEON_BAIT_SEED", "GIDEON_BAIT_TEMPLATES_DIRECTORY"} {
		t.Setenv(name, "")
	}
	dir := t.TempDir()
	env := mustBuild(t, `
persona: {name: healthcare, overrides: {company: "Example: Clinic"}}
modules:
  - {module: ftp-fileserver, bait: [{template: env}]}
  - {module: jenkins}
canaries:
  - {id: vpn-login, type: credential, service: jenkins, path: /access.txt}
`)
	files, err := env.Files(dir)
	require.NoError(t, err)
	require.NoError(t, Write(dir, files, false))

	reader := parser.Init(filepath.Join(dir, CoreFile), filepath.Join(dir, ServicesDir))
	core, err := reader.ReadConfigurationsCore()
	require.NoError(t, err)
	require.NotNil(t, core.Core.Persona.Resolved)
	assert.Equal(t, "Example: Clinic", core.Core.Persona.Resolved.Company)
	assert.Zero(t, parser.ValidateCore(core, CoreFile).TotalErrors)
	assert.False(t, core.Core.Prometheus.Enabled)
	assert.False(t, core.Core.Tracings.LiveEvents.Enabled)
	assert.False(t, core.Core.Tracings.RabbitMQ.Enabled)
	assert.False(t, core.Core.GideonCloud.Enabled)
	assert.False(t, core.Core.MCPDeploy.Enabled)
	assert.False(t, core.Core.Artifacts.Enabled)
	assert.False(t, core.Core.Analyst.Enabled)
	assert.False(t, core.Core.Enrichment.Enabled)
	assert.False(t, core.Core.Detonation.Enabled)

	reader.UsePersona(core.Core.Persona.Resolved)
	reader.UseBait(core.Core.Bait.Engine)
	services, err := reader.ReadConfigurationsServices()
	require.NoError(t, err)
	require.Len(t, services, 2)
	result := parser.Validate(services, nil)
	assert.Zero(t, result.TotalErrors, "%+v", result.Results)
	require.NotNil(t, services[1].Commands[0].BaitFile)
	assert.Contains(t, services[1].Commands[0].BaitFile.Content, "Example: Clinic")
}

func TestFiles_CoreIsMinimal(t *testing.T) {
	env := mustBuild(t, "modules: [{module: redis}]")
	files, err := env.Files("out")
	require.NoError(t, err)
	require.Len(t, files, 2)
	assert.Equal(t, CoreFile, files[0].Name)
	assert.Equal(t, "services/redis.yaml", files[1].Name)
	var core map[string]any
	require.NoError(t, yaml.Unmarshal(files[0].Data, &core))
	assert.Equal(t, map[string]any{"core": map[string]any{"bait": map[string]any{"seed": "${GIDEON_BAIT_SEED}"}}}, core)
}

func TestOthers(t *testing.T) {
	dir := t.TempDir()
	assert.Empty(t, Others(dir, twoFiles))
	require.NoError(t, Write(dir, append([]File{
		{Name: "services/old.yaml"}, {Name: "services/notes.txt"}, {Name: "bait/old.tmpl"},
	}, twoFiles...), false))
	assert.Equal(t, []string{"bait/old.tmpl", "services/old.yaml"}, Others(dir, twoFiles))
}
