package parser

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIdentity(t *testing.T) {
	clearBaitEnv(t)
	t.Setenv(identity.SeedEnv, "")
	t.Setenv("GIDEON_IDENTITY_DIRECTORY", "")
	dir := filepath.Join(t.TempDir(), "identity")
	content := `core: {identity: {directory: "` + dir + `"}, persona: {name: healthcare}}`

	core, err := readCore(t, content)
	require.NoError(t, err)
	assert.Nil(t, core.Core.Identity.Install)
	assert.True(t, core.Core.Persona.Resolved.Placeholder, "enough to validate a configuration")
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist, "reading a configuration creates nothing")

	options := core.IdentityOptions()
	assert.Equal(t, identity.Options{Directory: dir, Persona: "healthcare"}, options)
	options.Create = true
	created, err := identity.Open(context.Background(), options)
	require.NoError(t, err)
	require.NoError(t, created.Close())

	core, err = readCore(t, content)
	require.NoError(t, err)
	defer core.Core.Identity.Install.Close()
	p := core.Core.Persona.Resolved
	assert.False(t, p.Placeholder)
	assert.Equal(t, created.Profile().Company, p.Company)
	assert.Equal(t, created.Profile().Network, p.Network)

	// The bait seed comes from the install seed unless there is another one.
	render := func(content string) string {
		core, err := readCore(t, content)
		require.NoError(t, err)
		defer core.Core.Identity.Install.Close()
		file, err := core.Core.Bait.Engine.Render("env")
		require.NoError(t, err)
		return file.Content
	}
	withoutPersona := `core: {identity: {directory: "` + dir + `"}}`
	generated := render(withoutPersona)
	assert.Equal(t, generated, render(withoutPersona))
	assert.Contains(t, generated, created.Profile().Company)
	t.Setenv("GIDEON_BAIT_SEED", "own")
	assert.NotEqual(t, generated, render(withoutPersona))

	// The environment wins over the file.
	t.Setenv("GIDEON_IDENTITY_DIRECTORY", dir)
	reader := Init(filepath.Join(t.TempDir(), "missing.yaml"), "")
	install, err := reader.ReadInstall()
	require.NoError(t, err)
	require.NotNil(t, install)
	require.NoError(t, install.Close())
	t.Setenv("GIDEON_IDENTITY_DIRECTORY", "")
	core, err = reader.ReadSettings()
	require.NoError(t, err)
	assert.Equal(t, identity.DefaultDirectory, core.Core.Identity.Directory)
}

func TestUseInstall(t *testing.T) {
	clearBaitEnv(t)
	reader := Init(filepath.Join(t.TempDir(), "missing.yaml"), "")
	failure := errors.New("no identity")
	reader.UseInstall(func(*GideonCoreConfigurations) (*identity.Install, error) { return nil, failure })
	_, err := reader.ReadConfigurationsCore()
	assert.ErrorIs(t, err, failure)

	t.Setenv("GIDEON_LOGGING_DEBUG", "maybe")
	_, err = reader.ReadInstall()
	assert.ErrorContains(t, err, "GIDEON_LOGGING_DEBUG")
}

func TestLoadPersona(t *testing.T) {
	_, err := LoadPersona("startup", "", nil, nil)
	require.ErrorContains(t, err, "run `gideon init` first")
	_, err = LoadPersona("nobody", "", nil, nil)
	require.ErrorContains(t, err, "unknown persona")
	p, err := LoadPersona("startup", "", []byte("company: Own\ndomain: own.example\nhostnamePattern: '{role}-1'\nemployees: []"), nil)
	require.NoError(t, err)
	assert.Equal(t, "Own", p.Company)
}
