package builder

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func artifactBuilder(dir, address string) *Builder {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Artifacts = parser.Artifacts{Enabled: true, Directory: dir, MinBodyBytes: 1}
	b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{{
		Protocol: "http",
		Address:  address,
		Commands: []parser.Command{{Regex: regexp.MustCompile("^/$"), Handler: "ok", StatusCode: 200}},
	}}
	b.traceStrategy = func(tracer.Event) {}
	return b
}

func TestBuilder_ArtifactCapture(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quarantine")
	address := freeLoopbackAddr(t)
	b := artifactBuilder(dir, address)
	require.NoError(t, b.Run())

	response, err := http.Post("http://"+address+"/", "text/plain", strings.NewReader("synthetic payload"))
	require.NoError(t, err)
	response.Body.Close()
	assert.Equal(t, http.StatusOK, response.StatusCode)

	assert.Eventually(t, func() bool {
		entries, err := os.ReadDir(dir)
		return err == nil && len(entries) == 2
	}, 10*time.Second, 10*time.Millisecond, "one artifact and its sidecar")
	require.NoError(t, b.Close())
	assert.Nil(t, b.artifactCapture)
}

func TestBuilder_ArtifactCaptureIsOffByDefault(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quarantine")
	b := artifactBuilder(dir, freeLoopbackAddr(t))
	b.gideonCoreConfigurations.Core.Artifacts.Enabled = false
	require.NoError(t, b.Run())
	defer b.Close()
	assert.Nil(t, b.artifactCapture)
	assert.NoDirExists(t, dir)
}

func TestBuilder_ArtifactCaptureRefusesOpenDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "open")
	require.NoError(t, os.Mkdir(dir, 0o700))
	require.NoError(t, os.Chmod(dir, 0o755))
	b := artifactBuilder(dir, freeLoopbackAddr(t))
	defer b.Close()
	assert.ErrorContains(t, b.Run(), "remove group and other access")
}
