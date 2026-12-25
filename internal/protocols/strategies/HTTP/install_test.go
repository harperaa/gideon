package HTTP

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mazePage(t *testing.T, install *identity.Install) string {
	t.Helper()
	svc := parser.GideonServiceConfiguration{
		Protocol: "http",
		Address:  "127.0.0.1:0",
		Commands: []parser.Command{{RegexStr: ".*", Plugin: plugins.MazePluginName}},
	}
	require.NoError(t, svc.CompileCommandRegex())
	strategy := &HTTPStrategy{}
	strategy.SetInstall(install)
	require.NoError(t, strategy.Init(svc, &mockTracer{}))
	response, err := http.Get("http://" + strategy.listeners[svc.Address].Addr().String() + "/")
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	response.Body.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))
	return string(body)
}

func TestHTTPStrategy_MazeDiffersBetweenInstallations(t *testing.T) {
	open := func(seed string) *identity.Install {
		t.Setenv(identity.SeedEnv, seed)
		install, err := identity.Open(context.Background(), identity.Options{Directory: filepath.Join(t.TempDir(), "missing")})
		require.NoError(t, err)
		return install
	}
	one, two := open(strings.Repeat("0123456789abcdef", 4)), open(strings.Repeat("fedcba9876543210", 4))
	first := mazePage(t, one)
	assert.Contains(t, first, "Index of /")
	assert.Equal(t, first, mazePage(t, one))
	assert.NotEqual(t, first, mazePage(t, two))
	assert.NotEqual(t, first, mazePage(t, nil))
}
