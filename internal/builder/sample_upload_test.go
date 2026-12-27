package builder

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// uploadBuilder has artifact capture and no services.
func uploadBuilder(t *testing.T, address, token string) *Builder {
	t.Helper()
	b := artifactBuilder(filepath.Join(t.TempDir(), "quarantine"), "")
	b.gideonServicesConfiguration = nil
	b.gideonCoreConfigurations.Core.Artifacts.Upload = parser.ArtifactUpload{
		Enabled: true, ListenAddress: address, BearerToken: token,
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestBuilder_SampleUpload(t *testing.T) {
	b := uploadBuilder(t, "127.0.0.1:0", "synthetic-token")
	require.NoError(t, b.Run())
	address := b.sampleUpload.Addr()

	post := func(token string) int {
		request, err := http.NewRequest(http.MethodPost, "http://"+address+"/artifacts", strings.NewReader("synthetic payload"))
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/octet-stream")
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		response.Body.Close()
		return response.StatusCode
	}
	assert.Equal(t, http.StatusUnauthorized, post("other"))
	assert.Equal(t, http.StatusCreated, post("synthetic-token"))
	assert.Equal(t, http.StatusOK, post("synthetic-token"))
	entries, err := os.ReadDir(b.gideonCoreConfigurations.Core.Artifacts.Directory)
	require.NoError(t, err)
	assert.Len(t, entries, 2, "one artifact and its sidecar")

	assert.ErrorContains(t, b.DeployService(httpServiceOn(address)), "conflicts with the sample upload")
	free := httpServiceOn(freeLoopbackAddr(t))
	require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{httpServiceOn(address), free}))
	assert.Equal(t, []parser.GideonServiceConfiguration{free}, b.gideonServicesConfiguration)

	require.NoError(t, b.Close())
	assert.Nil(t, b.sampleUpload)
	_, err = net.DialTimeout("tcp", address, time.Second)
	assert.Error(t, err)
}

func TestBuilder_SampleUploadIsOffByDefault(t *testing.T) {
	b := uploadBuilder(t, "", "synthetic-token")
	b.gideonCoreConfigurations.Core.Artifacts.Upload.Enabled = false
	require.NoError(t, b.Run())
	assert.NotNil(t, b.artifactCapture)
	assert.Nil(t, b.sampleUpload)
}

func TestBuilder_SampleUploadRefusesUnsafeSetups(t *testing.T) {
	addresses := freeLoopbackAddrs(t, 2)
	address, model := addresses[0], addresses[1]
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		change func(*Builder)
		want   string
	}{
		"capture is disabled": {func(b *Builder) {
			b.gideonCoreConfigurations.Core.Artifacts.Enabled = false
		}, "requires core.artifacts.enabled"},
		"no token": {func(b *Builder) {
			b.gideonCoreConfigurations.Core.Artifacts.Upload.BearerToken = " "
		}, parser.UploadTokenEnvVar},
		"decoy": {func(b *Builder) {
			b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{httpServiceOn(":" + port)}
		}, "conflicts with honeypot service"},
		"prometheus": {func(b *Builder) {
			b.gideonCoreConfigurations.Core.Prometheus = parser.Prometheus{Enabled: true, Path: "/metrics", Port: address}
		}, "conflicts with the prometheus listener"},
		"live events": {func(b *Builder) {
			b.gideonCoreConfigurations.Core.Tracings.LiveEvents = parser.LiveEvents{Enabled: true, ListenAddress: address, BearerToken: "token"}
		}, "conflicts with the live event stream"},
		"analyst chat": {func(b *Builder) {
			b.gideonCoreConfigurations.Core.Analyst = parser.Analyst{
				Enabled: true, Host: "http://" + model,
				Chat: parser.AnalystChat{Enabled: true, ListenAddress: address, BearerToken: "token"},
			}
		}, "conflicts with the analyst chat"},
		"detonation API": {func(b *Builder) {
			b.gideonCoreConfigurations.Core.Detonation = detonationCore(address).Core.Detonation
		}, "conflicts with the detonation API"},
	} {
		t.Run(name, func(t *testing.T) {
			b := uploadBuilder(t, address, "synthetic-token")
			tc.change(b)
			assert.ErrorContains(t, b.Run(), tc.want)
			assert.Nil(t, b.sampleUpload)
		})
	}
}
