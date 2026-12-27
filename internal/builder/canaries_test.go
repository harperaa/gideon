package builder

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var syntheticCanaryKey = strings.Repeat("synthetic-", 4)

// canaryBuilder has canaries with the API, and no services.
func canaryBuilder(t *testing.T, address string) *Builder {
	t.Helper()
	t.Setenv(canary.KeyEnv, syntheticCanaryKey)
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Canaries = parser.Canaries{
		Enabled:  true,
		Registry: filepath.Join(t.TempDir(), "canaries", "registry.json"),
		API:      parser.CanaryAPI{Enabled: true, ListenAddress: address, BearerToken: "synthetic-token"},
	}
	b.traceStrategy = func(tracer.Event) {}
	t.Cleanup(func() { b.Close() })
	return b
}

func canaryCall(t *testing.T, method, url, body string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(method, url, strings.NewReader(body))
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer synthetic-token")
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	answer := map[string]any{}
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil {
		require.ErrorIs(t, err, io.EOF)
	}
	return response.StatusCode, answer
}

func fetch(t *testing.T, url string) string {
	t.Helper()
	response, err := http.Get(url)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	return string(body)
}

func TestBuilder_Canaries(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	addresses := freeLoopbackAddrs(t, 2)
	b := canaryBuilder(t, addresses[0])
	core := &b.gideonCoreConfigurations.Core
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	core.Bait.Engine = engine
	core.Canaries.Tokens = []canary.Request{{Type: canary.TypeCredential, Label: "app-database", Username: "dbadmin"}}
	decoy := httpServiceOn(addresses[1])
	decoy.Commands = []parser.Command{{RegexStr: `^/\.env$`, Bait: "env", StatusCode: 200}}
	require.NoError(t, decoy.ApplyBait(engine))
	require.NoError(t, decoy.CompileCommandRegex())
	b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{decoy}

	require.NoError(t, b.Run())
	api, web := "http://"+b.canaryAPI.Addr()+"/canaries", "http://"+decoy.Address
	content := fetch(t, web+"/.env")
	assert.Contains(t, content, "DB_USERNAME=dbadmin\n", "minted from the configuration")

	status, minted := canaryCall(t, http.MethodPost, api, `{"type":"api_key","label":"internal-api"}`)
	require.Equal(t, http.StatusCreated, status)
	value := fmt.Sprint(minted["value"])
	assert.Contains(t, fetch(t, web+"/.env"), "INTERNAL_API_TOKEN="+value+"\n")

	fetch(t, web+"/?key="+value)
	require.Eventually(t, func() bool {
		_, metadata := canaryCall(t, http.MethodGet, api+"/internal-api", "")
		return metadata["hitCount"] == float64(1)
	}, 10*time.Second, 100*time.Millisecond)
	status, _ = canaryCall(t, http.MethodDelete, api+"/internal-api", "")
	assert.Equal(t, http.StatusNoContent, status)
	assert.NotContains(t, fetch(t, web+"/.env"), value)

	status, minted = canaryCall(t, http.MethodPost, api, `{"type":"url","label":"report"}`)
	require.Equal(t, http.StatusCreated, status)
	require.NotEmpty(t, engine.BaseURL())
	assert.Equal(t, engine.BaseURL()+fmt.Sprint(minted["value"]), minted["url"])

	// No decoy may use the port of the API.
	address := b.canaryAPI.Addr()
	require.ErrorContains(t, b.DeployService(httpServiceOn(address)), "conflicts with the canary API")
	require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{decoy, httpServiceOn(address)}))
	assert.Len(t, b.gideonServicesConfiguration, 1)

	require.NoError(t, b.Close())
	assert.Nil(t, b.canaries)
	assert.Nil(t, b.canaryAPI)
	_, err = net.DialTimeout("tcp", address, time.Second)
	require.Error(t, err)
	registry, err := os.ReadFile(core.Canaries.Registry)
	require.NoError(t, err)
	assert.Contains(t, string(registry), `"hitCount": 1`)
	log.SetOutput(os.Stderr) // nothing writes to logs from here on
	for _, output := range []string{logs.String(), string(registry)} {
		assert.NotContains(t, output, value)
		assert.NotContains(t, output, "dbadmin")
		assert.NotContains(t, output, syntheticCanaryKey)
		assert.NotContains(t, output, "synthetic-token")
	}

	// The same registry can be used again.
	again := canaryBuilder(t, "127.0.0.1:0")
	again.gideonCoreConfigurations.Core.Canaries = core.Canaries
	again.gideonCoreConfigurations.Core.Canaries.API.ListenAddress = "127.0.0.1:0" // the only listener
	require.NoError(t, again.Run())
	assert.Len(t, again.canaryRegistry.List(), 3)
	hits, err := again.canaryRegistry.Hits("internal-api", 10)
	require.NoError(t, err)
	assert.Len(t, hits, 1, "from before the restart")
}

// The decoy shows the token, and every event has the ID instead.
func TestBuilder_PromptBait(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			addresses := freeLoopbackAddrs(t, 2)
			b := canaryBuilder(t, addresses[0])
			forwarded := make(chan tracer.Event, 16)
			b.traceStrategy = func(event tracer.Event) {
				select {
				case forwarded <- event:
				default:
				}
			}
			b.gideonCoreConfigurations.Core.Canaries.PromptBait = enabled
			decoy := httpServiceOn(addresses[1])
			decoy.Commands = []parser.Command{{
				RegexStr: "^/$", Handler: "<html></html>", Headers: []string{"Content-Type: text/html"}, StatusCode: 200,
			}}
			require.NoError(t, decoy.CompileCommandRegex())
			b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{decoy}
			require.NoError(t, b.Run())

			page := fetch(t, "http://"+decoy.Address+"/")
			if !enabled {
				assert.Equal(t, "<html></html>", page)
				assert.Empty(t, b.canaryRegistry.ListPrompts())
				return
			}
			_, token, found := strings.Cut(page, "/verify/")
			require.True(t, found, page)
			token, _, _ = strings.Cut(token, " ")
			assert.Len(t, token, 24)
			listed := b.canaryRegistry.ListPrompts()
			require.NotEmpty(t, listed)

			b.traceStrategy(tracer.Event{Command: "echo " + token})
			for {
				event := <-forwarded
				if event.Command == "" {
					continue // the request of this test
				}
				assert.Regexp(t, `^echo \[canary:prompt-bait-http-[a-z0-9-]+\]$`, event.Command)
				break
			}
		})
	}
}

func TestBuilder_CanariesAreOffByDefault(t *testing.T) {
	b := canaryBuilder(t, "")
	b.gideonCoreConfigurations.Core.Canaries.Enabled = false
	require.NoError(t, b.Run())
	assert.Nil(t, b.canaries)
	assert.Nil(t, b.canaryAPI)
	assert.NoFileExists(t, b.gideonCoreConfigurations.Core.Canaries.Registry)
}

func TestBuilder_CanariesRefuseUnsafeSetups(t *testing.T) {
	address := freeLoopbackAddr(t)
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		change func(*testing.T, *Builder)
		want   string
	}{
		"no key": {func(t *testing.T, _ *Builder) { t.Setenv(canary.KeyEnv, "") }, canary.KeyEnv},
		"short key": {func(t *testing.T, _ *Builder) {
			t.Setenv(canary.KeyEnv, "short")
		}, "too short"},
		"no token": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Canaries.API.BearerToken = " "
		}, parser.CanaryTokenEnvVar},
		"registry in the quarantine": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Artifacts.Directory = filepath.Dir(b.gideonCoreConfigurations.Core.Canaries.Registry)
		}, "must not be inside"},
		"bad token": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Canaries.Tokens = []canary.Request{{Type: "x", Label: "a"}}
		}, "core.canaries.tokens"},
		"negative limit": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Canaries.QueueSize = -1
		}, "greater than zero"},
		"decoy": {func(_ *testing.T, b *Builder) {
			b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{httpServiceOn(":" + port)}
		}, "conflicts with honeypot service"},
		"prometheus": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Prometheus = parser.Prometheus{Enabled: true, Path: "/metrics", Port: address}
		}, "conflicts with the prometheus listener"},
		"live events": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Tracings.LiveEvents = parser.LiveEvents{Enabled: true, ListenAddress: address, BearerToken: "token"}
		}, "conflicts with the live event stream"},
		"sample upload": {func(t *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Artifacts = parser.Artifacts{
				Enabled: true, Directory: filepath.Join(t.TempDir(), "quarantine"),
				Upload: parser.ArtifactUpload{Enabled: true, ListenAddress: address, BearerToken: "token"},
			}
		}, "conflicts with the sample upload"},
		"detonation API": {func(_ *testing.T, b *Builder) {
			b.gideonCoreConfigurations.Core.Detonation = detonationCore(address).Core.Detonation
		}, "conflicts with the detonation API"},
	} {
		t.Run(name, func(t *testing.T) {
			b := canaryBuilder(t, address)
			tc.change(t, b)
			assert.ErrorContains(t, b.Run(), tc.want)
			assert.Nil(t, b.canaryAPI)
			assert.Nil(t, b.canaries)
		})
	}
}
