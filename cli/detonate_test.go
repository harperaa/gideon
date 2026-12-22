package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// detonateSetup writes a configuration with the runner that executes nothing.
// extra is added to core.detonation.
func detonateSetup(t *testing.T, extra string) (dir, sha256 string) {
	t.Helper()
	for _, name := range []string{"ENABLED", "RUNNER", "API_ENABLED", "AUTO_ENABLED", "TOKEN"} {
		t.Setenv("GIDEON_DETONATION_"+name, "")
	}
	t.Setenv("GIDEON_ARTIFACTS_DIRECTORY", "")
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	quarantine, sha256 := syntheticQuarantine(t)
	dir = t.TempDir()
	services := filepath.Join(dir, "services")
	require.NoError(t, os.Mkdir(services, 0o700))
	config := fmt.Sprintf(`core:
  artifacts:
    directory: %q
  detonation:
    enabled: true
    runner: fake
    reportsDirectory: %q
    outputDirectory: %q
%s`, quarantine, filepath.Join(dir, "reports"), filepath.Join(dir, "output"), extra)
	core := filepath.Join(dir, "core.yaml")
	require.NoError(t, os.WriteFile(core, []byte(config), 0o600))

	oldCore, oldServices := rootConfCore, rootConfServices
	rootConfCore, rootConfServices = core, services
	output, formatter, level := log.StandardLogger().Out, log.StandardLogger().Formatter, log.GetLevel()
	t.Cleanup(func() {
		rootConfCore, rootConfServices = oldCore, oldServices
		log.SetOutput(output)
		log.SetFormatter(formatter)
		log.SetLevel(level)
	})
	return dir, sha256
}

func execDetonate(ctx context.Context, args ...string) (string, error) {
	cmd := newDetonateCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	return out.String(), err
}

func TestDetonate_IsRegistered(t *testing.T) {
	cmd, _, err := rootCmd.Find([]string{"detonate"})
	require.NoError(t, err)
	assert.Equal(t, "detonate", cmd.Name())
}

func TestDetonate_One(t *testing.T) {
	dir, sha256 := detonateSetup(t, "")
	out, err := execDetonate(t.Context(), "--sha256", sha256)
	require.NoError(t, err)
	report := filepath.Join(dir, "reports", sha256+".json")
	assert.Equal(t, "Detonation completed, verdict no_indicators: "+report+"\n", out)
	assert.FileExists(t, report)

	_, err = execDetonate(t.Context(), "--sha256", sha256)
	require.ErrorContains(t, err, "already has a detonation report")
	_, err = execDetonate(t.Context(), "--sha256", sha256, "--force")
	require.NoError(t, err)
}

func TestDetonate_Refuses(t *testing.T) {
	_, sha256 := detonateSetup(t, "")
	for name, args := range map[string][]string{
		"nothing to do":   {},
		"requires":        {"--force"},
		"64 lowercase":    {"--sha256", "../x"},
		"unknown command": {"sample"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := execDetonate(t.Context(), args...)
			assert.ErrorContains(t, err, name)
		})
	}

	t.Setenv("GIDEON_DETONATION_RUNNER", "wrapper")
	_, err := execDetonate(t.Context(), "--sha256", sha256)
	require.ErrorContains(t, err, "requires wrapperPath")
	t.Setenv("GIDEON_DETONATION_ENABLED", "false")
	_, err = execDetonate(t.Context(), "--sha256", sha256)
	require.ErrorContains(t, err, "detonation is disabled")
}

func TestDetonate_API(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	dir, sha256 := detonateSetup(t, fmt.Sprintf("    api:\n      enabled: true\n      listenAddress: %q\n", address))

	_, err = execDetonate(t.Context())
	require.ErrorContains(t, err, "GIDEON_DETONATION_TOKEN", "it refuses to start without a token")

	t.Setenv("GIDEON_DETONATION_TOKEN", "synthetic-token")
	service := filepath.Join(dir, "services", "http.yaml")
	require.NoError(t, os.WriteFile(service, []byte(fmt.Sprintf("apiVersion: v1\nprotocol: http\naddress: %q\n", address)), 0o600))
	_, err = execDetonate(t.Context())
	require.ErrorContains(t, err, "conflicts with the honeypot service")
	require.NoError(t, os.Remove(service))

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := execDetonate(ctx)
		done <- err
	}()
	status := func() int {
		request, err := http.NewRequest(http.MethodGet, "http://"+address+"/detonations/"+sha256, nil)
		if err != nil {
			return 0
		}
		request.Header.Set("Authorization", "Bearer synthetic-token")
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			return 0
		}
		response.Body.Close()
		return response.StatusCode
	}
	require.Eventually(t, func() bool { return status() == http.StatusNotFound }, 30*time.Second, 10*time.Millisecond)
	cancel()
	require.NoError(t, <-done)
	assert.Zero(t, status(), "the listener is closed")
}
