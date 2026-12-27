package SSH

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gocrypto_ssh "golang.org/x/crypto/ssh"
)

// startAndReadHostKey starts a service like a new process would, and returns the
// host key that a client sees.
func startAndReadHostKey(t *testing.T, directory string) string {
	t.Helper()
	return startAndReadHostKeyOf(t, directory, "")
}

func startAndReadHostKeyOf(t *testing.T, directory, role string) string {
	t.Helper()
	install, err := identity.Open(context.Background(), identity.Options{Directory: directory, Create: true, Strict: true})
	require.NoError(t, err)
	defer install.Close()
	strategy := &SSHStrategy{}
	strategy.SetInstall(install)
	configuration := stopTestConfig("127.0.0.1:0", "OpenSSH_9.0")
	configuration.HostRole = role
	require.NoError(t, strategy.Init(configuration, &mockTracer{}))

	var key string
	client, err := gocrypto_ssh.Dial("tcp", sshAddr(t, strategy, configuration.Address), &gocrypto_ssh.ClientConfig{
		User: "root",
		Auth: []gocrypto_ssh.AuthMethod{gocrypto_ssh.Password("root")},
		HostKeyCallback: func(_ string, _ net.Addr, seen gocrypto_ssh.PublicKey) error {
			key = gocrypto_ssh.FingerprintSHA256(seen)
			return nil
		},
		Timeout: 5 * time.Second,
	})
	require.NoError(t, err)
	require.NoError(t, client.Close())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))
	return key
}

func TestSSHStrategy_HostKeySurvivesRestarts(t *testing.T) {
	t.Setenv(identity.SeedEnv, "")
	directory := filepath.Join(t.TempDir(), "identity")
	first := startAndReadHostKey(t, directory)
	require.NotEmpty(t, first)
	assert.Equal(t, first, startAndReadHostKey(t, directory))
	assert.NotEqual(t, first, startAndReadHostKey(t, filepath.Join(t.TempDir(), "other")))
}

func TestSSHStrategy_HostRoleHasItsOwnKey(t *testing.T) {
	t.Setenv(identity.SeedEnv, "")
	directory := filepath.Join(t.TempDir(), "identity")
	original := startAndReadHostKey(t, directory)
	bastion := startAndReadHostKeyOf(t, directory, "bastion")
	assert.NotEqual(t, original, bastion)
	assert.Equal(t, bastion, startAndReadHostKeyOf(t, directory, "bastion"))
	assert.Equal(t, original, startAndReadHostKey(t, directory))
}

func TestSSHStrategy_RefusesDamagedHostKey(t *testing.T) {
	t.Setenv(identity.SeedEnv, "")
	directory := filepath.Join(t.TempDir(), "identity")
	created, err := identity.Open(context.Background(), identity.Options{Directory: directory, Create: true})
	require.NoError(t, err)
	require.NoError(t, created.Close())
	keys, err := filepath.Glob(filepath.Join(directory, "host-key-*"))
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.NoError(t, os.WriteFile(keys[0], []byte("damaged"), 0o600))

	install, err := identity.Open(context.Background(), identity.Options{Directory: directory})
	require.NoError(t, err)
	defer install.Close()
	strategy := &SSHStrategy{}
	strategy.SetInstall(install)
	assert.ErrorContains(t, strategy.Init(stopTestConfig("127.0.0.1:0", "OpenSSH_9.0"), &mockTracer{}), "SSH host key")
}
