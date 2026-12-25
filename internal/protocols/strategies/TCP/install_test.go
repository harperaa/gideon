package TCP

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSCertificate_OfTheInstallation(t *testing.T) {
	t.Setenv(identity.SeedEnv, "")
	directory := filepath.Join(t.TempDir(), "identity")
	open := func() *identity.Install {
		install, err := identity.Open(context.Background(), identity.Options{Directory: directory, Create: true, Strict: true})
		require.NoError(t, err)
		t.Cleanup(func() { install.Close() })
		return install
	}
	first := open()
	certificate := func(install *identity.Install, svc parser.GideonServiceConfiguration) *tlsCertificateState {
		state, err := newTLSCertificateState(svc, install)
		require.NoError(t, err)
		return state
	}

	plain := certificate(first, parser.GideonServiceConfiguration{}).current()
	assert.Equal(t, first.Profile().Domain(), plain.Leaf.Subject.CommonName)
	assert.Equal(t, []string{first.Profile().Company}, plain.Leaf.Subject.Organization)
	assert.WithinDuration(t, time.Now().Add(-first.Age()), plain.Leaf.NotBefore, time.Minute)

	p, err := parser.LoadPersona("startup", "", []byte("company: Own Ltd\ndomain: own.example"), first)
	require.NoError(t, err)
	named := certificate(first, parser.GideonServiceConfiguration{Persona: p}).current()
	assert.Equal(t, p.FQDN, named.Leaf.Subject.CommonName)
	assert.Equal(t, []string{"Own Ltd"}, named.Leaf.Subject.Organization)

	explicit := certificate(first, parser.GideonServiceConfiguration{ServerName: "db.placeholder.example", Persona: p}).current()
	assert.Equal(t, "db.placeholder.example", explicit.Leaf.Subject.CommonName)

	// The next start presents the same certificate.
	require.NoError(t, first.Close())
	assert.Equal(t, plain.Certificate, certificate(open(), parser.GideonServiceConfiguration{}).current().Certificate)
}

func TestTCPStrategy_SetInstall(t *testing.T) {
	install := &identity.Install{}
	strategy := &TCPStrategy{}
	strategy.SetInstall(install)
	assert.Same(t, install, strategy.install)
}
