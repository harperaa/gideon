package persona

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The shells that a model drives say the same as the static ones.
func TestHostFor_AgreesWithVariables(t *testing.T) {
	for _, name := range Names() {
		p, err := Load(name, "", nil)
		require.NoError(t, err)
		host := HostFor(p.Live(), p.Hostname)
		render := func(text string) string {
			value, err := p.Render(text)
			require.NoError(t, err)
			return value
		}
		release, _ := host.UnameField('r')
		version, _ := host.UnameField('v')
		assert.Equal(t, render("{{.Persona.Kernel.Release}}"), release)
		assert.Equal(t, render("{{.Persona.Kernel.Version}}"), version)
		assert.Equal(t, p.Hostname, host.Name())
		assert.Equal(t, p.FQDN, host.FQDN())
		assert.Contains(t, host.Facts(time.Now()), p.OS)
		assert.Contains(t, host.Facts(time.Now()), release)
	}
}

// Private values are the same on every service, and differ between labels.
func TestHost_Private(t *testing.T) {
	p, err := ImplicitFor(nil)
	require.NoError(t, err)
	for _, live := range []*Live{nil, p.Live()} {
		one, two := HostFor(live, "web01"), HostFor(live, "db01")
		seen := map[int64]bool{}
		for _, label := range []string{"a", "b", "c", "d"} {
			value := one.Private(label, 10, 1<<40)
			assert.Equal(t, value, two.Private(label, 10, 1<<40))
			assert.GreaterOrEqual(t, value, int64(10))
			seen[value] = true
		}
		assert.Len(t, seen, 4)
	}
}

func TestHost_Mounts(t *testing.T) {
	host := HostFor(nil, "web01")
	lines := strings.Split(strings.TrimSpace(host.MountTable()), "\n")
	require.Len(t, lines, len(host.Mounts()))
	directories := map[string]bool{}
	for i, mount := range host.Mounts() {
		assert.Equal(t, strings.Join(mount[:], " ")+" 0 0", lines[i])
		assert.NotContains(t, mount[3], "=-", "no negative size")
		directories[mount[1]] = true
	}
	for _, directory := range []string{"/", "/proc", "/dev", "/dev/shm", "/run"} {
		assert.True(t, directories[directory], directory)
	}
}

func TestHostFor_WithoutPersona(t *testing.T) {
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	one, again, other := HostFor(nil, "web01"), HostFor(nil, "web01"), HostFor(nil, "web02.example.org")
	assert.Equal(t, one.Uname(), again.Uname())
	assert.Equal(t, one.Uptime(now), again.Uptime(now))
	assert.True(t, strings.HasPrefix(one.Uname(), "Linux web01 "))
	assert.Empty(t, one.FQDN())
	assert.Equal(t, "web02.example.org", other.FQDN())
	assert.Equal(t, "localhost", HostFor(nil, "").Name())
	assert.Equal(t, "x86_64", one.Machine())
	assert.Contains(t, []int{2, 4, 8}, one.CPUs())
	assert.True(t, one.Boot(now).Before(now))
	_, known := one.UnameField('z')
	assert.False(t, known)
}
