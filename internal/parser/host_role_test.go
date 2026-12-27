package parser

import (
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// hostShell is a service file of an operator that shows its host everywhere.
const hostShell = `
apiVersion: "v1"
protocol: "ssh"
address: ":2200"
serverVersion: "OpenSSH_8.7"
passwordRegex: "^root$"
commands:
  - regex: "^hostname$"
    handler: "{{.Persona.Hostname}}"
  - regex: "^uname -a$"
    handler: "{{.Persona.Kernel.Uname}}"
  - regex: "^cat /etc/hostname$"
    handler: "{{.Persona.Hostname}}"
  - regex: "^hostname -f$"
    handler: "{{.Persona.FQDN}}"
  - regex: "^hostname -I$"
    handler: "{{.Install.IP.self}}"
`

func roleName(t *testing.T, p *persona.Persona, role string) string {
	t.Helper()
	name, err := p.Render("{{.Install.Host." + role + "}}")
	require.NoError(t, err)
	return name
}

func assertOneHost(t *testing.T, svc GideonServiceConfiguration, name, fqdn string) {
	t.Helper()
	assert.Equal(t, name, svc.ServerName, "prompt")
	assert.Equal(t, name, svc.Commands[0].Handler, "hostname")
	assert.True(t, strings.HasPrefix(svc.Commands[1].Handler, "Linux "+name+" "), "uname: %s", svc.Commands[1].Handler)
	assert.Equal(t, name, svc.Commands[2].Handler, "/etc/hostname")
	assert.Equal(t, fqdn, svc.Commands[3].Handler, "hostname -f")
	assert.Equal(t, name, svc.RawConfig.(map[string]any)["serverName"])
	assert.Empty(t, ValidateConfigSchema(svc))
}

func TestHostRole_EverythingAgrees(t *testing.T) {
	for source, p := range map[string]*persona.Persona{"selected": startupPersona(t), "implicit": installPersona(t, 1)} {
		bastion := roleName(t, p, "bastion")
		require.NotEqual(t, p.Hostname, bastion)
		for name, test := range map[string]struct{ lines, name, fqdn, role string }{
			"default host": {"serverName: '{{.Persona.Hostname}}'", p.Hostname, p.FQDN, ""},
			"variable":     {"hostRole: bastion\nserverName: '{{.Persona.Hostname}}'", bastion, bastion + "." + p.Domain, "bastion"},
			"no name":      {"hostRole: bastion", bastion, bastion + "." + p.Domain, "bastion"},
			"role in name": {"hostRole: bastion\nserverName: '{{.Install.Host.bastion}}'", bastion, bastion + "." + p.Domain, "bastion"},
			"fixed name":   {"hostRole: bastion\nserverName: web01", "web01", "web01." + p.Domain, "bastion"},
			"other domain": {"hostRole: bastion\nserverName: web01.corp.example", "web01.corp.example", "web01.corp.example", "bastion"},
			// The role of the decoy host itself is no other host.
			"own role": {"hostRole: " + p.HostRole, p.Hostname, p.FQDN, ""},
		} {
			t.Run(source+" "+name, func(t *testing.T) {
				svc := readService(t, p, hostShell+test.lines+"\n")
				assertOneHost(t, svc, test.name, test.fqdn)
				assert.Equal(t, test.role, svc.HostRole, "the role selects the host key")
				require.NotNil(t, svc.Organization)
				assert.Equal(t, test.fqdn, svc.Organization.FQDN, "the organization as seen from this host")
				if test.role != "" {
					assert.Contains(t, svc.Persona.PromptContext(), "The system is the host "+test.fqdn+",")
				}
			})
		}
	}
}

// Without the setting, a fixed name changes nothing else: neither the variables
// nor the host key.
func TestHostRole_AbsentChangesNothing(t *testing.T) {
	p := installPersona(t, 1)
	svc := readService(t, p, hostShell+"serverName: web01\n")
	assert.Equal(t, "web01", svc.ServerName)
	assert.Equal(t, p.Hostname, svc.Commands[0].Handler)
	assert.Empty(t, svc.HostRole)
	assert.Nil(t, svc.Persona)

	const static = "apiVersion: v1\nprotocol: ssh\naddress: ':2200'\nserverVersion: OpenSSH_8.7\nserverName: web01\npasswordRegex: '^root$'\ncommands: [{regex: '^hostname$', handler: web01}]\n"
	svc = readService(t, p, static)
	assert.Empty(t, svc.HostRole)
	svc = readService(t, p, static+"hostRole: bastion\n")
	assert.Equal(t, "web01", svc.ServerName)
	assert.Equal(t, "bastion", svc.HostRole)
	// The core configuration may be missing, for example for a deployed service.
	svc = readService(t, nil, static+"hostRole: bastion\n")
	assert.Equal(t, "web01", svc.ServerName)
	assert.Equal(t, "bastion", svc.HostRole)
}

func TestHostRole_Refused(t *testing.T) {
	p := installPersona(t, 1)
	for name, content := range map[string]string{
		"not a role": strings.Replace(hostShell, "protocol:", "hostRole: 'Two Words'\nprotocol:", 1),
		"telnet":     strings.Replace(hostShell, `protocol: "ssh"`, "protocol: telnet\nhostRole: bastion", 1),
	} {
		assert.NotEmpty(t, ValidateConfigSchema(readService(t, p, content)), name)
	}
	_, err := readServices(t, p, hostShell+"hostRole: bastion\nserverName: '{{.Clock.Time}}'\n")
	assert.ErrorContains(t, err, "serverName: {{.Clock}}")
	_, err = readServices(t, p, hostShell+"hostRole: bastion\nserverName: '{{.Persona.Nope}}'\n")
	assert.ErrorContains(t, err, "serverName: unknown persona variable")
	_, err = readServices(t, p, hostShell+"hostRole: '{{.Persona.Slug}}'\n")
	assert.Error(t, err)
}

// The two shipped shells look like two machines behind one address.
func TestHostRole_ShippedServices(t *testing.T) {
	p := installPersona(t, 1)
	shipped := shippedServices(t)
	first := readService(t, p, shipped["services/ssh-22.yaml"])
	second := readService(t, p, shipped["services/ssh-2222.yaml"])
	telnet := readService(t, p, shipped["services/telnet-23.yaml"])
	assert.Equal(t, p.Hostname, first.ServerName)
	assert.Equal(t, p.Hostname, telnet.ServerName)
	assert.Empty(t, first.HostRole)
	assert.Equal(t, roleName(t, p, "bastion"), second.ServerName)
	assert.Equal(t, "bastion", second.HostRole)
	assert.Contains(t, second.Persona.PromptContext(), second.ServerName)
	assert.NotContains(t, second.Persona.PromptContext(), first.ServerName)
}
