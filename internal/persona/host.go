package persona

import (
	"cmp"
	"fmt"
	"strings"
	"time"
)

// Host is what a shell on the decoy host says about the machine. It has the same
// values as the "{{.Persona.Kernel.X}}" and "{{.Clock.X}}" variables, so that
// shells that a language model drives agree with static ones.
type Host struct {
	live *Live
	// name is the host name that the service shows.
	name string
	// machine is the end of "uname -a".
	machine string
	kernel  kernel
	os      string
}

// HostFor returns the host of a service. serverName is the name that the service
// shows, and wins over the name in live. Without live, which belongs to a
// service that was loaded without a persona, every value follows from
// serverName.
func HostFor(live *Live, serverName string) *Host {
	if live == nil {
		live = &Live{install: "host " + serverName}
	}
	label, _, _ := strings.Cut(live.fqdn, ".")
	system, selected := kernelOf(live.install, live.os)
	return &Host{
		live:    live,
		name:    cmp.Or(serverName, label, "localhost"),
		machine: system.machine,
		kernel:  selected,
		os:      cmp.Or(live.os, system.match),
	}
}

// Name returns the host name.
func (h *Host) Name() string { return h.name }

// FQDN returns the name with its domain, or an empty string when the domain is
// not known.
func (h *Host) FQDN() string {
	switch {
	case strings.Contains(h.name, "."):
		return h.name
	case strings.HasPrefix(h.live.fqdn, h.name+"."):
		return h.live.fqdn
	}
	return ""
}

// Machine is the architecture.
func (h *Host) Machine() string {
	machine, _, _ := strings.Cut(h.machine, " ")
	return machine
}

// Uname returns what "uname -a" prints.
func (h *Host) Uname() string {
	return strings.Join([]string{"Linux", h.name, h.kernel.release, h.kernel.version, h.machine}, " ")
}

// UnameField returns the value of one option of uname.
func (h *Host) UnameField(option byte) (string, bool) {
	switch option {
	case 's':
		return "Linux", true
	case 'n':
		return h.name, true
	case 'r':
		return h.kernel.release, true
	case 'v':
		return h.kernel.version, true
	case 'm':
		return h.Machine(), true
	case 'p', 'i':
		// Debian does not know them, and leaves them out of "uname -a".
		if h.machine == machineShort {
			return "unknown", true
		}
		return h.Machine(), true
	case 'o':
		return "GNU/Linux", true
	}
	return "", false
}

// CPUs returns the number of processors.
func (h *Host) CPUs() int {
	return 1 << h.live.Between("cpus", 1, 3)
}

// Boot returns when the host started.
func (h *Host) Boot(now time.Time) time.Time { return h.live.boot(now) }

// Uptime returns what "uptime" prints. The load changes slowly, as on a host
// that has little to do.
func (h *Host) Uptime(now time.Time) string {
	load := func(minutes, highest int64) string {
		period := now.Unix() / 60 / minutes
		return fmt.Sprintf("0.%02d", h.live.Between(fmt.Sprintf("load/%d/%d", minutes, period), 0, highest))
	}
	return fmt.Sprintf(" %s up %s,  1 user,  load average: %s, %s, %s",
		now.UTC().Format(time.TimeOnly), uptimeText(now.Sub(h.live.boot(now))), load(1, 24), load(5, 14), load(15, 7))
}

// Facts describes the host to a language model in a few words.
func (h *Host) Facts(now time.Time) string {
	return fmt.Sprintf("Host %s, %s, kernel %s, %s, %d CPUs, booted %s UTC.",
		h.name, h.os, h.kernel.release, h.Machine(), h.CPUs(), h.Boot(now).Format("2006-01-02 15:04"))
}
