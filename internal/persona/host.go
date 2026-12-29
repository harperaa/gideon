package persona

import (
	"cmp"
	"crypto/rand"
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
	// private is a value that nobody outside of the installation knows.
	private string
}

// processSecret stands for the installation when it has no value of its own. It
// changes with every start.
var processSecret = rand.Text()

// HostFor returns the host of a service. serverName is the name that the service
// shows, and wins over the name in live. Without live, which belongs to a
// service that was loaded without a persona, every value follows from
// serverName.
func HostFor(live *Live, serverName string) *Host {
	private := processSecret
	if live == nil {
		live = &Live{install: "host " + serverName}
	} else {
		private = cmp.Or(live.install, private)
	}
	label, _, _ := strings.Cut(live.fqdn, ".")
	system, selected := kernelOf(live.install, live.os)
	return &Host{
		live:    live,
		name:    cmp.Or(serverName, label, "localhost"),
		machine: system.machine,
		kernel:  selected,
		os:      cmp.Or(live.os, system.match),
		private: private,
	}
}

// Private returns a number from low to high for a label. It is the same on every
// service of the installation, and follows from nothing that a client can know.
func (h *Host) Private(label string, low, high int64) int64 {
	return between(h.private, "private/"+label, low, high)
}

// Mounts returns the mounted file systems: the device, the directory, the type
// and the options of each.
func (h *Host) Mounts() [][4]string {
	kilobytes := int64(h.CPUs()) * 1014672 // of memory
	disk := []string{"/dev/sda1", "/dev/vda1"}[h.live.Between("disk", 0, 1)]
	root := [4]string{disk, "/", "ext4", "rw,relatime,discard,errors=remount-ro"}
	if strings.Contains(h.os, "Red Hat") || strings.Contains(h.os, "CentOS") {
		root[2], root[3] = "xfs", "rw,relatime,attr2,inode64,noquota"
	}
	return [][4]string{
		{"sysfs", "/sys", "sysfs", "rw,nosuid,nodev,noexec,relatime"},
		{"proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"},
		{"udev", "/dev", "devtmpfs", fmt.Sprintf("rw,nosuid,relatime,size=%dk,nr_inodes=%d,mode=755", kilobytes/2-31204, kilobytes/8-7801)},
		{"devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000"},
		{"tmpfs", "/run", "tmpfs", fmt.Sprintf("rw,nosuid,nodev,noexec,relatime,size=%dk,mode=755", kilobytes/10)},
		root,
		{"tmpfs", "/dev/shm", "tmpfs", "rw,nosuid,nodev"},
		{"cgroup2", "/sys/fs/cgroup", "cgroup2", "rw,nosuid,nodev,noexec,relatime"},
	}
}

// MountTable returns the content of /proc/mounts.
func (h *Host) MountTable() string {
	var table strings.Builder
	for _, m := range h.Mounts() {
		table.WriteString(strings.Join(m[:], " ") + " 0 0\n")
	}
	return table.String()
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
