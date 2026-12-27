package persona

import (
	"cmp"
	"encoding/json"
	"html"
	"strings"
)

// kernel is what "uname -r" and "uname -v" print.
type kernel struct{ release, version string }

// platform is the software that a release of an operating system comes with. It
// keeps the versions of a decoy consistent with each other.
type platform struct {
	// match is a part of the OS of a persona.
	match string
	// machine is what "uname -a" prints after the version.
	machine                          string
	kernels                          []kernel
	apache, nginx, php, mysql, redis string
	// family has the software that does not come with the system.
	family *family
}

const (
	machineLong  = "x86_64 x86_64 x86_64 GNU/Linux"
	machineShort = "x86_64 GNU/Linux"
)

// platforms are tried in order. The last one also stands for every system that
// is not in the list.
var platforms = []platform{
	{
		match: "Ubuntu 24.04", machine: machineLong, family: recentFamily,
		kernels: []kernel{
			{"6.8.0-45-generic", "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"},
			{"6.8.0-51-generic", "#52-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec  5 13:09:44 UTC 2024"},
			{"6.8.0-60-generic", "#63-Ubuntu SMP PREEMPT_DYNAMIC Tue Apr 15 19:04:15 UTC 2025"},
		},
		apache: "Apache/2.4.58 (Ubuntu)", nginx: "nginx/1.24.0 (Ubuntu)", php: "8.3.6", mysql: "8.0.39-0ubuntu0.24.04.2", redis: "7.0.15",
	},
	{
		match: "Ubuntu 20.04", machine: machineLong, family: oldFamily,
		kernels: []kernel{
			{"5.4.0-150-generic", "#167-Ubuntu SMP Mon May 15 17:35:05 UTC 2023"},
			{"5.4.0-169-generic", "#187-Ubuntu SMP Thu Nov 23 14:52:28 UTC 2023"},
			{"5.4.0-204-generic", "#224-Ubuntu SMP Thu Dec  5 13:38:28 UTC 2024"},
		},
		apache: "Apache/2.4.41 (Ubuntu)", nginx: "nginx/1.18.0 (Ubuntu)", php: "7.4.3", mysql: "8.0.39-0ubuntu0.20.04.1", redis: "5.0.7",
	},
	{
		match: "Debian GNU/Linux 12", machine: machineShort, family: stableFamily,
		kernels: []kernel{
			{"6.1.0-18-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)"},
			{"6.1.0-28-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)"},
		},
		apache: "Apache/2.4.62 (Debian)", nginx: "nginx/1.22.1", php: "8.2.26", mysql: "8.0.40", redis: "7.0.15",
	},
	{
		match: "Debian GNU/Linux 11", machine: machineShort, family: oldFamily,
		kernels: []kernel{
			{"5.10.0-28-amd64", "#1 SMP Debian 5.10.209-2 (2024-01-31)"},
			{"5.10.0-33-amd64", "#1 SMP Debian 5.10.226-1 (2024-10-03)"},
		},
		apache: "Apache/2.4.62 (Debian)", nginx: "nginx/1.18.0", php: "7.4.33", mysql: "8.0.40", redis: "6.0.16",
	},
	{
		match: "Red Hat Enterprise Linux 9.4", machine: machineLong, family: stableFamily,
		kernels: []kernel{{"5.14.0-427.13.1.el9_4.x86_64", "#1 SMP PREEMPT_DYNAMIC Wed Apr 10 10:29:16 EDT 2024"}},
		apache:  "Apache/2.4.57 (Red Hat Enterprise Linux)", nginx: "nginx/1.20.1", php: "8.0.30", mysql: "8.0.36", redis: "6.2.7",
	},
	{
		match: "Red Hat Enterprise Linux 9.6", machine: machineLong, family: stableFamily,
		kernels: []kernel{{"5.14.0-570.12.1.el9_6.x86_64", "#1 SMP PREEMPT_DYNAMIC Fri Apr 4 10:41:31 EDT 2025"}},
		apache:  "Apache/2.4.62 (Red Hat Enterprise Linux)", nginx: "nginx/1.20.1", php: "8.0.30", mysql: "8.0.41", redis: "6.2.18",
	},
	{
		match: "Red Hat Enterprise Linux", machine: machineLong, family: stableFamily,
		kernels: []kernel{{"5.14.0-503.11.1.el9_5.x86_64", "#1 SMP PREEMPT_DYNAMIC Mon Sep 30 11:54:45 EDT 2024"}},
		apache:  "Apache/2.4.62 (Red Hat Enterprise Linux)", nginx: "nginx/1.20.1", php: "8.0.30", mysql: "8.0.36", redis: "6.2.17",
	},
	{
		match: "CentOS Linux 7", machine: machineLong, family: oldFamily,
		kernels: []kernel{
			{"3.10.0-1160.el7.x86_64", "#1 SMP Mon Oct 19 16:18:59 UTC 2020"},
			{"3.10.0-1160.108.1.el7.x86_64", "#1 SMP Thu Jan 25 16:17:31 UTC 2024"},
			{"3.10.0-1160.119.1.el7.x86_64", "#1 SMP Tue Jun 4 14:43:51 UTC 2024"},
		},
		apache: "Apache/2.4.6 (CentOS)", nginx: "nginx/1.20.1", php: "7.4.33", mysql: "5.7.44", redis: "3.2.12",
	},
	{
		match: "Ubuntu 22.04", machine: machineLong, family: stableFamily,
		kernels: []kernel{
			{"5.15.0-91-generic", "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"},
			{"5.15.0-130-generic", "#140-Ubuntu SMP Wed Dec 18 17:59:53 UTC 2024"},
		},
		apache: "Apache/2.4.52 (Ubuntu)", nginx: "nginx/1.18.0 (Ubuntu)", php: "8.1.2-1ubuntu2.14", mysql: "8.0.39-0ubuntu0.22.04.1", redis: "6.0.16",
	},
}

func platformOf(os string) platform {
	for _, candidate := range platforms {
		if strings.Contains(os, candidate.match) {
			return candidate
		}
	}
	return platforms[len(platforms)-1]
}

func isDebianLike(system platform) bool {
	return strings.HasPrefix(system.match, "Debian") || strings.HasPrefix(system.match, "Ubuntu")
}

// Software that does not come with the operating system. The installation
// selects a release.
var (
	jenkinsReleases = []struct{ version, jetty string }{
		{"2.414.3", "10.0.17"}, {"2.426.3", "10.0.18"}, {"2.440.3", "10.0.20"}, {"2.452.4", "10.0.21"},
	}
	ollamaVersions = []string{"0.11.10", "0.12.3", "0.12.6", "0.12.11", "0.13.0", "0.13.5", "0.24.0"}
)

// software returns the versions of the packages of the operating system. The
// versions that the persona names itself win. Unlike Versions, every one has a
// value, so that shipped services work with every persona.
func (p *Persona) software() map[string]any {
	system := platformOf(p.OS)
	values := map[string]any{
		"Apache": system.apache,
		"Nginx":  system.nginx,
		"PHP":    system.php,
		"MySQL":  cmp.Or(p.Versions.MySQL, system.mysql),
		"Redis":  cmp.Or(p.Versions.Redis, system.redis),
	}
	// Debian and its relatives keep one directory for each PHP version.
	values["PHPConfig"] = "/etc/php.ini"
	if parts := strings.SplitN(system.php, ".", 3); isDebianLike(system) {
		values["PHPConfig"] = "/etc/php/" + parts[0] + "." + parts[1] + "/apache2/php.ini"
	}
	jenkins := jenkinsReleases[p.number("jenkins", len(jenkinsReleases))]
	values["Jenkins"], values["Jetty"] = jenkins.version, jenkins.jetty
	values["Ollama"] = ollamaVersions[p.number("ollama", len(ollamaVersions))]
	p.addReleases(values, system.family)
	for name, prefix := range map[string]string{"Apache": "Apache/", "Nginx": "nginx/"} {
		if strings.HasPrefix(p.Versions.HTTP, prefix) {
			values[name] = p.Versions.HTTP
		}
	}
	return values
}

// kernelOf returns the kernel that an installation runs on an operating system.
func kernelOf(install, os string) (platform, kernel) {
	system := platformOf(os)
	return system, system.kernels[randomFor(install, "number", "kernel").IntN(len(system.kernels))]
}

// kernelData returns what uname prints on the decoy host.
func (p *Persona) kernelData() map[string]any {
	system, selected := kernelOf(p.Install, p.OS)
	return map[string]any{
		"Release": selected.release,
		"Version": selected.version,
		"Uname":   strings.Join([]string{"Linux", p.Hostname, selected.release, selected.version, system.machine}, " "),
	}
}

// escaped returns the free texts of the persona for one format.
func (p *Persona) escaped(escape func(string) string) map[string]any {
	return map[string]any{"Company": escape(p.Company), "Description": escape(p.Description)}
}

// Both escapes also cover what ends a quoted YAML string, because scaffolded
// files get the values as text.
var (
	htmlExtra = strings.NewReplacer(`\`, "&#92;")
	jsonExtra = strings.NewReplacer("'", `\u0027`)
)

func escapeHTML(text string) string { return htmlExtra.Replace(html.EscapeString(text)) }

func escapeJSON(text string) string {
	// A string always has a JSON form.
	data, _ := json.Marshal(text)
	return jsonExtra.Replace(string(data[1 : len(data)-1]))
}

// slug is the first label of the domain.
func (p *Persona) slug() string {
	label, _, _ := strings.Cut(strings.ToLower(p.Domain), ".")
	return label
}

// netBIOSName returns a host name in the form that Windows shows.
func netBIOSName(host string) string {
	const maxLength = 15
	name := strings.ToUpper(host)
	if len(name) > maxLength {
		name = strings.TrimRight(name[:maxLength], "-")
	}
	return name
}
