package persona

// The releases below are real ones. Everything that a decoy shows next to a
// version, such as a commit or the version of an API, belongs to that release.
// Every list starts with the oldest one.

type dockerRelease struct{ version, api, minAPI, commit, golang, built string }

var dockerReleases = []dockerRelease{
	{"20.10.24", "1.41", "1.12", "5d6db84", "go1.19.7", "2023-04-04T18:18:40.000000000+00:00"},
	{"23.0.6", "1.42", "1.12", "9dbdbd4", "go1.19.9", "2023-05-05T21:18:13.000000000+00:00"},
	{"24.0.7", "1.43", "1.12", "311b9ff", "go1.20.10", "2023-10-26T09:08:02.000000000+00:00"},
	{"24.0.9", "1.43", "1.12", "fca702d", "go1.20.13", "2024-02-01T00:48:39.000000000+00:00"},
	{"25.0.5", "1.44", "1.24", "e63daec", "go1.21.8", "2024-03-19T15:06:34.000000000+00:00"},
	{"26.1.4", "1.45", "1.24", "de5c9cf", "go1.21.11", "2024-06-05T11:29:22.000000000+00:00"},
	{"27.3.1", "1.47", "1.24", "41ca978", "go1.22.7", "2024-09-20T11:41:11.000000000+00:00"},
	{"27.5.1", "1.47", "1.24", "4c9b3b0", "go1.22.11", "2025-01-22T13:41:17.000000000+00:00"},
	{"28.1.1", "1.49", "1.24", "01f442b", "go1.23.8", "2025-04-18T09:52:14.000000000+00:00"},
}

// Grafana shows a short commit up to version 10.2, and a full one later.
type grafanaRelease struct{ version, commit string }

var grafanaReleases = []grafanaRelease{
	{"9.5.2", "cfcea75916"},
	{"9.5.3", "916d9793aa"},
	{"10.0.3", "eb8dd72637"},
	{"10.1.5", "849c612fcb"},
	{"10.2.2", "161e3cac50"},
	{"10.2.3", "1e84fede54"},
	{"11.1.0", "5b85c4c2fcf5d32d4f68aaef345c53096359b2f1"},
	{"11.3.0", "d9455ff7db73b694db7d412e49a68bec767f2b5a"},
	{"11.4.0", "b58701869e1a11b696010a6f28bd96b68a2cf0d0"},
	{"11.6.0", "d2fdff9ee4d75c74bfd3a97c18a0b8e4d029f06e"},
}

type kubernetesRelease struct{ version, minor, golang, built string }

var kubernetesReleases = []kubernetesRelease{
	{"1.25.12", "25", "go1.20.6", "2023-07-19T12:16:08Z"},
	{"1.26.8", "26", "go1.20.7", "2023-08-24T00:43:08Z"},
	{"1.26.11", "26", "go1.20.11", "2023-11-15T16:50:13Z"},
	{"1.27.8", "27", "go1.20.11", "2023-11-15T16:50:10Z"},
	{"1.28.4", "28", "go1.20.11", "2023-11-15T16:48:54Z"},
	{"1.28.7", "28", "go1.21.7", "2024-02-14T10:32:14Z"},
	{"1.29.2", "29", "go1.21.7", "2024-02-14T10:32:40Z"},
	{"1.29.6", "29", "go1.21.11", "2024-06-11T20:17:08Z"},
	{"1.30.4", "30", "go1.22.5", "2024-08-14T18:57:35Z"},
	{"1.31.1", "31", "go1.22.6", "2024-09-11T21:22:08Z"},
	{"1.31.4", "31", "go1.22.9", "2024-12-10T11:37:28Z"},
}

var (
	tomcatVersions = []string{
		"9.0.43", "9.0.58", "9.0.65", "9.0.71", "9.0.75", "9.0.80", "9.0.83", "9.0.87",
		"10.1.18", "10.1.24", "10.1.30", "10.1.34", "10.1.39",
	}
	memcachedVersions = []string{
		"1.5.22", "1.6.6", "1.6.9", "1.6.12", "1.6.14", "1.6.17", "1.6.18", "1.6.21",
		"1.6.24", "1.6.27", "1.6.29", "1.6.31", "1.6.34",
	}
	// WordPress updates itself on every system, so all of them share one list.
	// The REST API of the decoy has the routes of 6.9.
	wordPressVersions = []string{"6.9", "6.9.1", "6.9.2", "6.9.3", "6.9.4"}
)

// family is the software that is likely on hosts of the same age: a company
// that keeps an old operating system also keeps other old software.
type family struct {
	docker            []dockerRelease
	grafana           []grafanaRelease
	kubernetes        []kubernetesRelease
	tomcat, memcached []string
}

var (
	oldFamily = &family{
		docker:     dockerReleases[:4],
		grafana:    grafanaReleases[:4],
		kubernetes: kubernetesReleases[:4],
		tomcat:     tomcatVersions[:4],
		memcached:  memcachedVersions[:4],
	}
	stableFamily = &family{
		docker:     dockerReleases[2:7],
		grafana:    grafanaReleases[2:7],
		kubernetes: kubernetesReleases[3:8],
		tomcat:     tomcatVersions[3:8],
		memcached:  memcachedVersions[4:8],
	}
	recentFamily = &family{
		docker:     dockerReleases[5:],
		grafana:    grafanaReleases[6:],
		kubernetes: kubernetesReleases[7:],
		tomcat:     tomcatVersions[8:],
		memcached:  memcachedVersions[8:],
	}
)

// choose returns the item that the installation uses.
func choose[T any](p *Persona, label string, items []T) T {
	return items[p.number(label, len(items))]
}

// addReleases adds the software that the installation selects from a family.
func (p *Persona) addReleases(values map[string]any, from *family) {
	docker := choose(p, "docker", from.docker)
	values["Docker"], values["DockerAPI"], values["DockerMinAPI"] = docker.version, docker.api, docker.minAPI
	values["DockerCommit"], values["DockerGo"], values["DockerBuilt"] = docker.commit, docker.golang, docker.built

	grafana := choose(p, "grafana", from.grafana)
	values["Grafana"], values["GrafanaCommit"] = grafana.version, grafana.commit

	kubernetes := choose(p, "kubernetes", from.kubernetes)
	values["Kubernetes"], values["KubernetesMinor"] = kubernetes.version, kubernetes.minor
	values["KubernetesGo"], values["KubernetesBuilt"] = kubernetes.golang, kubernetes.built

	values["Tomcat"] = choose(p, "tomcat", from.tomcat)
	values["Memcached"] = choose(p, "memcached", from.memcached)
	values["WordPress"] = choose(p, "wordpress", wordPressVersions)
}
