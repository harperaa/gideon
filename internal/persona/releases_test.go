package persona

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/configurations"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// selected are the versions that the installation selects from a family.
var selected = []string{"Docker", "Grafana", "Kubernetes", "Tomcat", "Memcached", "WordPress"}

// installedAs returns the persona of an installation for a template.
func installedAs(t *testing.T, name string, seed uint64) *Persona {
	t.Helper()
	template, err := TemplateFor(name)
	require.NoError(t, err)
	profile := Invent(picker(seed), template)
	profile.Network = "10.1.2.0/24"
	profile.Install = fmt.Sprintf("install-%d", seed)
	p, err := LoadFor(name, "", nil, profile)
	require.NoError(t, err)
	return p
}

func TestReleases_DifferPerInstallation(t *testing.T) {
	for _, name := range Names() {
		t.Run(name, func(t *testing.T) {
			seen := map[string]map[any]bool{}
			for _, key := range selected {
				seen[key] = map[any]bool{}
			}
			for seed := range uint64(40) {
				values := installedAs(t, name, seed).software()
				assert.Equal(t, values, installedAs(t, name, seed).software(), "one seed always gives the same versions")
				for _, key := range selected {
					seen[key][values[key]] = true
				}
			}
			for _, key := range selected {
				assert.Greater(t, len(seen[key]), 1, key)
			}
		})
	}
}

// The values next to a version belong to the same release.
func TestReleases_AreConsistent(t *testing.T) {
	docker := map[string]dockerRelease{}
	for _, release := range dockerReleases {
		docker[release.version] = release
	}
	grafana := map[string]string{}
	for _, release := range grafanaReleases {
		grafana[release.version] = release.commit
	}
	for _, release := range kubernetesReleases {
		assert.True(t, strings.HasPrefix(release.version, "1."+release.minor+"."), release.version)
	}
	for _, name := range Names() {
		for seed := range uint64(40) {
			values := installedAs(t, name, seed).software()
			assert.Equal(t, docker[values["Docker"].(string)], dockerRelease{
				values["Docker"].(string), values["DockerAPI"].(string), values["DockerMinAPI"].(string),
				values["DockerCommit"].(string), values["DockerGo"].(string), values["DockerBuilt"].(string),
			})
			assert.Equal(t, grafana[values["Grafana"].(string)], values["GrafanaCommit"])
			assert.True(t, strings.HasPrefix(values["Kubernetes"].(string), "1."+values["KubernetesMinor"].(string)+"."))
		}
	}
}

func TestPlatforms_HaveFamilies(t *testing.T) {
	for _, system := range platforms {
		assert.NotNil(t, system.family, system.match)
	}
}

// The shipped services take these versions from the installation.
func TestReleases_AreUsedByShippedServices(t *testing.T) {
	for file, expected := range map[string]struct{ variable, fixed string }{
		"services/decoys/http-2375-docker-api.yaml":     {"Docker", `Docker/\d|"(?:Server)?Version":"\d|Api-Version: \d`},
		"services/decoys/http-3000-grafana.yaml":        {"Grafana", `"version":"\d|"commit":"[0-9a-f]`},
		"services/decoys/http-8001-kubernetes-api.yaml": {"Kubernetes", `"(?:minor|gitVersion|buildDate|goVersion)":"[v\dg]`},
		"services/decoys/http-8180-tomcat-manager.yaml": {"Tomcat", `Tomcat[/ ]\d`},
		"services/http-80.yaml":                         {"WordPress", `WordPress \d+\.\d+\.\d`},
		"services/tcp-11211-memcached.yaml":             {"Memcached", `(?i)version \d`},
	} {
		data, err := configurations.Services.ReadFile(file)
		require.NoError(t, err)
		text := strings.ReplaceAll(string(data), "v{{", "{{")
		assert.Contains(t, text, "{{.Persona.Software."+expected.variable+"}}", file)
		assert.NotRegexp(t, regexp.MustCompile(expected.fixed), text, file)
	}
}
