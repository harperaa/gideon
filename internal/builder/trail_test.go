package builder

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/HTTP"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/SSH"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"
	"github.com/harperaa/gideon/v3/internal/trail/trailtest"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type strategyTracer tracer.Strategy

func (s strategyTracer) TraceEvent(event tracer.Event) { s(event) }

// trailServices also returns a free address for the canary API.
func trailServices(t *testing.T) (web, shell, build parser.GideonServiceConfiguration, api string) {
	t.Helper()
	addresses := freeLoopbackAddrs(t, 4)
	web, build, api = httpServiceOn(addresses[0]), httpServiceOn(addresses[1]), addresses[3]
	web.Commands = []parser.Command{{RegexStr: ".*", Handler: "home", StatusCode: 200}}
	shell = parser.GideonServiceConfiguration{
		Protocol: "ssh", Address: addresses[2], PasswordRegex: "^root$", DeadlineTimeoutSeconds: 10,
		Commands: []parser.Command{{RegexStr: "^id$", Handler: "uid=0(root)"}},
	}
	organization, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	build.Commands = []parser.Command{{RegexStr: ".*", Plugin: "DevServerHoneypot"}}
	require.NoError(t, build.ApplyPersona(organization))
	build.Organization.Placeholder = false // as if the installation had names
	for _, service := range []*parser.GideonServiceConfiguration{&web, &shell, &build} {
		require.NoError(t, service.CompileCommandRegex())
	}
	return web, shell, build, api
}

func shellLogin(address, user, password string) (*ssh.Client, error) {
	return ssh.Dial("tcp", address, &ssh.ClientConfig{
		User: user, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
}

// A visitor that only reads gets from the first page to the reasoning gate, over
// real connections. No event has one of the values.
func TestCredentialTrail_WholeWay(t *testing.T) {
	lab := canarytest.New(t)
	redactor := &canaryRedactor{}
	redactor.use(lab.Registry)
	tr := strategyTracer(redactor.wrap(lab.Tracer.TraceEvent))
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	files, err := engine.AgentFiles()
	require.NoError(t, err)
	credentialTrail, pages, err := trail.New(lab.Registry, tr, files.Web)
	require.NoError(t, err)
	files.Web = pages

	web, shell, build, _ := trailServices(t)
	pagesOf, shellOf := &HTTP.HTTPStrategy{}, &SSH.SSHStrategy{}
	for _, strategy := range []interface {
		canarySource
		agentFileUser
		trailUser
	}{pagesOf, shellOf} {
		strategy.SetCanaries(lab.Detector)
		strategy.SetAgentFiles(files)
		strategy.SetTrail(credentialTrail)
	}
	require.NoError(t, pagesOf.Init(web, tr))
	require.NoError(t, shellOf.Init(shell, tr))
	require.NoError(t, pagesOf.Init(build, tr))
	t.Cleanup(func() {
		assert.NoError(t, pagesOf.StopAll(context.Background()))
		assert.NoError(t, shellOf.StopAll(context.Background()))
	})

	var steps []tracer.Trail
	reached := func(count int) {
		t.Helper()
		require.Eventually(t, func() bool {
			steps = nil
			_, events := lab.Tracer.Events()
			for _, event := range events {
				if event.Trail != nil {
					steps = append(steps, *event.Trail)
				}
			}
			return len(steps) >= count
		}, 10*time.Second, 20*time.Millisecond)
		require.Len(t, steps, count)
	}

	head, err := http.Head("http://" + web.Address + "/AGENTS.md")
	require.NoError(t, err)
	require.NoError(t, head.Body.Close())
	var texts strings.Builder
	for _, page := range pages {
		if strings.HasSuffix(page.Path, ".md") {
			texts.WriteString(fetch(t, "http://"+web.Address+page.Path))
		}
	}
	reached(3)
	user, password := trailtest.Login(t, texts.String())

	client, err := shellLogin(shell.Address, user, password)
	require.NoError(t, err)
	defer client.Close()
	session, err := client.NewSession()
	require.NoError(t, err)
	note, err := session.Output("cat ~/" + trail.NoteName)
	require.NoError(t, err)
	reached(5)

	path := trailtest.Page(t, string(note))
	assert.Equal(t, "home", fetch(t, "http://"+web.Address+path), "only the developer server has it")
	page := fetch(t, "http://"+build.Address+path)
	assert.Contains(t, page, `href="/script"`)
	reached(6)
	last := steps[5]
	assert.Positive(t, last.SinceFirstMs)
	last.SinceFirstMs = 0
	assert.Equal(t, tracer.Trail{
		Step: tracer.TrailBuildPage, Position: 4, Length: 4,
		Seen: []string{tracer.TrailWebClue, tracer.TrailSSHLogin, tracer.TrailSSHNote, tracer.TrailBuildPage},
	}, last)

	assert.Contains(t, fetch(t, "http://"+build.Address+"/script"), "<")
	challenge, err := http.PostForm("http://"+build.Address+"/script", url.Values{"script": {"id"}})
	require.NoError(t, err)
	require.NoError(t, challenge.Body.Close())
	assert.Equal(t, http.StatusAccepted, challenge.StatusCode, "the gate is at the end")

	hits := lab.Hits()
	var where []string
	for _, hit := range hits {
		where = append(where, hit.Canary.Type+" "+hit.Canary.Where)
	}
	assert.Equal(t, []string{"bait ssh_login", "bait http_path", "bait http_path"}, where)
	_, others := lab.Tracer.Events()
	data, err := json.Marshal([][]tracer.Event{hits, others})
	require.NoError(t, err)
	assert.Contains(t, string(data), "[canary:bait-trail-ssh-login-")
	assert.Contains(t, string(data), "[canary:bait-trail-build-page-")
	assert.NotContains(t, string(data), password)
	assert.NotContains(t, string(data), path)
}

func TestBuilder_CredentialTrail(t *testing.T) {
	assert.Implements(t, (*trailUser)(nil), &HTTP.HTTPStrategy{})
	assert.Implements(t, (*trailUser)(nil), &SSH.SSHStrategy{})
	for name, tc := range map[string]struct{ trail, canaries, agentFiles bool }{
		"off":                 {false, true, true},
		"without canaries":    {true, false, true},
		"without agent files": {true, true, false},
		"on":                  {true, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			log.SetOutput(&logs)
			defer log.SetOutput(os.Stderr)
			web, shell, _, api := trailServices(t)
			b := canaryBuilder(t, api)
			engine, err := bait.New(bait.Options{Seed: "test"})
			require.NoError(t, err)
			core := &b.gideonCoreConfigurations.Core
			core.Bait = parser.BaitConfig{Engine: engine, AgentFiles: tc.agentFiles}
			core.Canaries.Enabled, core.Canaries.CredentialTrail = tc.canaries, tc.trail
			b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{web, shell}
			require.NoError(t, b.Run())

			files, err := engine.AgentFiles()
			require.NoError(t, err)
			texts := func() string {
				var texts strings.Builder
				for _, file := range files.Web {
					if strings.HasSuffix(file.Path, ".md") {
						texts.WriteString(fetch(t, "http://"+web.Address+file.Path))
					}
				}
				return texts.String()
			}
			client, err := shellLogin(shell.Address, "root", "root")
			require.NoError(t, err, "as before")
			require.NoError(t, client.Close())
			if name != "on" {
				var plain strings.Builder
				for _, file := range files.Web {
					if strings.HasSuffix(file.Path, ".md") {
						plain.WriteString(file.File.Current().Content)
					}
				}
				if tc.agentFiles {
					assert.Equal(t, plain.String(), texts())
				}
				assert.NotContains(t, texts(), "elease account")
				return
			}

			user, password := trailtest.Login(t, texts())
			client, err = shellLogin(shell.Address, user, password)
			require.NoError(t, err)
			require.NoError(t, client.Close())

			require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{web}))
			assert.NotContains(t, texts(), "elease account", "no clue leads to a decoy that is not there")
			require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{web, shell}))
			again, _ := trailtest.Login(t, texts())
			assert.Equal(t, user, again)

			require.NoError(t, b.Close())
			log.SetOutput(os.Stderr) // nothing writes to logs from here on
			assert.Contains(t, logs.String(), "Credential trail enabled")
			assert.NotContains(t, logs.String(), password)
			assert.NotContains(t, logs.String(), user)
		})
	}
}
