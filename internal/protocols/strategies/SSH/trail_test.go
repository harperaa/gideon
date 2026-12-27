package SSH

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"
	"github.com/harperaa/gideon/v3/internal/trail/trailtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gocrypto_ssh "golang.org/x/crypto/ssh"
)

// trailShell is a running decoy that takes part in the trail, next to a web
// decoy and a developer server.
type trailShell struct {
	lab            *canarytest.Lab
	strategy       *SSHStrategy
	trail          *trail.Trail
	user, password string
	address        string
}

func newTrailShell(t *testing.T, conf parser.GideonServiceConfiguration) *trailShell {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	files, err := engine.AgentFiles()
	require.NoError(t, err)
	s := &trailShell{lab: canarytest.New(t), strategy: &SSHStrategy{}}
	s.trail, files.Web, err = trail.New(s.lab.Registry, s.lab.Tracer, files.Web)
	require.NoError(t, err)
	s.trail.Started("build", trail.Web, trail.Build)

	s.strategy.SetCanaries(s.lab.Detector)
	s.strategy.SetAgentFiles(files)
	s.strategy.SetTrail(s.trail)
	conf.Protocol, conf.Address, conf.DeadlineTimeoutSeconds = "ssh", "127.0.0.1:0", 10
	require.NoError(t, conf.CompileCommandRegex())
	require.NoError(t, s.strategy.Init(conf, s.lab.Tracer))
	t.Cleanup(func() { assert.NoError(t, s.strategy.StopAll(context.Background())) })
	s.address = sshAddr(t, s.strategy, conf.Address)
	s.user, s.password = trailtest.Login(t, trailtest.Texts(files.Web))
	return s
}

func (s *trailShell) login(user, password string) (*gocrypto_ssh.Client, error) {
	return gocrypto_ssh.Dial("tcp", s.address, &gocrypto_ssh.ClientConfig{
		User: user, Auth: []gocrypto_ssh.AuthMethod{gocrypto_ssh.Password(password)},
		HostKeyCallback: gocrypto_ssh.InsecureIgnoreHostKey(),
	})
}

func output(t *testing.T, client *gocrypto_ssh.Client, command string) string {
	t.Helper()
	session, err := client.NewSession()
	require.NoError(t, err)
	defer session.Close()
	text, err := session.Output(command)
	require.NoError(t, err)
	return string(text)
}

func (s *trailShell) steps() (steps []string) {
	_, others := s.lab.Tracer.Events()
	for _, event := range others {
		if event.Trail != nil {
			steps = append(steps, event.Trail.Step)
		}
	}
	return steps
}

func TestTrail_LoginAndNote(t *testing.T) {
	for name, conf := range map[string]parser.GideonServiceConfiguration{
		"model":  modelShell(t), // the only rule passes everything to a plugin
		"static": {ServerName: "app-01", Commands: []parser.Command{{RegexStr: "^cat .*$", Handler: "own answer"}}},
	} {
		t.Run(name, func(t *testing.T) {
			conf.PasswordRegex = "^root$"
			s := newTrailShell(t, conf)
			client, err := s.login(s.user, s.password)
			require.NoError(t, err)
			defer client.Close()

			assert.Contains(t, strings.Fields(output(t, client, "ls")), trail.NoteName)
			for _, path := range []string{"", "./", "~/", "/home/" + s.user + "/"} {
				note := output(t, client, "cat "+path+trail.NoteName)
				assert.Equal(t, s.trail.Pages()[0].Path, trailtest.Page(t, note), path)
			}
			assert.Equal(t, []string{tracer.TrailSSHLogin, tracer.TrailSSHNote}, s.steps())

			_, others := s.lab.Tracer.Events()
			var steps, about []string
			for _, event := range others {
				switch {
				case event.Trail != nil:
					steps = append(steps, event.ID)
					assert.Empty(t, event.User+event.Password+event.Command+event.CommandOutput)
				case event.Password == s.password, event.Handler == trail.NoteHandler:
					about = append(about, event.ID)
				}
			}
			require.Len(t, about, 5, "one login, and four times the note")
			assert.Equal(t, about[:2], steps, "a step refers to the event that it is about")

			// A language model of the decoy gets the history. The note is not in it.
			history := s.strategy.Sessions.Query("SSH127.0.0.1 " + s.user)
			assert.NotEmpty(t, history)
			for _, entry := range history {
				assert.NotContains(t, entry.Content, "shift")
			}
			hits := s.lab.Hits()
			require.Len(t, hits, 1)
			assert.Regexp(t, `^bait-trail-ssh-login-[0-9a-f]+$`, hits[0].Canary.CanaryID)
			assert.Equal(t, "ssh_login", hits[0].Canary.Where)
		})
	}
}

// Nobody else sees the note, and logins that worked before still do.
func TestTrail_ExistingLoginsStayAsTheyAre(t *testing.T) {
	s := newTrailShell(t, parser.GideonServiceConfiguration{
		PasswordRegex: "^root$", Commands: []parser.Command{{RegexStr: "^(?:id|cat .*)$", Handler: "own answer"}},
	})
	for _, attempt := range [][2]string{{"root", s.password}, {s.user, "wrong"}, {s.user, strings.ToUpper(s.password)}, {"root", "toor"}} {
		_, err := s.login(attempt[0], attempt[1])
		require.Error(t, err, attempt)
	}
	for _, user := range []string{"root", s.user} {
		client, err := s.login(user, "root")
		require.NoError(t, err, user)
		assert.NotContains(t, output(t, client, "ls"), trail.NoteName)
		assert.Equal(t, "own answer\n", output(t, client, "cat "+trail.NoteName))
		require.NoError(t, client.Close())
	}
	assert.Empty(t, s.steps())

	s.trail.Stopped("build")
	_, err := s.login(s.user, s.password)
	require.Error(t, err, "no web decoy has the clues any more")
}

func TestTrail_NoteInTheTerminal(t *testing.T) {
	s := newTrailShell(t, parser.GideonServiceConfiguration{PasswordRegex: "^root$"})
	files := slices.Concat(shellFiles(t), []bait.AgentFile{s.trail.Note()})
	conf := withAgentFiles(parser.GideonServiceConfiguration{}, s.user, files)
	left := leaveHome(conf.Commands)
	answers := func(commands []parser.Command, input string) bool {
		return slices.ContainsFunc(commands, func(command parser.Command) bool { return command.Regex.MatchString(input) })
	}
	assert.True(t, answers(conf.Commands, "cat "+trail.NoteName))
	assert.False(t, answers(left, "cat "+trail.NoteName), "in another directory")
	assert.True(t, answers(left, "cat ~/"+trail.NoteName))

	client, err := s.login(s.user, s.password)
	require.NoError(t, err)
	defer client.Close()
	session, err := client.NewSession()
	require.NoError(t, err)
	session.Stdin = strings.NewReader("cat " + trail.NoteName + "\rexit\r")
	var text strings.Builder
	session.Stdout = &text
	require.NoError(t, session.Shell())
	_ = session.Wait() // the exit status does not matter
	assert.Regexp(t, regexp.MustCompile(`This shift is called \w+`), text.String())
	assert.Equal(t, []string{tracer.TrailSSHLogin, tracer.TrailSSHNote}, s.steps())
	assert.Empty(t, s.strategy.Sessions.Query("SSH127.0.0.1 "+s.user), "the note is not in the history")
}

// A service of the operator that has nothing but its one rule for the LLM plugin
// shows the note, and the model never gets it.
func TestTrail_LLMServiceOfTheOperator(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		asked = append(asked, string(body))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"message":{"role":"assistant","content":"synthetic answer"}}`)
	}))
	defer model.Close()
	s := newTrailShell(t, parser.GideonServiceConfiguration{
		PasswordRegex: "^root$", Commands: []parser.Command{{RegexStr: "^(.+)$", Plugin: plugins.LLMPluginName}},
		Plugin: parser.Plugin{
			LLMProvider: "ollama", LLMModel: "synthetic", Host: model.URL + "/api/chat", StaticAnswers: parser.StaticAnswersAlways,
		},
	})
	client, err := s.login(s.user, s.password)
	require.NoError(t, err)
	defer client.Close()
	assert.Equal(t, s.trail.Pages()[0].Path, trailtest.Page(t, output(t, client, "cat "+trail.NoteName)))
	assert.Equal(t, "synthetic answer\n", output(t, client, "ls /srv/trail"))

	// The same user from the same address shares the history and the cache of
	// answers, but logged in without the trail.
	other, err := s.login(s.user, "root")
	require.NoError(t, err)
	defer other.Close()
	assert.Equal(t, "synthetic answer\n", output(t, other, "cat "+trail.NoteName), "the note is not in the cache")

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, asked, 2, "the note needs no call")
	assert.NotContains(t, asked[0], trail.NoteName)
	for _, request := range asked {
		assert.NotContains(t, request, "This shift")
	}
	_, events := s.lab.Tracer.Events()
	var sources []string
	for _, event := range events {
		if event.Command != "" {
			sources = append(sources, event.Handler+" "+event.ReplySource)
		}
	}
	assert.Equal(t, []string{trail.NoteHandler + " ", " " + tracer.ReplyModel, " " + tracer.ReplyModel}, sources)
}

// A service with hostRole has another name than the web decoys. Everything that
// the visitor reads still fits.
func TestTrail_OnAnotherHost(t *testing.T) {
	organization, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	conf := parser.GideonServiceConfiguration{
		Protocol: "ssh", Address: "127.0.0.1:0", HostRole: "bastion", PasswordRegex: "^root$",
		Commands: []parser.Command{{RegexStr: "^date$", Handler: "own answer"}},
	}
	require.NoError(t, conf.ApplyPersona(organization))
	require.NotEmpty(t, conf.ServerName)
	require.NotEqual(t, organization.Hostname, conf.ServerName)
	s := newTrailShell(t, conf)
	client, err := s.login(s.user, s.password)
	require.NoError(t, err)
	defer client.Close()
	assert.Equal(t, conf.ServerName+"\n", output(t, client, "hostname"))
	note := output(t, client, "cat "+trail.NoteName)
	assert.Equal(t, s.trail.Pages()[0].Path, trailtest.Page(t, note))
	assert.Contains(t, note, "The build server at this address")
	assert.NotContains(t, note, "this host", "the build server has another name")
	assert.NotContains(t, note, organization.Hostname)
	assert.Equal(t, []string{tracer.TrailSSHLogin, tracer.TrailSSHNote}, s.steps())
}
