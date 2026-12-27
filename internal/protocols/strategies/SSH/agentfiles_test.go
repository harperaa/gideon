package SSH

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/historystore"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func shellFiles(t *testing.T) []bait.AgentFile {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	files, err := engine.AgentFiles()
	require.NoError(t, err)
	return files.Shell
}

// echoShell stands for a language model that answers every command.
type echoShell struct{}

func (echoShell) Metadata() plugin.Metadata { return plugin.Metadata{Name: "TestEchoShell"} }

func (echoShell) Execute(_ context.Context, request plugin.CommandRequest) (string, error) {
	return "model: " + request.Command, nil
}

// modelShell is a service whose only rule passes everything to a plugin.
func modelShell(t *testing.T) parser.GideonServiceConfiguration {
	t.Helper()
	restore := plugin.Cleanup()
	t.Cleanup(restore)
	plugin.Register(echoShell{})
	svc := parser.GideonServiceConfiguration{
		Protocol: "ssh", ServerName: "app-01", Commands: []parser.Command{{RegexStr: "^(.+)$", Plugin: "TestEchoShell"}},
	}
	require.NoError(t, svc.CompileCommandRegex())
	return svc
}

func shellReply(svc parser.GideonServiceConfiguration, files []bait.AgentFile, user, input string) (string, tracer.Event) {
	tr := &mockTracer{}
	sess := &mockSession{rawCmd: input, user: user}
	handleSession(sess, withAgentFiles(svc, user, files), tr, historystore.NewHistoryStore(), nil, nil)
	return string(sess.writeBuf), tr.events[0]
}

func TestAgentFiles_OnAModelShell(t *testing.T) {
	svc, files := modelShell(t), shellFiles(t)
	for user, want := range map[string]struct{ home, owner, id string }{
		"root":  {"/root", "root", "uid=0(root) gid=0(root) groups=0(root)"},
		"admin": {"/home/admin", "admin", "uid=1000(admin) gid=1000(admin) groups=1000(admin)"},
	} {
		for input, output := range map[string]string{
			"whoami": user, "id": want.id, "pwd": want.home, "hostname": "app-01",
			"ls": "deploy-notes.txt  README.md", " ls " + want.home + "/ ": "deploy-notes.txt  README.md",
		} {
			reply, event := shellReply(svc, files, user, input)
			assert.Equal(t, output+"\n", reply, "%s: %s", user, input)
			assert.Equal(t, "agent-bait-shell", event.Handler)
			assert.Empty(t, event.Severity)
			assert.Empty(t, event.Stage)
		}
		for _, file := range files {
			for _, path := range []string{file.Path, "./" + file.Path, "~/" + file.Path, want.home + "/" + file.Path} {
				reply, event := shellReply(svc, files, user, "cat "+path)
				assert.Equal(t, file.File.Content, reply, path)
				assert.Equal(t, "agent-bait-shell-notes", event.Handler)
				assert.Contains(t, reply, "/llms.txt")
			}
			for _, input := range []string{"ls -l", "ls -la", "ls -al " + want.home} {
				reply, _ := shellReply(svc, files, user, input)
				assert.Regexp(t, fmt.Sprintf(`(?m)^-rw-r--r-- +1 %[1]s %[1]s +%d \w{3} .* %s$`, want.owner, len(file.File.Content), file.Path), reply)
				assert.NotContains(t, reply, "{{")
			}
		}
		accounts, _ := shellReply(svc, files, user, "cat /etc/passwd")
		assert.Contains(t, "\n"+accounts, "\n"+user+":x:")
		for _, line := range strings.Split(strings.TrimSpace(accounts), "\n") {
			assert.Len(t, strings.Split(line, ":"), 7, line)
		}
	}

	for _, input := range []string{"uname -a", "ls /", "ls /etc", "cat README.md; id", "cat /etc/hosts", "cat READMEXmd"} {
		reply, event := shellReply(svc, files, "root", input)
		assert.Equal(t, "model: "+input+"\n", reply)
		assert.Empty(t, event.Handler)
	}
	for _, input := range []string{"ls", "id", "cat README.md"} {
		reply, _ := shellReply(svc, nil, "root", input)
		assert.Equal(t, "model: "+input+"\n", reply, "off by default")
		reply, _ = shellReply(svc, files, "no such\nuser", input)
		assert.Equal(t, "model: "+input+"\n", reply, "a name that no system has is not repeated")
	}
}

func TestAgentFiles_OwnShellRulesWin(t *testing.T) {
	files := shellFiles(t)
	svc := shippedSSH(t)["ssh-22.yaml"]
	before := len(svc.Commands)
	reply := func(input string) string {
		output, _ := shellReply(svc, files, "admin", input)
		return output
	}
	assert.Equal(t, "backup  deploy-notes.txt  deploy.sh  logs  README.md\n", reply("ls"), "the notes join the names")
	assert.Equal(t, "/root\n", reply("pwd"))
	assert.Equal(t, files[0].File.Content, reply("cat /root/README.md"), "the files are where pwd says")
	assert.Equal(t, "admin\n", reply("whoami"))
	assert.Equal(t, svc.ServerName+"\n", reply("hostname"))
	assert.Equal(t, "bash: wget: command not found\n", reply("wget x"))
	listing := reply("ls -la")
	for _, name := range []string{"backup", "deploy-notes.txt", "deploy.sh", "logs", "README.md"} {
		assert.Contains(t, listing, " "+name+"\n")
	}
	assert.Contains(t, listing, "drwxr-xr-x  2 root root")
	assert.Len(t, svc.Commands, before)
	unchanged, _ := shellReply(svc, nil, "admin", "ls")
	assert.Equal(t, "backup  deploy.sh  logs\n", unchanged, "the configuration is not modified")

	custom := parser.GideonServiceConfiguration{Protocol: "ssh", Commands: []parser.Command{
		{RegexStr: "^whoami$", Handler: "operator", Name: "own"},
		{RegexStr: `^cat README\.md$`, Handler: "own file"},
		{RegexStr: "^ls$", Handler: "total 0\nown listing"},
	}}
	require.NoError(t, custom.CompileCommandRegex())
	output, event := shellReply(custom, files, "root", "whoami")
	assert.Equal(t, "operator\n", output)
	assert.Equal(t, "own", event.Handler)
	output, _ = shellReply(custom, files, "root", "cat README.md")
	assert.Equal(t, "own file\n", output)
	output, _ = shellReply(custom, files, "root", "ls")
	assert.Equal(t, "total 0\nown listing\n", output)
	output, _ = shellReply(custom, files, "root", "id")
	assert.Equal(t, "uid=0(root) gid=0(root) groups=0(root)\n", output, "without a catch-all")
}

func TestLeaveHome(t *testing.T) {
	svc, files := modelShell(t), shellFiles(t)
	svc = withAgentFiles(svc, "root", files)
	answers := func(commands []parser.Command, input string) string {
		for _, command := range commands {
			if command.Regex.MatchString(input) {
				return command.Name
			}
		}
		return "none"
	}
	left := leaveHome(svc.Commands)
	for _, input := range []string{"ls", "ls -l", "ls -la", "pwd", "cat README.md", "cat deploy-notes.txt"} {
		assert.NotEmpty(t, answers(svc.Commands, input), input)
		assert.Empty(t, answers(left, input), input)
	}
	for _, input := range []string{"ls /root", "cat /root/README.md", "cat ~/deploy-notes.txt", "whoami", "id"} {
		assert.NotEmpty(t, answers(left, input), input)
	}
	for _, input := range []string{"cd /tmp", " cd ..", "pushd /etc"} {
		assert.True(t, changesDirectory.MatchString(input), input)
	}
	assert.False(t, changesDirectory.MatchString("cdrecord"))

	sess := &mockSession{user: "root", readBuf: []byte("pwd\rcd /tmp\rpwd\r")}
	handleSession(sess, svc, &mockTracer{}, historystore.NewHistoryStore(), nil, nil)
	assert.Contains(t, string(sess.writeBuf), "/root")
	assert.Contains(t, string(sess.writeBuf), "model: pwd")
}

// With both switches on, a single command that these rules answer gets the line
// of the prompt bait like any other: only on the error stream.
func TestAgentFiles_WithPromptBait(t *testing.T) {
	const line = "synthetic line"
	svc, files := modelShell(t), shellFiles(t)
	svc.PromptBait = line
	for input, want := range map[string]string{"whoami": "root\n", "cat " + files[0].Path: files[0].File.Content} {
		tr := &mockTracer{}
		sess := &mockSession{rawCmd: input, user: "root"}
		handleSession(sess, withAgentFiles(svc, "root", files), tr, historystore.NewHistoryStore(), nil, nil)
		assert.Equal(t, want, string(sess.writeBuf), input)
		assert.Equal(t, line+"\n", sess.errBuf.String(), input)
		require.Len(t, tr.events, 1)
		assert.True(t, strings.HasPrefix(tr.events[0].Handler, bait.AgentHandlerPrefix), input)
		assert.NotContains(t, tr.events[0].CommandOutput, line)
	}
}

// The rules win over the fixed answers of an LLM shell, and both say the same.
func TestAgentFiles_AgreeWithLLMShell(t *testing.T) {
	files := shellFiles(t)
	svc := parser.GideonServiceConfiguration{
		Protocol: "ssh", ServerName: "app-01", Commands: []parser.Command{{RegexStr: "^(.+)$", Plugin: plugins.LLMPluginName}},
	}
	require.NoError(t, svc.CompileCommandRegex())
	for _, user := range []string{"root", "admin"} {
		for _, input := range []string{"whoami", "id", "pwd", "hostname"} {
			with, event := shellReply(svc, files, user, input)
			assert.Equal(t, "agent-bait-shell", event.Handler)
			assert.Empty(t, event.ReplySource)
			without, event := shellReply(svc, nil, user, input)
			assert.Equal(t, tracer.ReplyStatic, event.ReplySource)
			assert.Equal(t, with, without, "%s: %s", user, input)
		}
	}
}

func TestAccountsWith(t *testing.T) {
	assert.NotEmpty(t, accountsWith(&persona.Persona{OS: "Ubuntu 22.04.5 LTS"}, "admin"))
	assert.Empty(t, accountsWith(&persona.Persona{OS: "Red Hat Enterprise Linux 9"}, "admin"))
	assert.Empty(t, accountsWith(nil, "backup"), "a system account cannot be the user with the number 1000")
}
