package failclosed

import (
	"bytes"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/protocols/strategies/TELNET"
	"github.com/harperaa/gideon/v3/internal/shell/shelltest"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

// shellAnswer is what a client sees of one command. A terminal has one stream,
// and shows the directory in its prompt. A single command has two streams and an
// exit status.
type shellAnswer struct {
	output, errors string
	status         int
	directory      string
}

func (a shellAnswer) text() string { return a.output + a.errors }

type visitor func(command string) shellAnswer

// singleCommands runs every command in a session of its own.
func singleCommands(t *testing.T, addr, user string) visitor {
	client := sshClientAs(t, addr, user)
	return func(command string) shellAnswer {
		session, err := client.NewSession()
		require.NoError(t, err)
		defer session.Close()
		var output, errors bytes.Buffer
		session.Stdout, session.Stderr = &output, &errors
		answer := shellAnswer{}
		if err := session.Run(command); err != nil {
			var exit *gossh.ExitError
			require.ErrorAs(t, err, &exit, command)
			answer.status = exit.ExitStatus()
		}
		answer.output, answer.errors = output.String(), errors.String()
		return answer
	}
}

// readPrompt returns the text in front of the next prompt of user, and the
// directory in it.
func readPrompt(t *testing.T, r io.Reader, user string) (text, directory string) {
	t.Helper()
	sign := "$"
	if user == "root" {
		sign = "#"
	}
	prompt := regexp.MustCompile(user + `@ubuntu:([^ \r\n]*)` + regexp.QuoteMeta(sign+" ") + `$`)
	var seen []byte
	buffer := make([]byte, 1)
	for {
		_, err := r.Read(buffer)
		require.NoError(t, err, "no prompt in %q", seen)
		if seen = append(seen, buffer...); buffer[0] != ' ' {
			continue
		}
		if found := prompt.FindSubmatchIndex(seen); found != nil {
			return strings.ReplaceAll(string(seen[:found[0]]), "\r\n", "\n"), string(seen[found[2]:found[3]])
		}
	}
}

// withoutEcho removes the line that the terminal repeats, which it breaks at its
// width.
func withoutEcho(t *testing.T, text, line string) string {
	t.Helper()
	at := 0
	for at < len(text) && line != "" {
		if text[at] == line[0] {
			line = line[1:]
		} else {
			require.Equal(t, "\n", text[at:at+1], "the echo in %q", text)
		}
		at++
	}
	rest, found := strings.CutPrefix(text[at:], "\n")
	require.True(t, found, "%q", text)
	return rest
}

func terminalSSH(t *testing.T, addr, user string) visitor {
	session, err := sshClientAs(t, addr, user).NewSession()
	require.NoError(t, err)
	t.Cleanup(func() { session.Close() })
	timer := time.AfterFunc(30*time.Second, func() { session.Close() })
	t.Cleanup(func() { timer.Stop() })
	require.NoError(t, session.RequestPty("xterm", 40, 120, gossh.TerminalModes{}))
	stdin, err := session.StdinPipe()
	require.NoError(t, err)
	stdout, err := session.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, session.Shell())
	readPrompt(t, stdout, user)
	return func(command string) shellAnswer {
		_, err := io.WriteString(stdin, command+"\r")
		require.NoError(t, err)
		text, directory := readPrompt(t, stdout, user)
		return shellAnswer{output: withoutEcho(t, text, command), directory: directory}
	}
}

func terminalTelnet(t *testing.T, svc parser.GideonServiceConfiguration, tr tracer.Tracer, user string) visitor {
	svc.Protocol, svc.Address = "telnet", freeAddr(t)
	strategy := &TELNET.TelnetStrategy{}
	require.NoError(t, strategy.Init(svc, tr))
	t.Cleanup(func() { _ = strategy.Stop(svc) })
	conn, err := net.DialTimeout("tcp", svc.Address, 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(30*time.Second)))
	send := func(line string) {
		_, err := io.WriteString(conn, line+"\r\n")
		require.NoError(t, err)
	}
	time.Sleep(300 * time.Millisecond) // the server drops what comes during the negotiation
	send(user)
	readUntil(t, conn, "Password: ")
	send("root")
	readPrompt(t, conn, user)
	return func(command string) shellAnswer {
		send(command)
		text, directory := readPrompt(t, conn, user)
		return shellAnswer{output: text, directory: directory}
	}
}

// eachVisitor runs test as root and as another user, over every way to send
// commands. isSingle is set when each command has a shell of its own.
func eachVisitor(t *testing.T, reply string, test func(t *testing.T, user string, isSingle bool, send visitor, model *scriptedModel, tr *recordingTracer)) {
	t.Helper()
	for _, user := range []string{"root", "admin"} {
		for _, kind := range []string{"ssh command", "ssh interactive", "telnet"} {
			t.Run(user+" "+kind, func(t *testing.T) {
				model, svc := shellService(t, func(string) string { return reply })
				tr := &recordingTracer{}
				var send visitor
				switch kind {
				case "ssh command":
					send = singleCommands(t, startSSH(t, svc, tr), user)
				case "ssh interactive":
					send = terminalSSH(t, startSSH(t, svc, tr), user)
				default:
					send = terminalTelnet(t, svc, tr, user)
				}
				test(t, user, kind == "ssh command", send, model, tr)
			})
		}
	}
}

func assertNoLeak(t *testing.T, answer shellAnswer, command string) {
	t.Helper()
	for _, leak := range append(shelltest.Leaks(), "@ubuntu") {
		assert.NotContains(t, answer.text(), leak, "%.40s", command)
	}
}

// Whatever the model would say, a chain that looks for a directory, downloads a
// file and starts it looks as on a real host, and the model never sees it.
func TestDownloads_Chain(t *testing.T) {
	saved := regexp.MustCompile(`- 'loader\.sh' saved \[(\d+)/(\d+)\]\n\n?$`)
	for _, reply := range append(shelltest.Refusals(), shelltest.Prose) {
		eachVisitor(t, reply, func(t *testing.T, user string, isSingle bool, send visitor, model *scriptedModel, tr *recordingTracer) {
			check := func(command, output, errors string, status int) {
				t.Helper()
				answer := send(command)
				assertNoLeak(t, answer, command)
				if !isSingle {
					assert.Equal(t, output+errors, answer.text(), command)
					return
				}
				assert.Equal(t, output, answer.output, command)
				assert.Equal(t, errors, answer.errors, command)
				assert.Equal(t, status, answer.status, command)
			}
			for _, command := range shelltest.Chain()[:3] {
				check(command, "", "", 0)
			}

			download := send(shelltest.Download)
			assertNoLeak(t, download, shelltest.Download)
			assert.NotContains(t, download.text(), "rm:")
			assert.Equal(t, 1, strings.Count(download.text(), "saved ["), "only the first tool that works prints: %q", download.text())
			assert.True(t, strings.HasPrefix(download.text(), "--2"), "%q", download.text())
			assert.Contains(t, download.text(), "--  "+shelltest.URL+"\nConnecting to 192.0.2.10:80... connected.\n")
			found := saved.FindStringSubmatch(download.text())
			require.NotNil(t, found, "%q", download.text())
			assert.Equal(t, found[1], found[2])
			assert.Zero(t, download.status)

			// Only root may write to the root directory, which has the best score.
			directory := "/tmp"
			if user == "root" && !isSingle {
				directory = "/"
			}
			home := "/root"
			if user != "root" {
				home = "/home/" + user
			}
			name := strings.TrimSuffix(directory, "/") + "/loader.sh"
			if isSingle {
				assert.Empty(t, download.output, "all of it is on the error stream")
				check("pwd", home+"\n", "", 0)
				check(`echo "$persist_dir"`, "\n", "", 0)
			} else {
				assert.Equal(t, directory, download.directory)
				check("pwd", directory+"\n", "", 0)
				check(`echo "$persist_dir"`, directory+"\n", "", 0)
				check("ls loader.sh", "loader.sh\n", "", 0)
				check("./loader.sh telnet", "", "", 0)
			}
			listing := send("ls -l " + name)
			assert.Regexp(t, `^-rwxrwxrwx 1 `+user+` `+user+` `+found[1]+` [A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{5} `+name+`\n$`, listing.output)
			check("wc -c "+name, found[1]+" "+name+"\n", "", 0)
			check("sh "+name, "", "", 0)
			check("cat "+name, "", sshCanned+"\n", 254)
			check("chmod 600 "+name, "", "", 0)
			check(name, "", "bash: "+name+": Permission denied\n", 126)
			check("rm -f "+name, "", "", 0)
			check("ls "+name, "", "ls: cannot access '"+name+"': No such file or directory\n", 2)
			assert.Zero(t, model.calls())

			// The model is asked for these, and its answer is of no use.
			check("ps aux", "", "bash: /usr/bin/ps: Permission denied\n", 126)
			check("df -h", "", "bash: /usr/bin/df: Permission denied\n", 126)
			check("unknown-tool -x", "", "bash: unknown-tool: command not found\n", 127)
			assert.Equal(t, 3, model.calls())
			model.assertNoTrace(t, shelltest.Leaks()...)

			require.Eventually(t, func() bool { return len(commands(tr.all())) >= 15 }, 5*time.Second, 10*time.Millisecond)
			assert.Equal(t, shelltest.Chain(), commands(tr.all())[:4], "events have the full commands")
			assert.Equal(t, []string{"static", "static", "static", "static"}, sources(tr.all())[:4])
			for _, event := range tr.all() {
				for _, leak := range shelltest.Leaks() {
					assert.NotContains(t, event.CommandOutput, leak)
				}
				if event.Command != "" {
					assert.Equal(t, isSingle, event.Msg == "SSH Raw Command", event.Msg)
				}
			}
		})
	}
}

// What the model knows better still comes from it, exactly as a host sends it.
func TestDownloads_OtherCommands(t *testing.T) {
	eachVisitor(t, "model-answer", func(t *testing.T, _ string, isSingle bool, send visitor, model *scriptedModel, _ *recordingTracer) {
		for _, command := range []string{"ps aux", "ls /srv", "systemctl status cron"} {
			assert.Equal(t, "model-answer\n", send(command).output, command)
		}
		assert.Equal(t, 3, model.calls())
		assert.Equal(t, "yes\n", send("[ -w /tmp ] && echo yes || echo no").output)
		assert.Empty(t, send("if [ -d /tmp ]; then A=1; fi").text())
		if isSingle {
			assert.Equal(t, "x", send("printf x").output, "without a line break")
			assert.Equal(t, 3, send("exit 3").status)
			assert.Equal(t, 1, send("false").status)
		}
		assert.Equal(t, 3, model.calls())
	})
}

// A command that ends in the middle of something gets an answer, and the service
// goes on for everybody.
func TestShell_BrokenCommand(t *testing.T) {
	_, svc := shellService(t, func(string) string { return "model-answer" })
	tr := &recordingTracer{}
	addr := startSSH(t, svc, tr)
	single, terminal := singleCommands(t, addr, "root"), terminalSSH(t, addr, "root")
	for _, command := range shelltest.Broken() {
		single(command)
		assert.Equal(t, "root\n", single("whoami").output, command)
		if strings.Contains(command, "\n") {
			continue // a terminal sends it as several commands
		}
		terminal(command)
		assert.Equal(t, "root\n", terminal("whoami").output, command)
	}
	assert.Equal(t, "root\n", singleCommands(t, addr, "root")("whoami").output, "another connection")
}

// A download that nobody can follow does not reach the model either.
func TestDownloads_Unclear(t *testing.T) {
	eachVisitor(t, shelltest.Prose, func(t *testing.T, _ string, isSingle bool, send visitor, model *scriptedModel, tr *recordingTracer) {
		answer := send("wget -b " + shelltest.URL)
		assert.Equal(t, sshCanned+"\n", answer.text())
		if isSingle {
			assert.Equal(t, 254, answer.status)
		}
		assert.Zero(t, model.calls())
		assertSources(t, tr, "fallback")
	})
}
