package SSH

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/historystore"
	"github.com/harperaa/gideon/v3/internal/identity"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/internal/shell"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/trail"

	"github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
	"golang.org/x/term"
)

type SSHStrategy struct {
	Sessions *historystore.HistoryStore
	servers  map[string]*sshServer
	// draining holds servers removed by Stop whose sessions are still open.
	draining    map[*sshServer]struct{}
	serversMu   sync.RWMutex
	cleanerOnce sync.Once
	// capture is nil unless artifact capture is enabled.
	capture *artifacts.Capturer
	// canaries is nil unless canaries are enabled.
	canaries *canary.Detector
	// install has the host key. Without it, every start creates another one.
	install *identity.Install
	// agentFiles is empty unless core.bait.agentFiles is on.
	agentFiles []bait.AgentFile
	// trail is nil unless core.canaries.credentialTrail is on.
	trail *trail.Trail
}

// SetInstall makes services started from now on use the host key of the
// installation.
func (sshStrategy *SSHStrategy) SetInstall(install *identity.Install) {
	sshStrategy.install = install
}

// SetCanaries makes services started from now on look for canaries.
func (sshStrategy *SSHStrategy) SetCanaries(canaries *canary.Detector) {
	sshStrategy.canaries = canaries
}

// SetArtifactCapture makes services started from now on capture uploads and
// record download URLs.
func (sshStrategy *SSHStrategy) SetArtifactCapture(capture *artifacts.Capturer) {
	sshStrategy.capture = capture
}

func (sshStrategy *SSHStrategy) Init(servConf parser.GideonServiceConfiguration, tr tracer.Tracer) error {
	if sshStrategy.Sessions == nil {
		sshStrategy.Sessions = historystore.NewHistoryStore()
	}
	sshStrategy.cleanerOnce.Do(func() {
		go sshStrategy.Sessions.HistoryCleaner()
	})

	capture, canaries, files := sshStrategy.capture, sshStrategy.canaries, sshStrategy.agentFiles
	credentialTrail := sshStrategy.trail
	servConf.PromptBait = canaries.Prompt(canary.PromptSSH, servConf.Address)
	server := &ssh.Server{
		Addr:        servConf.Address,
		MaxTimeout:  time.Duration(servConf.DeadlineTimeoutSeconds) * time.Second,
		IdleTimeout: time.Duration(servConf.DeadlineTimeoutSeconds) * time.Second,
		Version:     servConf.ServerVersion,
		Handler: func(sess ssh.Session) {
			files, tr := withTrailNote(sess.Context(), credentialTrail, files, tr)
			handleSession(sess, withAgentFiles(servConf, sess.User(), files), tr, sshStrategy.Sessions, capture, canaries)
		},
		PasswordHandler: func(ctx ssh.Context, password string) bool {
			return handlePassword(ctx, password, servConf, tr, canaries, credentialTrail)
		},
	}
	hostKey, err := sshStrategy.install.HostKeyOf(servConf.HostRole)
	if err != nil {
		return err
	}
	if hostKey != nil {
		server.AddHostKey(hostKey)
	}

	ln, err := net.Listen("tcp", servConf.Address)
	if err != nil {
		return err
	}

	sshStrategy.serversMu.Lock()
	defer sshStrategy.serversMu.Unlock()
	if sshStrategy.servers == nil {
		sshStrategy.servers = make(map[string]*sshServer)
	}
	sshStrategy.servers[servConf.Address] = startServer(server, ln)
	credentialTrail.Started(servConf.Address, trail.Shell)
	return nil
}

func handleSession(sess ssh.Session, servConf parser.GideonServiceConfiguration, tr tracer.Tracer, sessions *historystore.HistoryStore, capture *artifacts.Capturer, canaries *canary.Detector) {
	uuidSession := uuid.New()

	host, port, _ := net.SplitHostPort(sess.RemoteAddr().String())
	// The space keeps user "1root" of one address apart from "root" of another.
	sessionKey := "SSH" + host + " " + sess.User()
	origin := artifacts.Origin{
		Protocol:       tracer.SSH.String(),
		Service:        servConf.Description,
		ServiceAddress: servConf.Address,
		SessionID:      uuidSession.String(),
		RemoteAddr:     sess.RemoteAddr().String(),
		SourceIP:       host,
		SourcePort:     port,
	}

	if capture.Enabled() && isSCPUpload(sess.RawCommand()) {
		tr.TraceEvent(tracer.Event{
			Msg:         "SSH Raw Command",
			Protocol:    tracer.SSH.String(),
			RemoteAddr:  sess.RemoteAddr().String(),
			SourceIp:    host,
			SourcePort:  port,
			Status:      tracer.Start.String(),
			ID:          uuidSession.String(),
			Environ:     strings.Join(sess.Environ(), ","),
			User:        sess.User(),
			Description: servConf.Description,
			Command:     sess.RawCommand(),
			Handler:     "scp_upload",
		})
		canaries.Command(origin, sess.RawCommand())
		if err := receiveSCP(sess, capture, origin); err != nil {
			log.Debugf("SCP upload ended early: %s", err.Error())
		}
		return
	}

	if sess.RawCommand() != "" {
		var histories []plugins.Message
		if sessions.HasKey(sessionKey) {
			histories = sessions.Query(sessionKey)
		}
		answers := plugins.NewShellAnswers(servConf, "ssh", host, sess.User(), false)
		index := slices.IndexFunc(servConf.Commands, func(command parser.Command) bool { return command.Regex.MatchString(sess.RawCommand()) })
		// A command without a rule gets an answer from an LLM shell. Any other
		// service shows its terminal below.
		if index >= 0 || answers.UsesModel() {
			command := parser.Command{Name: "not_found"}
			var commandOutput, replySource string
			if index >= 0 {
				command = servConf.Commands[index]
				// The event has the reply even when the client is gone.
				commandOutput, replySource = answers.Reply(context.Background(), command, sess.RawCommand(), histories)
			} else {
				commandOutput, replySource = answers.Unmatched(sess.RawCommand())
			}
			if keepsHistory(command) {
				var newEntries []plugins.Message
				newEntries = append(newEntries, plugins.Message{Role: plugins.USER.String(), Content: sess.RawCommand()})
				newEntries = append(newEntries, plugins.Message{Role: plugins.ASSISTANT.String(), Content: commandOutput})
				sessions.Append(sessionKey, newEntries...)
			}

			answers.Pause(func(delay time.Duration) { pause(sess.Context(), delay) })
			if answers.UsesModel() {
				writeResult(sess, answers.Result())
			} else {
				writeOutput(sess, commandOutput, replySource)
			}

			tr.TraceEvent(tracer.Event{
				Msg:           "SSH Raw Command",
				Protocol:      tracer.SSH.String(),
				RemoteAddr:    sess.RemoteAddr().String(),
				SourceIp:      host,
				SourcePort:    port,
				Status:        tracer.Start.String(),
				ID:            uuidSession.String(),
				Environ:       strings.Join(sess.Environ(), ","),
				User:          sess.User(),
				Description:   servConf.Description,
				Command:       sess.RawCommand(),
				CommandOutput: commandOutput,
				ReplySource:   replySource,
				Handler:       command.Name,
				Severity:      command.Severity,
				Stage:         command.Stage,
				ArtifactURLs:  capture.Command(origin, sess.RawCommand()),
			})
			canaries.Command(origin, sess.RawCommand())
			writeCommandPrompt(sess, servConf.PromptBait, commandOutput)
			if answers.UsesModel() {
				sess.Exit(answers.Result().Status) // otherwise the server sends 0
			}
			return
		}
	}

	tr.TraceEvent(tracer.Event{
		Msg:         "New SSH Terminal Session",
		Protocol:    tracer.SSH.String(),
		RemoteAddr:  sess.RemoteAddr().String(),
		SourceIp:    host,
		SourcePort:  port,
		Status:      tracer.Start.String(),
		ID:          uuidSession.String(),
		Environ:     strings.Join(sess.Environ(), ","),
		User:        sess.User(),
		Description: servConf.Description,
		// Set when a raw command matched no rule and fell through to here.
		ArtifactURLs: capture.Command(origin, sess.RawCommand()),
	})
	canaries.Command(origin, sess.RawCommand())

	typed := newTypedInput(sess)
	terminal := term.NewTerminal(typed, buildPrompt(sess.User(), servConf.ServerName))
	// Like the message of the day, which a single command does not show.
	if sess.RawCommand() != "" {
		writeCommandPrompt(sess, servConf.PromptBait, "")
	} else if servConf.PromptBait != "" {
		terminal.Write([]byte(servConf.PromptBait + "\n"))
	}
	var histories []plugins.Message
	if sessions.HasKey(sessionKey) {
		histories = sessions.Query(sessionKey)
	}
	answers := plugins.NewShellAnswers(servConf, "ssh", host, sess.User(), true)

	for {
		commandInput, err := terminal.ReadLine()
		if err != nil {
			break
		}
		receivedAt, keystrokes := time.Now(), typed.take()
		if commandInput == "exit" {
			break
		}
		if changesDirectory.MatchString(commandInput) {
			servConf.Commands = leaveHome(servConf.Commands)
		}
		matched := false
		for _, command := range servConf.Commands {
			if command.Regex.MatchString(commandInput) {
				matched = true
				commandOutput, replySource := answers.Reply(context.Background(), command, commandInput, histories)
				if keepsHistory(command) {
					var newEntries []plugins.Message
					newEntries = append(newEntries, plugins.Message{Role: plugins.USER.String(), Content: commandInput})
					newEntries = append(newEntries, plugins.Message{Role: plugins.ASSISTANT.String(), Content: commandOutput})
					sessions.Append(sessionKey, newEntries...)
					histories = append(histories, newEntries...)
				}

				answers.Pause(func(delay time.Duration) { pause(sess.Context(), delay) })
				writeOutput(terminal, commandOutput, replySource)
				terminal.SetPrompt(promptIn(sess.User(), servConf.ServerName, answers.PromptDirectory()))

				tr.TraceEvent(tracer.Event{
					Msg:           "SSH Terminal Session Interaction",
					RemoteAddr:    sess.RemoteAddr().String(),
					SourceIp:      host,
					SourcePort:    port,
					Status:        tracer.Interaction.String(),
					Command:       commandInput,
					CommandOutput: commandOutput,
					ReplySource:   replySource,
					ID:            uuidSession.String(),
					Protocol:      tracer.SSH.String(),
					Description:   servConf.Description,
					Handler:       command.Name,
					Severity:      command.Severity,
					Stage:         command.Stage,
					ArtifactURLs:  capture.Command(origin, commandInput),
					ReceivedAt:    receivedAt,
					Keystrokes:    keystrokes,
				})
				break
			}
		}
		canaries.Command(origin, commandInput)
		if matched {
			continue
		}
		// Commands that match no rule are not traced, unless they download.
		if urls := capture.Command(origin, commandInput); len(urls) > 0 {
			tr.TraceEvent(tracer.Event{
				Msg:          "SSH Terminal Session Interaction",
				RemoteAddr:   sess.RemoteAddr().String(),
				SourceIp:     host,
				SourcePort:   port,
				Status:       tracer.Interaction.String(),
				Command:      commandInput,
				ID:           uuidSession.String(),
				Protocol:     tracer.SSH.String(),
				Description:  servConf.Description,
				ArtifactURLs: urls,
				ReceivedAt:   receivedAt,
				Keystrokes:   keystrokes,
			})
		}
	}

	tr.TraceEvent(tracer.Event{
		Msg:      "End SSH Session",
		Status:   tracer.End.String(),
		ID:       uuidSession.String(),
		Protocol: tracer.SSH.String(),
	})
}

func handlePassword(ctx ssh.Context, password string, servConf parser.GideonServiceConfiguration, tr tracer.Tracer, canaries *canary.Detector, credentialTrail *trail.Trail) bool {
	host, port, _ := net.SplitHostPort(ctx.RemoteAddr().String())
	id := uuid.New().String()

	attempt := tracer.Event{
		Msg:         "New SSH Login Attempt",
		Protocol:    tracer.SSH.String(),
		Status:      tracer.Stateless.String(),
		User:        ctx.User(),
		Password:    password,
		Client:      ctx.ClientVersion(),
		RemoteAddr:  ctx.RemoteAddr().String(),
		SourceIp:    host,
		SourcePort:  port,
		ID:          id,
		Description: servConf.Description,
	}
	tr.TraceEvent(attempt)
	canaries.Login(artifacts.Origin{
		Protocol:       tracer.SSH.String(),
		Service:        servConf.Description,
		ServiceAddress: servConf.Address,
		SessionID:      id,
		RemoteAddr:     ctx.RemoteAddr().String(),
		SourceIP:       host,
		SourcePort:     port,
	}, tracer.CanarySSHLogin, ctx.User(), password)
	if credentialTrail.Login(ctx.User(), password, attempt) {
		ctx.SetValue(trailLogin{}, true)
		return true
	}
	matched, err := regexp.MatchString(servConf.PasswordRegex, password)
	if err != nil {
		log.Errorf("error matching password regex: %s", err.Error())
		return false
	}
	return matched
}

// StopAll closes every listener, then drains every live and stopped server in
// parallel. Connections may end on their own until ctx is done; the ones left
// then are closed. Reaching the deadline is not an error.
func (sshStrategy *SSHStrategy) StopAll(ctx context.Context) error {
	if sshStrategy.Sessions != nil {
		sshStrategy.Sessions.Close()
	}
	sshStrategy.cleanerOnce = sync.Once{}

	sshStrategy.serversMu.Lock()
	live := sshStrategy.servers
	sshStrategy.servers = nil
	servers := make([]*sshServer, 0, len(live)+len(sshStrategy.draining))
	for server := range sshStrategy.draining {
		servers = append(servers, server)
	}
	sshStrategy.serversMu.Unlock()

	var errs []error
	for _, server := range live {
		if err := server.stopListening(); err != nil {
			log.Errorf("error shutting down SSH server: %s", err.Error())
			errs = append(errs, err)
		}
		servers = append(servers, server)
	}

	var wg sync.WaitGroup
	for _, server := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			server.drain(ctx)
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return fmt.Errorf("ssh stop errors: %w", errors.Join(errs...))
	}
	return nil
}

// Stop closes the service's listener and forgets the server. Open sessions
// keep running: the server drains in the background until they end, or
// until StopAll force-closes it.
func (sshStrategy *SSHStrategy) Stop(servConf parser.GideonServiceConfiguration) error {
	sshStrategy.serversMu.Lock()
	server, ok := sshStrategy.servers[servConf.Address]
	if !ok {
		sshStrategy.serversMu.Unlock()
		return nil
	}
	delete(sshStrategy.servers, servConf.Address)
	if sshStrategy.draining == nil {
		sshStrategy.draining = make(map[*sshServer]struct{})
	}
	sshStrategy.draining[server] = struct{}{}
	sshStrategy.serversMu.Unlock()
	sshStrategy.trail.Stopped(servConf.Address)

	err := server.stopListening()
	go func() {
		server.drain(context.Background())
		sshStrategy.serversMu.Lock()
		delete(sshStrategy.draining, server)
		sshStrategy.serversMu.Unlock()
	}()
	if err != nil {
		log.Errorf("error closing SSH listener on %s: %s", servConf.Address, err.Error())
	}
	return err
}

func buildPrompt(user string, serverName string) string {
	return promptIn(user, serverName, "~")
}

func promptIn(user, serverName, directory string) string {
	sign := "$"
	if user == "root" {
		sign = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", user, serverName, directory, sign)
}

// pause waits until the delay is over or the client is gone. Tests replace it.
var pause = func(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// writeResult writes exactly what a single command prints. On a terminal, both
// streams are one.
func writeResult(sess ssh.Session, result shell.Result) {
	_, _, terminal := sess.Pty()
	for _, piece := range result.Pieces {
		if piece.Error && !terminal {
			sess.Stderr().Write([]byte(piece.Text))
			continue
		}
		sess.Write([]byte(piece.Text))
	}
}

// writeOutput writes the output of a command and a line break. A command of an
// LLM shell that prints nothing, such as "cd", gets no empty line.
func writeOutput(w io.Writer, output, replySource string) {
	if replySource != "" {
		if output == "" {
			return
		}
		output = strings.TrimSuffix(output, "\n") // an empty last line has its own
	}
	w.Write(append([]byte(output), '\n'))
}
