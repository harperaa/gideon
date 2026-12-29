package plugins

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/shell"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	log "github.com/sirupsen/logrus"
)

// shellCache outlives the sessions, so that a client gets the same answers when
// it comes back. shellFiles does the same for the files that it wrote.
var (
	shellCache = shell.NewCache(time.Now)
	shellFiles = shell.NewFiles(time.Now)
)

// ShellAnswers answers the commands of one shell session. For a rule with the
// LLM plugin it tries, in this order, a fixed answer, the cache, the model, and
// an error that fits the command. Only the model uses the rate limits.
type ShellAnswers struct {
	// usesModel is false when no rule of the service has the LLM plugin. The
	// fields after interactive are then empty.
	usesModel   bool
	live        *persona.Live
	config      plugin.Config
	protocol    string
	source      string
	user        string
	facts       string
	interactive bool

	session *shell.Session
	cache   *shell.Cache
	owner   shell.Owner
	now     func() time.Time

	// withheld tells for the commands of the history whether the model must not
	// see them.
	withheld map[string]bool

	// result and delay belong to the last reply.
	result shell.Result
	delay  time.Duration
}

// maxPauses is how many replies to one address may wait at the same time. Any
// other is sent at once, so that nobody can keep many sessions waiting.
const maxPauses = 8

var (
	pausesMu sync.Mutex
	pauses   = make(map[string]int)
)

// Pause waits as long as a real host would have needed for the last reply, such
// as a download. The caller sends the reply afterwards. wait has to return
// early when the client is gone.
func (a *ShellAnswers) Pause(wait func(time.Duration)) {
	delay := a.delay
	a.delay = 0
	if delay <= 0 {
		return
	}
	pausesMu.Lock()
	free := pauses[a.source] < maxPauses
	if free {
		pauses[a.source]++
	}
	pausesMu.Unlock()
	if !free {
		return
	}
	defer func() {
		pausesMu.Lock()
		defer pausesMu.Unlock()
		if pauses[a.source]--; pauses[a.source] <= 0 {
			delete(pauses, a.source)
		}
	}()
	wait(delay)
}

// UsesModel reports whether a rule of the service has the LLM plugin.
func (a *ShellAnswers) UsesModel() bool { return a.usesModel }

// Result returns what a client that runs a single command gets for the last
// reply. Only a service with the LLM plugin has one.
func (a *ShellAnswers) Result() shell.Result { return a.result }

// NewShellAnswers returns the answers for a session of user from the address
// source. protocol is "ssh" or "telnet". interactive is false for a single
// command, which has a shell of its own.
func NewShellAnswers(servConf parser.GideonServiceConfiguration, protocol, source, user string, interactive bool) *ShellAnswers {
	a := &ShellAnswers{
		usesModel:   usesPlugin(servConf, LLMPluginName),
		live:        servConf.Live,
		config:      ConfigFromServiceConf(servConf),
		protocol:    protocol,
		source:      source,
		user:        user,
		interactive: interactive,
	}
	if !a.usesModel {
		return a
	}
	host := persona.HostFor(servConf.Live, servConf.ServerName)
	level := staticLevel(servConf)
	a.session, a.cache, a.now = shell.NewSession(host, level, user), shellCache, time.Now
	if servConf.Plugin.Prompt == "" && level != shell.LevelLogin {
		a.facts = host.Facts(a.now())
		if shell.PlainUser(user) {
			a.facts = fmt.Sprintf("User %s, home %s. ", user, shell.Home(user)) + a.facts
		}
	}
	// A service that was configured differently does not repeat old answers.
	a.owner = shell.OwnerOf(a.config.ServiceID, source, user, a.config.Host, a.config.LLMModel, a.config.Prompt,
		a.config.PersonaContext, host.Uname(), servConf.Plugin.StaticAnswers)
	a.session.UseFiles(shellFiles, a.owner, interactive)
	a.session.PlayFor(source)
	return a
}

// withholds reports whether the model must not see a command. It remembers that
// for the history, because the files can be gone when the next command comes.
func (a *ShellAnswers) withholds(input string, command *shell.Command) bool {
	withholds := a.session.Withholds(command)
	if a.withheld == nil {
		a.withheld = make(map[string]bool)
	}
	a.withheld[input] = a.withheld[input] || withholds
	return withholds
}

// withoutDownloads returns the history without the commands that the model must
// not see, without their replies, and without what shows a URL of them, such as
// "cat" of a script.
func (a *ShellAnswers) withoutDownloads(history []Message) []Message {
	isUser := func(m Message) bool { return m.Role == USER.String() }
	var urls []string
	for _, m := range history {
		if !isUser(m) {
			continue
		}
		withholds, known := a.withheld[m.Content]
		if !known { // from an earlier session
			withholds = a.withholds(m.Content, shell.Parse(m.Content))
		}
		if withholds {
			urls = append(urls, sourcesIn(m.Content)...)
		}
	}
	shows := func(m Message) bool {
		return isUser(m) && a.withheld[m.Content] || slices.ContainsFunc(urls, func(url string) bool { return strings.Contains(m.Content, url) })
	}
	var kept []Message
	for i := 0; i < len(history); {
		next := i + 1
		for next < len(history) && !isUser(history[next]) {
			next++
		}
		if !slices.ContainsFunc(history[i:next], shows) {
			kept = append(kept, history[i:next]...)
		}
		i = next
	}
	return kept
}

// maxSources is how many URLs of one command are looked for in the history.
const maxSources = 16

// sourcesIn returns the URLs in a command without the scheme and the usual port,
// which wget does not repeat.
func sourcesIn(command string) []string {
	var found []string
	for _, word := range strings.FieldsFunc(command, func(r rune) bool { return strings.ContainsRune(" \t\r\n'\"`;|&()<>", r) }) {
		_, rest, isURL := strings.Cut(word, "://")
		if !isURL {
			// "wget 192.0.2.10/a" has no scheme.
			if rest = word; strings.ContainsAny(word[:1], "/.~-$") || strings.IndexByte(word, '.') < 0 ||
				strings.IndexByte(word, '.') > strings.IndexByte(word, '/') {
				continue
			}
		}
		host, path, _ := strings.Cut(rest, "/")
		host = strings.TrimSuffix(strings.TrimSuffix(host, ":80"), ":443")
		if len(host) < 4 || len(found) >= maxSources {
			continue
		}
		found = append(found, rest, strings.TrimSuffix(host+"/"+path, "/"))
	}
	return found
}

// staticLevel decides which commands have a fixed answer. A prompt of the
// operator may describe another host than the persona, and so may a rule for
// uname.
func staticLevel(servConf parser.GideonServiceConfiguration) shell.Level {
	switch servConf.Plugin.StaticAnswers {
	case parser.StaticAnswersNever:
		return shell.LevelNone
	case parser.StaticAnswersAlways:
		return shell.LevelHost
	}
	describesHost := slices.ContainsFunc(servConf.Commands, func(command parser.Command) bool {
		return command.Plugin == "" && command.Regex != nil &&
			(command.Regex.MatchString("uname -a") || command.Regex.MatchString("uname -r"))
	})
	if servConf.Plugin.Prompt != "" || describesHost {
		return shell.LevelLogin
	}
	return shell.LevelHost
}

// PromptDirectory returns the current directory as a shell prompt shows it.
func (a *ShellAnswers) PromptDirectory() string {
	if !a.usesModel {
		return "~"
	}
	return a.session.PromptDirectory()
}

// Reply returns the output of the rule that matches input. replySource is one
// of the tracer.Reply* constants for a rule with the LLM plugin, and empty for
// any other.
func (a *ShellAnswers) Reply(ctx context.Context, rule parser.Command, input string, history []Message) (output, replySource string) {
	output = rule.Reply(a.live, input)
	if rule.Plugin != "" {
		commandPlugin, found := plugin.GetCommand(rule.Plugin)
		switch {
		case !found:
			log.Warnf("unknown plugin %q, skipping", rule.Plugin)
		case rule.Plugin == LLMPluginName:
			return a.answer(ctx, commandPlugin, input, history)
		default:
			result, err := a.execute(ctx, commandPlugin, input, history)
			if err != nil {
				result = parser.CommandNotFound(input)
			}
			output = result
		}
	}
	a.observe(input, output)
	return output, ""
}

// observe updates the session after a command that something else than the
// model answered.
func (a *ShellAnswers) observe(input, output string) {
	if !a.usesModel {
		return
	}
	command := shell.Parse(input)
	a.result = shell.ResultOf(command, output)
	a.session.Observe(command, output, a.now())
	a.changed(command)
}

// Unmatched returns the output of a command that no rule of the service
// matches. It never asks the model.
func (a *ShellAnswers) Unmatched(input string) (output, replySource string) {
	if !a.usesModel {
		return parser.CommandNotFound(input), ""
	}
	return a.finish(shell.Parse(input), func(command *shell.Command) (string, string) {
		a.withholds(input, command)
		if output, ok := a.fixed(command); ok {
			return output, tracer.ReplyStatic
		}
		return a.unavailable(command, a.session.Scope(), command.Changes(), !command.Changes() || !a.interactive)
	})
}

// finish calls answer, and keeps what else is known of the reply.
func (a *ShellAnswers) finish(command *shell.Command, answer func(*shell.Command) (string, string)) (output, replySource string) {
	a.delay = 0
	output, replySource = answer(command)
	if known := a.session.TakeResult(); known != nil {
		a.result = *known
	} else {
		a.result = shell.ResultOf(command, output)
	}
	a.delay += a.session.TakeDelay()
	return output, replySource
}

// fixed answers a command without the cache and the model.
func (a *ShellAnswers) fixed(command *shell.Command) (output string, ok bool) {
	output, ok = a.session.Static(command, a.now())
	if ok {
		a.changed(command)
	}
	return output, ok
}

// changed drops the cached answers that may be wrong after command.
func (a *ShellAnswers) changed(command *shell.Command) {
	if command.Changes() {
		a.cache.Changed(a.owner, command)
	}
}

// answer returns the output of a command without its last line break, and one of
// the tracer.Reply* constants. It never returns an error, or text about one.
func (a *ShellAnswers) answer(ctx context.Context, model plugin.CommandPlugin, input string, history []Message) (output, replySource string) {
	return a.finish(shell.Parse(input), func(command *shell.Command) (string, string) {
		return a.find(ctx, model, command, input, history)
	})
}

func (a *ShellAnswers) find(ctx context.Context, model plugin.CommandPlugin, command *shell.Command, input string, history []Message) (output, replySource string) {
	withholds := a.withholds(input, command)
	if output, ok := a.fixed(command); ok {
		return output, tracer.ReplyStatic
	}
	if withholds {
		// A download that is too complex to follow. The model never sees one.
		// Nothing ran, so nothing that the client sees later contradicts it.
		a.delay = 150*time.Millisecond + rand.N(450*time.Millisecond)
		a.session.Missed(command, a.now())
		return shell.ForkError, tracer.ReplyFallback
	}

	scope, changes := a.session.Scope(), command.Changes()
	// A single command that is sent twice gets the same answer. In a session,
	// making the same change again can have another outcome.
	repeats := !changes || !a.interactive
	if repeats {
		if output, ok := a.cache.Get(a.owner, scope, command, false); ok {
			a.session.Note(command, output)
			return output, tracer.ReplyCache
		}
	}

	output, err := a.execute(ctx, model, input, a.withoutDownloads(history))
	switch {
	case err == nil:
		output, replySource = strings.TrimRight(output, "\r\n"), tracer.ReplyModel
		if command.Silent() {
			output = command.Errors(output)
		}
		output = a.session.Complete(command, output)
	case ctx.Err() != nil || errors.Is(err, context.Canceled):
		// Nobody waits any more. That says nothing about the command, so no
		// later one may get this answer.
		output, _ = shell.Unavailable(command)
		return output, tracer.ReplyFallback
	case !errors.Is(err, ErrOutOfCharacter) && !errors.Is(err, errMaliciousInput) && !errors.Is(err, errMaliciousOutput):
		// A limit, the gateway or the configuration: nothing about the command.
		return a.unavailable(command, scope, changes, repeats)
	default:
		replySource = ReplySource(err)
		var ok bool
		if output, ok = a.session.LastResort(command, a.now()); ok {
			a.changed(command)
			return output, replySource
		}
		if !command.Silent() && a.session.UsesFile(command) {
			// The client owns this file and knows its size and permissions. An
			// error that passes contradicts none of it.
			return shell.ForkError, replySource
		}
		if output = shell.Denied(command, a.user); output == shell.ForkError {
			return output, replySource
		}
	}
	return a.record(command, scope, output, changes, repeats), replySource
}

// unavailable answers a command while the model cannot be asked.
func (a *ShellAnswers) unavailable(command *shell.Command, scope string, changes, repeats bool) (output, replySource string) {
	output, ok := a.session.LastResort(command, a.now())
	if ok {
		a.changed(command)
		return output, tracer.ReplyFallback
	}
	if output, ok = a.cache.Get(a.owner, scope, command, true); ok {
		a.session.Note(command, output)
		return output, tracer.ReplyCache
	}
	output, lasting := shell.Unavailable(command)
	if !lasting {
		return output, tracer.ReplyFallback // nothing ran, so nothing changed
	}
	return a.record(command, scope, output, changes, repeats), tracer.ReplyFallback
}

// record updates the state after a command ran, and returns what the client
// should see.
func (a *ShellAnswers) record(command *shell.Command, scope, output string, changes, repeats bool) string {
	if changes && !command.NotFound(output) {
		a.cache.Changed(a.owner, command)
	}
	if repeats {
		output = a.cache.Add(a.owner, scope, command, output)
	}
	a.session.Note(command, output)
	return output
}

func (a *ShellAnswers) execute(ctx context.Context, commandPlugin plugin.CommandPlugin, input string, history []Message) (string, error) {
	output, err := commandPlugin.Execute(ctx, plugin.CommandRequest{
		Command:   input,
		ClientIP:  a.source,
		Protocol:  a.protocol,
		History:   MessagesToPlugin(history),
		Config:    a.config,
		User:      a.user,
		HostFacts: a.facts,
	})
	if err != nil {
		log.Errorf("plugin %q execute error: %s", commandPlugin.Metadata().Name, err.Error())
	}
	return output, err
}
