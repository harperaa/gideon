package shell

import (
	"fmt"
	"io/fs"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/harperaa/gideon/v3/internal/persona"
	log "github.com/sirupsen/logrus"
)

// Level says which commands have a fixed answer.
type Level int

const (
	// LevelNone answers nothing.
	LevelNone Level = iota
	// LevelLogin answers only what follows from the login, the host name that
	// the service shows, the clock or the command itself.
	LevelLogin
	// LevelHost also answers what describes the host, such as uname.
	LevelHost
)

// Session is the state of one shell: a single command, or everything that a
// client types between login and exit. It is not safe for concurrent use.
type Session struct {
	host  *persona.Host
	level Level
	user  string
	home  string

	directory string
	previous  string
	// lost is set when the directory is not known for sure.
	lost bool
	// switched is set when the fixed answers may no longer be true.
	switched bool
	// generation is 0 until the client changes the environment of the shell. It
	// then differs from that of every other session.
	generation uint64

	// files is nil unless UseFiles was called. edits are changes of files that
	// are not saved yet.
	files       *Files
	owner       Owner
	interactive bool
	// source is the address of the client, see PlayFor.
	source string
	edits  []file
	// options is set after "umask" or "set", which can change what a
	// redirection does.
	options bool
	// jobs counts the started ones, and process is the number of the last.
	jobs    int
	process int

	// foreign is set when the shell may belong to another user or host.
	foreign bool
	// mask is what "umask" shows.
	mask fs.FileMode
	// variables are the ones that the client set. hazy is set when there may be
	// others.
	variables map[string]value
	hazy      bool
	// forgot is set while a player no longer trusts the saved files.
	forgot bool
	// delay is how long the last answer would have taken, see TakeDelay. result
	// is what else is known of it, see TakeResult.
	delay  time.Duration
	result *Result
	// work is only set in a player.
	work *budget
}

// Limits of the variables of a session.
const (
	maxVariables     = 64
	maxNameBytes     = 128
	maxVariableBytes = 1024
)

var generations atomic.Uint64

// NewSession returns a fresh shell of user.
func NewSession(host *persona.Host, level Level, user string) *Session {
	home := Home(user)
	return &Session{host: host, level: level, user: user, home: home, directory: home, mask: 0o022}
}

// PlayFor sets the address of the client, which only gets a share of the scripts
// that are played at the same time.
func (s *Session) PlayFor(source string) { s.source = source }

// TakeDelay returns how long a real host would have needed for the last answer,
// and forgets it. Only downloads and "sleep" take time.
func (s *Session) TakeDelay() time.Duration {
	delay := s.delay
	s.delay = 0
	return delay
}

// TakeResult returns the streams and the exit status of the last answer, and
// forgets them. It returns nil when only the text is known, see ResultOf.
func (s *Session) TakeResult() *Result {
	result := s.result
	s.result = nil
	return result
}

// Withholds reports whether the model must not see a command, because it is a
// download, or starts a file that may have one. The operator can still leave
// everything to the model.
func (s *Session) Withholds(c *Command) (withholds bool) {
	if s.level == LevelNone {
		return false
	}
	defer func() {
		if reason := recover(); reason != nil {
			logFailure(reason)
			withholds = true
		}
	}()
	return c.Downloads() || s.startsDownload(c)
}

// startsDownload reports whether the command may start a file with a download in
// it, also when another program reads the file, as in "cat a.sh | sh". Only the
// name counts, because the directory can be unknown.
func (s *Session) startsDownload(c *Command) bool {
	// "$(cat a.sh)" runs the output without the name of a program.
	if !c.runsPrograms() && !slices.ContainsFunc(c.segments, func(g *segment) bool { return !g.outputStays(true) }) {
		return false
	}
	names := make(map[string]bool)
	for name, f := range s.allFiles() {
		if !f.gone && !f.mode.IsDir() && (f.vague || f.downloads) {
			names[path.Base(name)] = true
		}
	}
	isNamed := func(word string) bool { return names[path.Base(word)] }
	return len(names) > 0 && slices.ContainsFunc(c.segments, func(g *segment) bool {
		if slices.ContainsFunc(g.read, isNamed) {
			return true
		}
		// "ls" and "rm" do not read a file, but the name can go on to "xargs sh".
		reads := textPrograms[g.name] || filePrograms[g.name] || g.name == "mv" || g.name == "ln" ||
			!g.harmless() && !g.namesOnly() || !g.outputStays(false)
		return reads && slices.ContainsFunc(g.words, isNamed)
	})
}

// Missed remembers that a command that was withheld did not write its files.
func (s *Session) Missed(c *Command, now time.Time) {
	if s.files == nil || s.switched || s.lost || !PlainUser(s.user) {
		return
	}
	for _, g := range c.segments {
		names := g.written
		if g.name == "tee" {
			names = slices.Concat(names, g.operands())
		}
		for _, name := range names {
			full, ok := s.resolve(c, name)
			if _, found := s.lookup(full); !ok || found || !isPlainPath(full) || isSystemPath(full) {
				continue
			}
			if exists, _ := s.isDirectory(full); !exists {
				s.files.put(s.owner, file{path: full, gone: true, modified: now})
			}
		}
	}
}

// logFailure records a mistake of this package, from the function that recovers.
// What the client typed is not in the line.
func logFailure(reason any) {
	log.Errorf("a shell command could not be worked out: %T in %s", reason, failedAt())
}

// failedAt returns the function and line of our own code that failed.
func failedAt() string {
	callers := make([]uintptr, 64)
	frames := runtime.CallersFrames(callers[:runtime.Callers(2, callers)])
	panicked := false
	for {
		frame, more := frames.Next()
		if panicked && strings.HasPrefix(frame.Function, "github.com/harperaa/gideon/") {
			return fmt.Sprintf("%s:%d", path.Base(frame.Function), frame.Line)
		}
		panicked = panicked || frame.Function == "runtime.gopanic"
		if !more {
			return "an unknown place"
		}
	}
}

// attempt calls answer. When that fails, the session stays as it was, and the
// command counts as not understood.
func (s *Session) attempt(answer func() (string, bool)) (output string, ok bool) {
	before := *s
	defer func() {
		if reason := recover(); reason != nil {
			logFailure(reason)
			*s, output, ok = before, "", false
		}
	}()
	return answer()
}

// Home returns the home directory of a login user.
func Home(user string) string {
	if user == "root" {
		return "/root"
	}
	return "/home/" + strings.Trim(path.Clean("/"+user), "/")
}

// PlainUser reports whether user is a normal account name. Other names are free
// text of the client.
func PlainUser(user string) bool {
	return user != "" && len(user) <= 32 && user[0] != '-' && strings.Trim(user, ".") != "" &&
		!strings.ContainsFunc(user, func(r rune) bool {
			return r != '_' && r != '-' && r != '.' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
		})
}

// Scope tells apart the states of a shell in which the same command can have
// different answers.
func (s *Session) Scope() string {
	return fmt.Sprintf("%d %s", s.generation, s.directory)
}

// PromptDirectory returns the directory as a shell prompt shows it.
func (s *Session) PromptDirectory() string {
	if rest, found := strings.CutPrefix(s.directory, s.home); found && (rest == "" || rest[0] == '/') {
		return "~" + rest
	}
	return s.directory
}

// DirectoryCommand returns the "cd" that leads to the current directory, always
// in one line, and nothing when the directory is not known for sure.
func (s *Session) DirectoryCommand() string {
	switch {
	case s.lost:
		return ""
	case s.directory == s.home:
		return "cd"
	}
	return "cd " + quotePath(s.directory)
}

// quotePath writes a path as one word of the shell. The client chose its name.
func quotePath(name string) string {
	if isPlainPath(name) {
		return name
	}
	if utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'"
	}
	var quoted strings.Builder
	quoted.WriteString("$'")
	for _, c := range []byte(name) {
		switch {
		case c == '\'' || c == '\\':
			quoted.WriteString(`\` + string(rune(c)))
		case c < ' ' || c > '~':
			fmt.Fprintf(&quoted, `\x%02x`, c)
		default:
			quoted.WriteByte(c)
		}
	}
	return quoted.String() + "'"
}

const maxStaticSegments = 16

// Static answers a simple command from fixed values, and a script when it is
// clear what the client would see. It changes the directory for "cd", and the
// known files and variables. The output has no last line break, unless its last
// line is empty.
func (s *Session) Static(c *Command, now time.Time) (string, bool) {
	return s.attempt(func() (string, bool) {
		if !s.switched && !s.lost {
			if output, ok := s.static(c, now, s.level); ok {
				return output, true
			}
		}
		if s.level == LevelNone {
			return "", false
		}
		return s.play(c, now, false)
	})
}

// LastResort is Static for a command that nothing else can answer. An answer
// that may be wrong is then better than an error that surely is.
func (s *Session) LastResort(c *Command, now time.Time) (string, bool) {
	return s.attempt(func() (string, bool) {
		if output, ok := s.static(c, now, LevelHost); ok {
			return output, true
		}
		return s.play(c, now, true)
	})
}

func (s *Session) static(c *Command, now time.Time, level Level) (string, bool) {
	next, output, ok := s.run(c, now, level)
	if !ok {
		return "", false
	}
	s.save(next.edits)
	next.edits = nil
	*s = next
	return output, true
}

// Observe updates the state after a command that a rule of the operator
// answered with output.
func (s *Session) Observe(c *Command, output string, now time.Time) {
	next, _, ok := s.run(c, now, s.level)
	if !ok || s.switched || s.lost {
		s.Note(c, output)
		return
	}
	s.followFiles(c, output)
	next.edits = nil
	*s = next
}

// run returns the output of a simple command and the state after it. It changes
// nothing itself.
func (s *Session) run(c *Command, now time.Time, level Level) (next Session, output string, ok bool) {
	next = *s
	if level == LevelNone || c.joined || c.expands || c.truncated || len(c.segments) > maxStaticSegments {
		return next, "", false
	}
	if len(c.segments) == 0 {
		return next, "", c.text == ""
	}
	var lines []string
	for _, segment := range c.segments {
		if segment.assigns || segment.wrapper != "" {
			return next, "", false
		}
		if text, ok := next.file(c, segment, now); ok {
			if text != "" {
				lines = append(lines, strings.Split(strings.TrimSuffix(text, "\n"), "\n")...)
			}
			continue
		}
		if segment.redirects > 0 || c.background || c.tilde && segment.name != "cd" {
			return next, "", false
		}
		if segment.name == "cd" {
			output, ok := next.changeDirectory(segment.args)
			if !ok || output != "" && len(c.segments) > 1 {
				return next, "", false
			}
			if output != "" {
				lines = append(lines, output)
			}
			continue
		}
		output, ok := next.answer(segment, now, level)
		if !ok {
			return next, "", false
		}
		if segment.name != "true" && segment.name != ":" {
			lines = append(lines, output)
		}
	}
	output = strings.Join(lines, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		output += "\n" // an empty line, unlike no output
	}
	return next, output, true
}

func (s *Session) answer(segment *segment, now time.Time, level Level) (string, bool) {
	args := segment.args
	switch segment.name {
	case "echo":
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return "", false
		}
		return strings.Join(args, " "), true
	case "true", ":":
		return "", len(args) == 0
	case "pwd":
		return s.directory, len(args) == 0
	case "whoami":
		return s.user, len(args) == 0 && PlainUser(s.user)
	case "id":
		return s.id(args)
	case "hostname":
		return s.hostname(args)
	case "date":
		return date(args, now)
	}
	if level < LevelHost {
		return "", false
	}
	switch segment.name {
	case "cat":
		if len(args) != 1 || !mountTables[args[0]] {
			return "", false
		}
		return strings.TrimSuffix(s.host.MountTable(), "\n"), true
	case "uname":
		return s.uname(args)
	case "arch":
		return s.host.Machine(), len(args) == 0
	case "nproc":
		return strconv.Itoa(s.host.CPUs()), len(args) == 0 || len(args) == 1 && args[0] == "--all"
	case "uptime":
		switch {
		case len(args) == 0:
			return s.host.Uptime(now), true
		case len(args) == 1 && args[0] == "-s":
			return s.host.Boot(now).Format(time.DateTime), true
		}
	}
	return "", false
}

func (s *Session) id(args []string) (string, bool) {
	if !PlainUser(s.user) {
		return "", false
	}
	number := "1000"
	if s.user == "root" {
		number = "0"
	}
	if len(args) > 0 && args[len(args)-1] == s.user {
		args = args[:len(args)-1]
	}
	if len(args) == 0 {
		entry := number + "(" + s.user + ")"
		return "uid=" + entry + " gid=" + entry + " groups=" + entry, true
	}
	if len(args) > 1 {
		return "", false
	}
	switch args[0] {
	case "-u", "-g", "-G":
		return number, true
	case "-un", "-nu", "-gn", "-ng", "-Gn", "-nG":
		return s.user, true
	}
	return "", false
}

func (s *Session) hostname(args []string) (string, bool) {
	name := s.host.Name()
	switch {
	case len(args) == 0:
		return name, true
	case len(args) > 1:
	case args[0] == "-s":
		label, _, _ := strings.Cut(name, ".")
		return label, true
	case args[0] == "-f":
		fqdn := s.host.FQDN()
		return fqdn, fqdn != ""
	}
	return "", false
}

func date(args []string, now time.Time) (string, bool) {
	switch {
	case len(args) == 0, len(args) == 1 && args[0] == "-u":
		return now.UTC().Format("Mon Jan _2 15:04:05 UTC 2006"), true
	case len(args) == 1 && args[0] == "+%s":
		return strconv.FormatInt(now.Unix(), 10), true
	}
	return "", false
}

const unameOptions = "snrvmpio"

func (s *Session) uname(args []string) (string, bool) {
	wanted := make(map[byte]bool)
	for _, arg := range args {
		options, found := strings.CutPrefix(arg, "-")
		if !found || options == "" {
			return "", false
		}
		for i := range len(options) {
			if options[i] == 'a' {
				wanted['a'] = true
				continue
			}
			if !strings.Contains(unameOptions, options[i:i+1]) {
				return "", false
			}
			wanted[options[i]] = true
		}
	}
	if wanted['a'] {
		return s.host.Uname(), true
	}
	if len(wanted) == 0 {
		wanted['s'] = true
	}
	var values []string
	for i := range len(unameOptions) {
		if value, known := s.host.UnameField(unameOptions[i]); known && wanted[unameOptions[i]] {
			values = append(values, value)
		}
	}
	return strings.Join(values, " "), true
}

// changeDirectory answers "cd" when it is sure whether the directory exists.
func (s *Session) changeDirectory(args []string) (string, bool) {
	target, ok := s.target(args)
	if !ok {
		return "", false
	}
	exists, sure := s.isDirectory(target)
	switch {
	case !sure:
		return "", false
	case !exists:
		reason := "No such file or directory"
		if f, found := s.lookup(target); found && !f.gone {
			reason = "Not a directory"
		}
		name := target // without arguments, the home directory
		if len(args) > 0 {
			name = args[0]
		}
		return "bash: cd: " + name + ": " + reason, true
	case !s.mayEnter(target):
		return "bash: cd: " + target + ": Permission denied", true
	}
	s.enter(target)
	if len(args) == 1 && args[0] == "-" {
		return target, true
	}
	return "", true
}

// target resolves the arguments of "cd".
func (s *Session) target(args []string) (string, bool) {
	switch {
	case len(args) == 0:
		return s.home, true
	case len(args) > 1:
		return "", false
	case args[0] == "-":
		return s.previous, s.previous != ""
	case args[0] == "~":
		return s.home, true
	case strings.HasPrefix(args[0], "~/"):
		return path.Join(s.home, args[0][2:]), true
	case strings.HasPrefix(args[0], "~"), strings.HasPrefix(args[0], "-"), args[0] == "":
		return "", false
	case strings.HasPrefix(args[0], "/"):
		return path.Clean(args[0]), true
	}
	return path.Join(s.directory, args[0]), true
}

// maxDirectoryBytes is the longest path that Linux accepts.
const maxDirectoryBytes = 4096

func (s *Session) enter(directory string) {
	if len(directory) < maxDirectoryBytes {
		s.previous, s.directory = s.directory, strings.Clone(directory)
	}
}

// Note updates the state after a command that Static did not answer.
func (s *Session) Note(c *Command, output string) {
	s.followFiles(c, output)
	s.options = s.options || slices.ContainsFunc(c.segments, func(g *segment) bool { return g.name == "umask" || g.name == "set" })
	if c.switches() {
		s.switched, s.foreign = true, s.foreign || !c.startsShell()
		s.variables, s.hazy = nil, s.hazy || s.foreign || len(s.variables) > 0
		s.generation = generations.Add(1)
	}
	if c.setsShell() {
		s.variables, s.hazy = nil, true // somebody else worked out the values
		s.generation = generations.Add(1)
	}
	if !c.movesDirectory() {
		return
	}
	if len(c.segments) == 1 && c.segments[0].name == "cd" && c.segments[0].redirects == 0 &&
		!c.joined && !c.background && !c.expands && !c.truncated {
		if strings.TrimSpace(output) != "" {
			return // it failed
		}
		args := c.segments[0].args
		if target, ok := s.target(args); ok && (!s.lost || isAbsolute(args)) {
			s.enter(target)
			s.lost = false
			return
		}
	} else if s.follow(c) {
		return
	}
	s.lost = true
	s.generation = generations.Add(1)
}

// isAbsolute reports whether the target of "cd" is the same everywhere.
func isAbsolute(args []string) bool {
	return len(args) == 0 || strings.HasPrefix(args[0], "/") || strings.HasPrefix(args[0], "~")
}

// follow goes through a longer command such as "cd /tmp || cd /var/tmp; ls". It
// reports whether the directory after it is known for sure.
func (s *Session) follow(c *Command) bool {
	if c.truncated {
		return false
	}
	next := *s
	runs := true // the segment runs whatever the ones before did
	for i := 0; i < len(c.segments); i++ {
		current := c.segments[i]
		if current.nested {
			runs = false // it has a shell of its own
			continue
		}
		if !directoryPrograms[current.name] {
			runs = current.after == ";"
			continue
		}
		target, ok := next.target(current.args)
		if !ok || !runs || current.expands || current.words[0] != "cd" || current.after == "|" || current.after == "&" ||
			next.lost && !isAbsolute(current.args) || target != next.home && !directories[target] {
			return false
		}
		next.enter(target)
		next.lost = false
		// It worked, so what follows "||" does not run.
		for current.after == "||" && i+1 < len(c.segments) {
			i++
			current = c.segments[i]
		}
		runs = current.after == ";" || current.after == "&&"
	}
	*s = next
	return true
}

// NotFound reports whether the output says that the only program of the command
// does not exist, so that nothing has changed.
func (c *Command) NotFound(output string) bool {
	return len(c.segments) == 1 && len(c.segments[0].written) == 0 && strings.HasSuffix(strings.TrimSpace(output), "not found")
}

// external returns the first program that is not a part of the shell itself.
func (c *Command) external() *segment {
	index := slices.IndexFunc(c.segments, func(s *segment) bool { return s.name != "" && !shellState[s.name] && !builtins[s.name] })
	if index < 0 {
		return nil
	}
	return c.segments[index]
}
