// Package shell keeps the shell decoys that a language model drives consistent.
// It answers simple commands from fixed values, caches the answers of the model
// for one client, and finds believable errors when the model has no answer.
//
// It runs nothing. All input comes from clients: it is read once from the start
// to the end, with limits on every size, and never matched against a regular
// expression.
package shell

import (
	"slices"
	"strings"
)

// Limits of what is kept of one command. A command over a limit is never
// answered from fixed values, and counts as one that changes files. It is still
// read to its end, because a redirection can follow a very long word.
const (
	maxParsedBytes = 64 << 10 // also of one word
	maxSegments    = 64
	maxWords       = 64 // of one segment, and as many files
	maxNesting     = 16
)

// segment is one program with its arguments, between separators such as ";" and
// "|".
type segment struct {
	words []string
	// name is the program without its standard directory, and args what follows.
	name string
	args []string
	// wrapper is a program such as sudo that runs name, with its options.
	wrapper        string
	wrapperOptions []string
	// assigns is set for "A=1" in front of the program or instead of it.
	assigns bool
	// written are the files that the output is redirected to, and read those that
	// the input comes from.
	written []string
	read    []string
	// redirects counts the redirections of any stream. toFile is set when the
	// standard output ends in a file or /dev/null, which output then names, and
	// errorsToFile when the errors do. appends is set for ">>".
	redirects    int
	toFile       bool
	output       string
	errorsToFile bool
	appends      bool
	// after is the separator that follows, and nested is set in a substitution or
	// group. expands is Command.expands for this segment.
	after   string
	nested  bool
	expands bool
	// pipe is the segment after "|". group is the one that a substitution or
	// group belongs to, and captured is set in a substitution, whose output
	// becomes a part of the command. block is the segment with the end of a
	// compound command, such as "done", where the redirections of all of it are.
	pipe     *segment
	group    *segment
	captured bool
	block    *segment
}

// Command is a parsed command line.
type Command struct {
	text     string
	segments []*segment
	// joined is set when anything but ";", "&&", "&" and line breaks connects the
	// segments.
	joined bool
	// background is set for "&".
	background bool
	// expands is set when the shell would replace a part of the text.
	expands bool
	// tilde is set for a word that starts with "~".
	tilde     bool
	truncated bool
	// unclear is set when the structure is not known up to the end.
	unclear bool
	// hides is set when a text after "<<" may run commands.
	hides bool
	// fetches is what Downloads found out, and nil before that.
	fetches *bool
	// work is what it took so far to play the command.
	work budget
}

// frame is what the parser returns to at the end of a substitution or group.
type frame struct {
	segment *segment
	word    []byte
	inWord  bool
	double  bool
	closer  byte
}

type redirect int

const (
	noRedirect redirect = iota
	readsFile
	readsText // "<<" and "<<<"
	writesFile
	copiesStream
)

// hereText is the text that follows a line with "<<".
type hereText struct {
	end string
	// tabs is set for "<<-", which allows tabs in front of end.
	tabs bool
}

type parser struct {
	command *Command
	current *segment
	word    []byte
	inWord  bool
	double  bool
	stack   []frame
	texts   []hereText

	// The redirection that waits for its target. stream is the number in front
	// of it, and both is set for "&>".
	target  redirect
	stream  string
	both    bool
	appends bool
	isText  bool // "<<", not "<<<"
	tabs    bool
}

// Parse reads a command line. It never fails: what it does not understand only
// makes the command less simple.
func Parse(input string) (command *Command) {
	defer func() {
		if reason := recover(); reason != nil {
			logFailure(reason)
			command = &Command{text: strings.TrimSpace(input), joined: true, truncated: true, unclear: true}
		}
	}()
	return parse(input)
}

func parse(input string) *Command {
	command := &Command{text: strings.TrimSpace(input)}
	text := command.text
	command.truncated = len(text) > maxParsedBytes
	p := &parser{command: command}
	p.begin(nil, false)
	for i := 0; i < len(text) && len(command.segments) <= maxSegments && !command.unclear; i++ {
		i += p.read(text[i], text[i+1:])
	}
	p.endWord()
	if len(p.stack) > 0 || p.double {
		command.joined, command.unclear = true, true // the shell would wait for more
	}
	if len(command.segments) > maxSegments {
		command.truncated, command.unclear = true, true
	}
	linkBlocks(command.segments)
	command.segments = slices.DeleteFunc(command.segments, func(s *segment) bool {
		return len(s.words) == 0 && len(s.written) == 0 && len(s.read) == 0
	})
	for _, s := range command.segments {
		s.resolve()
	}
	return command
}

func (p *parser) begin(group *segment, captured bool) {
	p.current = &segment{nested: len(p.stack) > 0, group: group, captured: captured}
	p.command.segments = append(p.command.segments, p.current)
}

// linkBlocks finds the end of every compound command, such as "{ a; b; } > f".
func linkBlocks(segments []*segment) {
	var starts []int
	for i, s := range segments {
	words:
		for _, word := range s.words {
			switch word {
			case "{", "if", "while", "until", "for", "case", "select":
				starts = append(starts, i)
			case "}", "fi", "done", "esac":
				if len(starts) == 0 {
					break words
				}
				start := starts[len(starts)-1]
				starts = starts[:len(starts)-1]
				if segments[start].group != s.group {
					break words // no valid command, and a link could make a circle
				}
				for _, inner := range segments[start:i] {
					if inner.group == s.group && inner.block == nil {
						inner.block = s
					}
				}
			case "then", "elif", "else", "do", "!", "time":
			default:
				break words
			}
		}
	}
}

func (p *parser) expand() {
	p.command.expands, p.current.expands = true, true
}

func (p *parser) add(c byte) {
	if len(p.word) < maxParsedBytes {
		p.word = append(p.word, c)
	}
	p.inWord = true
}

// addRun adds c and what follows it up to one of the bytes in ends. It returns
// how many bytes follow.
func (p *parser) addRun(c byte, rest, ends string) int {
	p.add(c)
	if end := strings.IndexAny(rest, ends); end >= 0 {
		rest = rest[:end]
	}
	p.word = append(p.word, rest[:min(len(rest), maxParsedBytes-len(p.word))]...)
	return len(rest)
}

// addPlain is addRun outside of quotes.
func (p *parser) addPlain(c byte, rest string) int {
	used := p.addRun(c, rest, "\\`$\"' \t\r\n;|&<>()")
	if expands(string(c)) || expands(rest[:used]) {
		p.expand()
	}
	return used
}

// expands reports whether the shell may replace a part of text, which has no
// quotes and no "$".
func expands(text string) bool {
	return strings.ContainsAny(text, "*?[!{}") || strings.ContainsFunc(text, func(r rune) bool { return r < ' ' || r > '~' })
}

// skipWords returns the length of the words in front of rest that are over the
// limit. The last one before a special character stays, as in "2>".
func (p *parser) skipWords(rest string) int {
	if len(p.current.words) < maxWords || p.target != noRedirect {
		return 0
	}
	special := "\\`$\"'\n;|&<>(#"
	if last := len(p.stack) - 1; last >= 0 && p.stack[last].closer == ')' {
		special += ")" // it does nothing elsewhere, as after a pattern of "case"
	}
	end := strings.IndexAny(rest, special)
	if end < 0 {
		end = len(rest)
	}
	skipped := rest[:strings.LastIndexAny(rest[:end], " \t\r")+1]
	p.command.truncated = p.command.truncated || strings.Trim(skipped, " \t\r") != ""
	return len(skipped)
}

func (p *parser) endWord() {
	if !p.inWord {
		return
	}
	word := string(p.word)
	p.word, p.inWord = p.word[:0], false
	target := p.target
	p.target = noRedirect
	switch target {
	case noRedirect:
		if len(p.current.words) >= maxWords {
			p.command.truncated = true
			return
		}
		p.current.words = append(p.current.words, word)
	case readsFile:
		p.current.read = p.addFile(p.current.read, word)
	case readsText:
		p.current.read = p.addFile(p.current.read, "<<"+word)
		if p.isText {
			p.texts = append(p.texts, hereText{word, p.tabs})
		}
	case writesFile:
		p.writeTo(word, !isTerminal(word))
	case copiesStream:
		p.copyTo(word)
	}
	p.both = false
}

func (p *parser) addFile(files []string, name string) []string {
	if len(files) >= maxWords {
		p.command.truncated = true
		return files
	}
	return append(files, name)
}

// writeTo redirects the current stream. isFile is false when the client still
// sees what is written.
func (p *parser) writeTo(name string, isFile bool) {
	s := p.current
	if name != "/dev/null" {
		s.written = p.addFile(s.written, name)
	}
	if p.both || p.stream == "1" {
		s.toFile, s.output, s.appends = isFile, name, p.appends
	}
	if p.both || p.stream == "2" {
		s.errorsToFile = isFile
	}
}

// copyTo handles the word after ">&" or "<&".
func (p *parser) copyTo(word string) {
	s := p.current
	toFile := word == "1" && s.toFile || word == "2" && s.errorsToFile
	switch {
	case p.stream == "0":
	case !isNumber(word) && word != "-":
		p.both = true // ">&file" is "&>file"
		p.writeTo(word, !strings.HasPrefix(word, "$"))
	case p.stream == "1" && word != "1":
		s.toFile, s.output = toFile, ""
	case p.stream == "2":
		s.errorsToFile = toFile
	}
}

// isTerminal reports whether a file is one of the streams of the shell itself.
func isTerminal(name string) bool {
	return name == "/dev/stdout" || name == "/dev/stderr" || name == "/dev/console" || strings.HasPrefix(name, "/dev/tty") ||
		strings.HasPrefix(name, "/dev/fd/") || strings.HasPrefix(name, "/dev/pts/") || strings.HasPrefix(name, "/proc/self/fd/")
}

func (p *parser) endSegment(separator string) {
	p.endWord()
	p.target, p.both = noRedirect, false
	ended := p.current
	ended.after = separator
	p.begin(ended.group, ended.captured)
	if separator == "|" {
		ended.pipe = p.current
	}
}

// open enters a substitution or group that ends with closer. captured is false
// for a group, whose output goes where that of the current segment goes.
func (p *parser) open(closer byte, captured bool) {
	if len(p.stack) >= maxNesting {
		p.command.truncated, p.command.unclear = true, true
		return
	}
	switch p.target {
	case writesFile:
		// A name that only the shell knows, or the input of a program for ">(".
		p.writeTo("$", captured)
	case readsFile:
		captured = true // "<("
	}
	p.target, p.both = noRedirect, false
	p.stack = append(p.stack, frame{p.current, slices.Clone(p.word), p.inWord, p.double, closer})
	p.word, p.inWord, p.double = p.word[:0], false, false
	p.begin(p.current, captured)
}

// close leaves it, when closer ends the innermost one.
func (p *parser) close(closer byte) bool {
	last := len(p.stack) - 1
	if last < 0 || p.stack[last].closer != closer {
		return false
	}
	p.endWord()
	outer := p.stack[last]
	p.stack = p.stack[:last]
	p.current, p.word, p.inWord, p.double = outer.segment, outer.word, outer.inWord, outer.double
	p.target = noRedirect
	return true
}

// read handles one byte and returns how many of the following ones it used.
func (p *parser) read(c byte, rest string) int {
	next := byte(0)
	if rest != "" {
		next = rest[0]
	}
	switch {
	case c == '\\':
		p.expand()
		if next == 0 {
			return 0
		}
		if next != '\n' {
			p.add(next)
		}
		return 1
	case c == '`':
		p.expand()
		if !p.close('`') {
			p.open('`', true)
		}
		return 0
	case c == '$':
		p.expand()
		if next == '(' {
			p.open(')', true)
			return 1
		}
		p.add(c)
		return 0
	case c == '"':
		p.double = !p.double
		p.inWord = true
		return 0
	case p.double:
		return p.addRun(c, rest, "\\`$\"")
	}

	switch c {
	case '\'':
		p.inWord = true
		end := strings.IndexByte(rest, '\'')
		if end < 0 {
			p.command.joined, p.command.unclear = true, true
			end = len(rest)
		}
		p.word = append(p.word, rest[:min(end, maxParsedBytes-len(p.word))]...)
		return min(end+1, len(rest))
	case ' ', '\t', '\r':
		p.endWord()
		return p.skipWords(rest)
	case ';':
		p.endSegment(";")
	case '\n':
		p.endSegment(";")
		return p.skipTexts(rest)
	case '|':
		p.command.joined = true
		if next == '|' {
			p.endSegment("||")
			return 1
		}
		p.endSegment("|")
		if next == '&' {
			return 1
		}
	case '&':
		switch next {
		case '&':
			p.endSegment("&&")
			return 1
		case '>':
			p.endWord() // "&>file"
			p.both = true
			return 0
		}
		p.command.background = true
		p.endSegment("&")
	case '>', '<':
		return p.redirect(c, rest)
	case '(':
		p.command.joined = true
		p.open(')', false)
	case ')':
		p.close(')')
	case '#':
		if p.inWord {
			return p.addPlain(c, rest)
		}
		p.command.joined = true
		if end := strings.IndexByte(rest, '\n'); end >= 0 {
			return end
		}
		return len(rest)
	case '~':
		p.command.tilde = p.command.tilde || !p.inWord
		return p.addPlain(c, rest)
	default:
		return p.addPlain(c, rest)
	}
	return 0
}

func (p *parser) redirect(c byte, rest string) int {
	stream := "1"
	if c == '<' {
		stream = "0"
	}
	if isNumber(string(p.word)) {
		stream = string(p.word) // as in "2>"
		p.word, p.inWord = p.word[:0], false
	}
	both := p.both
	p.endWord()
	p.current.redirects++
	used := len(rest) - len(strings.TrimLeft(rest, "<>"))
	operator := string(c) + rest[:min(used, 2)]
	p.stream, p.both, p.appends = stream, both, operator == ">>"
	p.target = writesFile
	switch {
	case strings.HasPrefix(operator, "<<"):
		p.command.joined = true
		p.target, p.isText, p.tabs = readsText, operator == "<<", false
		if p.isText && strings.HasPrefix(rest[used:], "-") {
			used++
			p.tabs = true
		}
		return used
	case c == '<':
		p.target = readsFile
	case strings.HasPrefix(rest[used:], "|"):
		return used + 1 // ">|" is ">"
	}
	if strings.HasPrefix(rest[used:], "&") {
		used++
		p.target = copiesStream
	}
	return used
}

// skipTexts returns the length of the texts that belong to "<<" in the line
// before rest. They are the input of a program and no commands.
func (p *parser) skipTexts(rest string) int {
	used := 0
	for _, text := range p.texts {
		for ended := false; !ended && used < len(rest); {
			line, _, _ := strings.Cut(rest[used:], "\n")
			used = min(used+len(line)+1, len(rest))
			line = strings.TrimSuffix(line, "\r")
			if text.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			ended = line == text.end
		}
	}
	p.texts = nil
	p.command.hides = p.command.hides || strings.Contains(rest[:used], "$(") || strings.Contains(rest[:used], "`")
	return used
}

func isNumber(text string) bool {
	return text != "" && strings.Trim(text, "0123456789") == ""
}

// keywords come before a program and are none.
var keywords = setOf("if", "then", "elif", "else", "do", "while", "until", "done", "fi", "esac", "{", "}", "!", "time")

// wrappers run the program that follows them.
var wrappers = setOf("sudo", "doas", "nohup", "env", "exec", "busybox", "nice", "setsid", "stdbuf", "timeout")

// standardDirectories hold the programs that need no path.
var standardDirectories = []string{"/usr/local/sbin/", "/usr/local/bin/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/"}

// programName returns the name of a program in a standard directory, and any
// other path as it is.
func programName(word string) string {
	for _, directory := range standardDirectories {
		if name, found := strings.CutPrefix(word, directory); found && name != "" && !strings.Contains(name, "/") {
			return name
		}
	}
	return word
}

// wrapperValues are the short options of a wrapper that take a value.
var wrapperValues = map[string]string{
	"sudo": "ughpCTUrtDR", "doas": "uC", "env": "uCS", "exec": "a", "nice": "n", "stdbuf": "ioe", "timeout": "ks",
}

var longWrapperValues = setOf("--user", "--group", "--host", "--prompt", "--chdir", "--unset", "--adjustment", "--kill-after", "--signal")

// takesValue reports whether the word after an option of a wrapper belongs to
// the option.
func takesValue(wrapper, option string) bool {
	if strings.HasPrefix(option, "--") {
		return longWrapperValues[option]
	}
	first := strings.IndexAny(option, wrapperValues[wrapper])
	return first > 0 && first == len(option)-1 // otherwise the value is attached
}

// resolve finds the program among the words.
func (s *segment) resolve() {
	isValue, hasDuration := false, false
	for i, word := range s.words {
		name := programName(word)
		switch {
		case isValue:
			s.wrapperOptions, isValue = append(s.wrapperOptions, word), false
		case s.wrapper == "" && keywords[word]:
		case s.wrapper != "" && strings.HasPrefix(word, "-"):
			s.wrapperOptions, isValue = append(s.wrapperOptions, word), takesValue(s.wrapper, word)
		case s.wrapper == "timeout" && !hasDuration:
			s.wrapperOptions, hasDuration = append(s.wrapperOptions, word), true
		case isAssignment(word):
			s.assigns = true
		case wrappers[name]:
			s.wrapper = name
		default:
			s.name, s.args = name, s.words[i+1:]
			return
		}
	}
	// Without a program, "sudo" is the program itself.
	s.name = s.wrapper
}

func isAssignment(word string) bool {
	name, _, found := strings.Cut(word, "=")
	if !found || name == "" || name[0] >= '0' && name[0] <= '9' {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r != '_' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

// operands returns the arguments that are no options.
func (s *segment) operands() []string {
	var operands []string
	for _, arg := range s.args {
		if !strings.HasPrefix(arg, "-") {
			operands = append(operands, arg)
		}
	}
	return operands
}

func setOf(items ...string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, item := range items {
		set[item] = true
	}
	return set
}
