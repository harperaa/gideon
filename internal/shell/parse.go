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

// Limits of what is read of one command. A command over a limit is never
// answered from fixed values, and counts as one that changes files.
const (
	maxParsedBytes = 4096
	maxSegments    = 64
	maxWords       = 64 // of one segment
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
	// after is the separator that follows, and nested is set in a substitution or
	// group. expands is Command.expands for this segment.
	after   string
	nested  bool
	expands bool
}

// Command is a parsed command line.
type Command struct {
	text     string
	segments []*segment
	// joined is set when anything but ";", "&&" and line breaks connects the
	// segments, or when output is redirected.
	joined bool
	// expands is set when the shell would replace a part of the text.
	expands bool
	// tilde is set for a word that starts with "~".
	tilde     bool
	truncated bool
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
	writesFile
	copiesStream
)

type parser struct {
	command *Command
	current *segment
	word    []byte
	inWord  bool
	double  bool
	target  redirect
	stack   []frame
}

// Parse reads a command line. It never fails: what it does not understand only
// makes the command less simple.
func Parse(input string) *Command {
	command := &Command{text: strings.TrimSpace(input)}
	text := command.text
	if len(text) > maxParsedBytes {
		text, command.truncated = text[:maxParsedBytes], true
	}
	p := &parser{command: command}
	p.begin()
	for i := 0; i < len(text) && len(command.segments) <= maxSegments; i++ {
		i += p.read(text[i], text[i+1:])
	}
	p.endWord()
	if len(p.stack) > 0 || p.double {
		command.joined = true // the shell would wait for more
	}
	if len(command.segments) > maxSegments {
		command.truncated = true
	}
	command.segments = slices.DeleteFunc(command.segments, func(s *segment) bool {
		return len(s.words) == 0 && len(s.written) == 0
	})
	for _, s := range command.segments {
		s.resolve()
	}
	return command
}

func (p *parser) begin() {
	p.current = &segment{nested: len(p.stack) > 0}
	p.command.segments = append(p.command.segments, p.current)
}

func (p *parser) expand() {
	p.command.expands, p.current.expands = true, true
}

func (p *parser) add(c byte) {
	p.word = append(p.word, c)
	p.inWord = true
}

func (p *parser) endWord() {
	if !p.inWord {
		return
	}
	word := string(p.word)
	p.word, p.inWord = p.word[:0], false
	target := p.target
	p.target = noRedirect
	switch {
	case target == writesFile && word != "/dev/null":
		p.current.written = append(p.current.written, word)
	case target == readsFile:
		p.current.read = append(p.current.read, word)
	case target != noRedirect:
	case len(p.current.words) >= maxWords:
		p.command.truncated = true
	default:
		p.current.words = append(p.current.words, word)
	}
}

func (p *parser) endSegment(separator string) {
	p.endWord()
	p.current.after = separator
	p.target = noRedirect
	p.begin()
}

// open enters a substitution or group that ends with closer.
func (p *parser) open(closer byte) {
	if len(p.stack) >= maxNesting {
		p.command.truncated = true
		return
	}
	if p.target == writesFile {
		p.current.written = append(p.current.written, "$") // a name that only the shell knows
	}
	p.target = noRedirect
	p.stack = append(p.stack, frame{p.current, slices.Clone(p.word), p.inWord, p.double, closer})
	p.word, p.inWord, p.double = p.word[:0], false, false
	p.begin()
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
			p.open('`')
		}
		return 0
	case c == '$':
		p.expand()
		if next == '(' {
			p.open(')')
			return 1
		}
		p.add(c)
		return 0
	case c == '"':
		p.double = !p.double
		p.inWord = true
		return 0
	case p.double:
		p.add(c)
		return 0
	}

	switch c {
	case '\'':
		p.inWord = true
		end := strings.IndexByte(rest, '\'')
		if end < 0 {
			p.command.joined = true
			end = len(rest)
		}
		p.word = append(p.word, rest[:end]...)
		return min(end+1, len(rest))
	case ' ', '\t', '\r':
		p.endWord()
	case ';', '\n':
		p.endSegment(";")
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
			return 0
		}
		p.command.joined = true
		p.endSegment("&")
	case '>', '<':
		return p.redirect(c, rest)
	case '(':
		p.command.joined = true
		p.open(')')
	case ')':
		p.close(')')
	case '#':
		if p.inWord {
			p.add(c)
			return 0
		}
		p.command.joined = true
		if end := strings.IndexByte(rest, '\n'); end >= 0 {
			return end
		}
		return len(rest)
	case '~':
		p.command.tilde = p.command.tilde || !p.inWord
		p.add(c)
	case '*', '?', '[', '!', '{', '}':
		p.expand()
		p.add(c)
	default:
		if c < ' ' || c > '~' {
			p.expand()
		}
		p.add(c)
	}
	return 0
}

func (p *parser) redirect(c byte, rest string) int {
	p.command.joined = true
	if isNumber(string(p.word)) {
		p.word, p.inWord = p.word[:0], false // the stream, as in "2>"
	}
	p.endWord()
	used := len(rest) - len(strings.TrimLeft(rest, "<>"))
	p.target = writesFile
	if c == '<' {
		p.target = readsFile
	}
	if strings.HasPrefix(rest[used:], "&") {
		used++
		p.target = copiesStream
	}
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
