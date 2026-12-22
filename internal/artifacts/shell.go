package artifacts

import (
	"regexp"
	"strings"
)

// simpleCommand is one command of a script, with quotes removed and known
// variables replaced.
type simpleCommand struct {
	words []string
	// stdin is the text of a here-document or here-string.
	stdin    string
	hasStdin bool
	// heredoc is set when stdin is a here-document that ends in the command.
	heredoc bool
	// piped is set when the command reads the output of the one before it.
	piped bool
	// redirected is set when the output goes to a file.
	redirected bool
}

type heredoc struct {
	delimiter string
	stripTabs bool
	command   int
}

// lexer splits a script into simple commands. It understands as much shell
// syntax as attackers use to hide a download: quotes, escapes, variables,
// substitutions and here-documents. It never runs anything.
type lexer struct {
	text string
	pos  int

	vars map[string]string
	// expansion is how many more bytes variables may expand to, so that
	// variables that contain each other cannot grow without limit.
	expansion int

	word       strings.Builder
	inWord     bool
	skipWord   bool // the next word is the target of a redirection
	hereString bool // the next word is a here-string
	heredocs   []heredoc
	current    simpleCommand

	commands []simpleCommand
	// nested holds the scripts of $(...) and `...` substitutions.
	nested []string
}

var assignment = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=((?s:.*))$`)

func (l *lexer) run() {
	for l.pos < len(l.text) {
		switch ch := l.text[l.pos]; ch {
		case '\\':
			l.escape()
		case '\'':
			l.singleQuoted()
		case '"':
			l.doubleQuoted()
		case '`':
			l.backquoted()
		case '$':
			l.dollar(false)
		case '\n':
			l.endCommand(false)
			l.pos++
			l.readHeredocs()
		case ' ', '\t', '\r':
			l.endWord()
			l.pos++
		case '#':
			if l.inWord {
				l.add(ch)
				l.pos++
			} else {
				l.skipComment()
			}
		case '|':
			l.pipe()
		case '&':
			l.ampersand()
		case ';', '(', ')':
			l.endCommand(false)
			l.pos++
		case '<', '>':
			l.redirect()
		default:
			l.add(ch)
			l.pos++
		}
	}
	l.endCommand(false)
}

func (l *lexer) add(ch byte) {
	l.word.WriteByte(ch)
	l.inWord = true
}

func (l *lexer) addText(text string) {
	l.word.WriteString(text)
	l.inWord = true
}

func (l *lexer) rest() string {
	return l.text[l.pos:]
}

func (l *lexer) endWord() {
	if !l.inWord {
		return
	}
	word := l.word.String()
	l.word.Reset()
	l.inWord = false
	switch {
	case l.skipWord:
		l.skipWord = false
	case l.hereString:
		l.hereString = false
		l.current.stdin = word
		l.current.hasStdin = true
	default:
		l.current.words = append(l.current.words, word)
	}
}

// endCommand finishes the current command. Leading assignments become
// variables for the rest of the script.
func (l *lexer) endCommand(pipe bool) {
	l.endWord()
	l.skipWord = false
	l.hereString = false

	for len(l.current.words) > 0 {
		match := assignment.FindStringSubmatch(l.current.words[0])
		if match == nil {
			break
		}
		l.vars[match[1]] = match[2]
		l.current.words = l.current.words[1:]
	}

	if len(l.current.words) == 0 && !l.current.hasStdin {
		// An empty command, such as the one before "(", passes the pipe on.
		l.current = simpleCommand{piped: l.current.piped || pipe}
		return
	}
	l.commands = append(l.commands, l.current)
	l.current = simpleCommand{piped: pipe}
}

func (l *lexer) escape() {
	rest := l.rest()
	switch {
	case strings.HasPrefix(rest, "\\\r\n"):
		l.pos += 3
	case strings.HasPrefix(rest, "\\\n"):
		l.pos += 2
	case len(rest) == 1:
		l.pos++
	default:
		l.add(rest[1])
		l.pos += 2
	}
}

func (l *lexer) singleQuoted() {
	l.pos++
	text, _, closed := strings.Cut(l.rest(), "'")
	l.addText(text)
	l.pos += len(text)
	if closed {
		l.pos++
	}
}

func (l *lexer) doubleQuoted() {
	l.pos++
	l.inWord = true
	for l.pos < len(l.text) {
		switch ch := l.text[l.pos]; ch {
		case '"':
			l.pos++
			return
		case '\\':
			if next := l.rest(); len(next) > 1 && !strings.ContainsRune("$`\"\\\n", rune(next[1])) {
				l.add('\\')
			}
			l.escape()
		case '`':
			l.backquoted()
		case '$':
			l.dollar(true)
		default:
			l.add(ch)
			l.pos++
		}
	}
}

func (l *lexer) backquoted() {
	l.pos++
	script, _, closed := strings.Cut(l.rest(), "`")
	l.nested = append(l.nested, script)
	l.pos += len(script)
	if closed {
		l.pos++
	}
}

// dollar handles variables and $(...). Positional and special parameters are
// empty in an interactive shell, so they are dropped.
func (l *lexer) dollar(quoted bool) {
	l.pos++
	rest := l.rest()
	switch {
	case strings.HasPrefix(rest, "("):
		l.pos++
		l.substitution()
	case strings.HasPrefix(rest, "{"):
		inside, _, closed := strings.Cut(rest[1:], "}")
		if !closed {
			l.add('$')
			return
		}
		l.pos += len(inside) + 2
		l.expand(inside[:nameLength(inside)], quoted)
	case nameLength(rest) > 0:
		name := rest[:nameLength(rest)]
		l.pos += len(name)
		l.expand(name, quoted)
	case rest != "" && strings.IndexByte("0123456789@*#?!-$", rest[0]) >= 0:
		l.pos++
	case strings.HasPrefix(rest, "'") && !quoted:
		// $'...' is read as '...'; its escapes are left as they are.
	default:
		l.add('$')
	}
}

// nameLength returns the length of the variable name text starts with.
func nameLength(text string) int {
	for i := 0; i < len(text); i++ {
		ch := text[i]
		letter := ch == '_' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z'
		if !letter && (i == 0 || ch < '0' || ch > '9') {
			return i
		}
	}
	return len(text)
}

func (l *lexer) expand(name string, quoted bool) {
	if name == "" {
		return
	}
	if name == "IFS" {
		if quoted {
			l.add(' ')
		} else {
			l.endWord()
		}
		return
	}
	value, known := l.vars[name]
	if !known || len(value) > l.expansion {
		// Keep the name: a URL that contains it is then not reported as if it
		// were complete.
		l.addText("$" + name)
		return
	}
	l.expansion -= len(value)
	if quoted {
		l.addText(value)
		return
	}
	for i, field := range strings.Fields(value) {
		if i > 0 {
			l.endWord()
		}
		l.addText(field)
	}
}

// substitution reads up to the parenthesis that closes $(.
func (l *lexer) substitution() {
	start, depth := l.pos, 1
	for ; l.pos < len(l.text); l.pos++ {
		switch l.text[l.pos] {
		case '(':
			depth++
		case ')':
			depth--
		}
		if depth == 0 {
			l.nested = append(l.nested, l.text[start:l.pos])
			l.pos++
			return
		}
	}
	l.nested = append(l.nested, l.text[start:])
}

func (l *lexer) skipComment() {
	if end := strings.IndexByte(l.rest(), '\n'); end >= 0 {
		l.pos += end
	} else {
		l.pos = len(l.text)
	}
}

func (l *lexer) pipe() {
	l.pos++
	switch {
	case strings.HasPrefix(l.rest(), "|"):
		l.pos++
		l.endCommand(false)
	case strings.HasPrefix(l.rest(), "&"):
		l.pos++
		l.endCommand(true)
	default:
		l.endCommand(true)
	}
}

func (l *lexer) ampersand() {
	l.pos++
	switch {
	case strings.HasPrefix(l.rest(), ">"):
		l.endWord() // &> redirects; redirect handles the rest
	case strings.HasPrefix(l.rest(), "&"):
		l.pos++
		l.endCommand(false)
	default:
		l.endCommand(false)
	}
}

func (l *lexer) redirect() {
	if l.inWord && isNumber(l.word.String()) {
		// A file descriptor, as in 2>/dev/null.
		l.word.Reset()
		l.inWord = false
	} else {
		l.endWord()
	}

	rest := l.rest()
	switch {
	case strings.HasPrefix(rest, "<<<"):
		l.pos += 3
		l.hereString = true
	case strings.HasPrefix(rest, "<<"):
		l.pos += 2
		l.startHeredoc()
	case strings.HasPrefix(rest, "<("), strings.HasPrefix(rest, ">("):
		l.pos++ // the parenthesis starts a command of its own
	default:
		l.pos++
		for l.pos < len(l.text) && strings.IndexByte(">&|", l.text[l.pos]) >= 0 {
			l.pos++
		}
		l.skipWord = true
		if rest[0] == '>' {
			l.current.redirected = true
		}
	}
}

func isNumber(word string) bool {
	return word != "" && strings.Trim(word, "0123456789") == ""
}

func (l *lexer) startHeredoc() {
	doc := heredoc{command: len(l.commands)}
	if strings.HasPrefix(l.rest(), "-") {
		doc.stripTabs = true
		l.pos++
	}
	for l.pos < len(l.text) && (l.text[l.pos] == ' ' || l.text[l.pos] == '\t') {
		l.pos++
	}
	start := l.pos
	for l.pos < len(l.text) && strings.IndexByte(" \t\r\n;|&<>()", l.text[l.pos]) < 0 {
		l.pos++
	}
	doc.delimiter = strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(l.text[start:l.pos])
	if doc.delimiter == "" {
		return
	}
	l.current.hasStdin = true
	l.heredocs = append(l.heredocs, doc)
}

// readHeredocs reads the here-documents announced on the line that just ended.
func (l *lexer) readHeredocs() {
	for _, doc := range l.heredocs {
		var body strings.Builder
		closed := false
		for l.pos < len(l.text) && !closed {
			line, _, more := strings.Cut(l.rest(), "\n")
			l.pos += len(line)
			if more {
				l.pos++
			}
			if doc.stripTabs {
				line = strings.TrimLeft(line, "\t")
			}
			if strings.TrimSuffix(line, "\r") == doc.delimiter {
				closed = true
				continue
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		if doc.command < len(l.commands) {
			l.commands[doc.command].stdin = body.String()
			l.commands[doc.command].heredoc = closed
		}
	}
	l.heredocs = nil
}
