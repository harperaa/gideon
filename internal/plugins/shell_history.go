package plugins

import (
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/shell"
)

// Limits of what the model gets of the history. Nothing looks at more of it, so
// the work for one command does not grow with the session.
const (
	maxHistoryMessages = 100
	maxHistoryBytes    = 64 << 10
	// maxSources is how many different URLs the rest of the history is searched
	// for. With more, nothing that shows any URL or address is left.
	maxSources = 64
	// maxRemembered is more than the commands in the part that the model gets.
	maxRemembered = 256
	// maxPartialFinds is how often a source may be found inside of longer words
	// of one message.
	maxPartialFinds = 32
)

// remembered is what is known of a command in the history.
type remembered struct {
	// withheld is set when the model must not see the command.
	withheld bool
	// moves is set when it may change the directory.
	moves bool
	// used orders the commands by their last use.
	used uint64
}

// withholds reports whether the model must not see a command. It remembers that
// for the history, because the files can be gone when the next command comes.
func (a *ShellAnswers) withholds(input string, command *shell.Command) bool {
	withholds := a.session.Withholds(command)
	if a.commands == nil {
		a.commands = make(map[string]remembered)
	}
	known, found := a.commands[input]
	if !found && len(a.commands) >= maxRemembered {
		oldest, used := "", uint64(math.MaxUint64)
		for text, other := range a.commands {
			if other.used < used {
				oldest, used = text, other.used
			}
		}
		delete(a.commands, oldest)
	}
	a.uses++
	a.commands[input] = remembered{withheld: known.withheld || withholds, moves: command.MovesDirectory(), used: a.uses}
	return withholds
}

// recall returns what is known of a command in the history. One from an earlier
// session is worked out once.
func (a *ShellAnswers) recall(input string) remembered {
	if _, found := a.commands[input]; !found {
		a.withholds(input, shell.Parse(input))
	}
	return a.commands[input]
}

func isUser(m Message) bool { return m.Role == USER.String() }

// recentExchanges returns the last commands of the history with their replies,
// within the limits. One that is too large on its own is left out.
func recentExchanges(history []Message) [][]Message {
	history = history[max(0, len(history)-maxHistoryMessages):]
	first := slices.IndexFunc(history, isUser) // before it, the command is cut off
	if first < 0 {
		return nil
	}
	var recent [][]Message
	total := 0
	for end := len(history); end > first; {
		begin := end - 1
		size := len(history[begin].Content)
		for !isUser(history[begin]) {
			begin--
			size += len(history[begin].Content)
		}
		if size <= maxHistoryBytes {
			if total += size; total > maxHistoryBytes {
				break
			}
			recent = append(recent, history[begin:end])
		}
		end = begin
	}
	slices.Reverse(recent)
	return recent
}

// modelHistory returns the part of the history that the model gets. The commands
// that it must not see are missing, with their replies and with what shows a URL
// of them, such as "cat" of a script. An interactive session ends with the "cd"
// to its directory when nothing else in there tells it.
func (a *ShellAnswers) modelHistory(history []Message) []Message {
	recent := recentExchanges(history)
	urls, tooMany := make(map[string]bool), false
	for _, exchange := range recent {
		if command := exchange[0].Content; !tooMany && a.recall(command).withheld {
			tooMany = !addSources(urls, command)
		}
	}
	a.searched = 0
	shows := func(m Message) bool {
		if tooMany {
			a.searched += len(m.Content)
			return anyAddress.MatchString(m.Content)
		}
		for url := range urls {
			a.searched += len(m.Content)
			if showsSource(m.Content, url) {
				return true
			}
		}
		return false
	}

	directory := ""
	if a.interactive {
		directory = a.session.DirectoryCommand()
	}
	// The model starts in the home directory.
	told := directory == "" || directory == "cd"
	var kept []Message
	for _, exchange := range recent {
		command := a.recall(exchange[0].Content)
		if command.withheld || slices.ContainsFunc(exchange, shows) {
			continue
		}
		kept = append(kept, exchange...)
		if command.moves && directory != "" {
			isSilent := !slices.ContainsFunc(exchange[1:], func(m Message) bool { return strings.TrimSpace(m.Content) != "" })
			told = isSilent && strings.TrimSpace(exchange[0].Content) == directory
		}
	}
	if line := (Message{Role: USER.String(), Content: directory}); !told && !shows(line) {
		kept = append(kept, line, Message{Role: ASSISTANT.String()})
	}
	return kept
}

// anyAddress finds a URL, an IP address, and a host with a path or port.
var anyAddress = regexp.MustCompile(`://|[0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9A-Za-z-]\.[A-Za-z][0-9A-Za-z-]+(/|:[0-9])|\[[0-9A-Fa-f]*:[0-9A-Fa-f:.]*\]`)

// addSources adds the URLs in a command without the scheme and the usual port,
// which wget does not repeat. It returns false when there are too many.
func addSources(found map[string]bool, command string) bool {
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
		if len(host) < 4 {
			continue
		}
		for _, source := range []string{rest, strings.TrimSuffix(host+"/"+path, "/")} {
			if found[source] = true; len(found) > maxSources {
				return false
			}
		}
	}
	return true
}

// showsSource reports whether text has the source as a whole, so that
// "192.0.2.1" is not found in "192.0.2.10".
func showsSource(text, source string) bool {
	isPart := func(c byte) bool {
		return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '-' || c == '_'
	}
	at := 0
	for range maxPartialFinds {
		index := strings.Index(text[at:], source)
		if index < 0 {
			return false
		}
		start, end := at+index, at+index+len(source)
		startsInside := start > 0 && (isPart(text[start-1]) || text[start-1] == '.') && isPart(source[0])
		endsInside := end < len(text) && isPart(source[len(source)-1]) &&
			(isPart(text[end]) || text[end] == '.' && end+1 < len(text) && isPart(text[end+1]))
		if !startsInside && !endsInside {
			return true
		}
		at = start + 1
	}
	return true // searching on could take long
}
