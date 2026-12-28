package shell

import (
	"container/list"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits of Files.
const (
	maxFiles         = 2048
	maxFilesPerOwner = 16
	maxFilesBytes    = 4 << 20
	// maxFileText is the longest text that is kept. Of a longer one, only the
	// size is known.
	maxFileText = 8 << 10
	// fileOverhead is about what a file needs besides its texts.
	fileOverhead = 256
	maxFileName  = 255
)

// file is what is known of a file that a client wrote with a simple command. It
// exists only here: nothing is written to a disk, decoded or run.
type file struct {
	path     string
	size     int
	mode     fs.FileMode
	modified time.Time
	text     string
	hasText  bool
	encoded  base64Text
	// gone is set after the client removed it.
	gone bool
}

// base64Text counts the characters of a base64 text, which is enough for the
// size of what it stands for.
type base64Text struct {
	characters int
	padding    int
	invalid    bool
}

func (b *base64Text) add(text string) {
	for i := range len(text) {
		switch c := text[i]; {
		case c == '\n':
		case c == '=':
			b.characters++
			b.padding++
		case b.padding == 0 && (c == '+' || c == '/' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'):
			b.characters++
		default:
			b.invalid = true
			return
		}
	}
}

// decodedSize follows from the length and the padding.
func (b *base64Text) decodedSize() (int, bool) {
	return b.characters/4*3 - b.padding, !b.invalid && b.characters > 0 && b.characters%4 == 0 && b.padding <= 2
}

type storedFile struct {
	file
	owner   Owner
	expires time.Time
	bytes   int
	// element is its place among all files.
	element *list.Element
}

// Files keeps the files that clients wrote, for as long as a Cache keeps an
// answer. An owner only ever gets its own.
type Files struct {
	now func() time.Time

	mu     sync.Mutex
	owners map[Owner]map[string]*storedFile
	order  *list.List // of *storedFile, oldest first
	bytes  int
}

// NewFiles returns an empty record. now is time.Now unless a test needs its own.
func NewFiles(now func() time.Time) *Files {
	return &Files{now: now, owners: make(map[Owner]map[string]*storedFile), order: list.New()}
}

func (f *Files) get(owner Owner, name string) (file, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire()
	if found := f.owners[owner][name]; found != nil {
		return found.file, true
	}
	return file{}, false
}

func (f *Files) put(owner Owner, added file) {
	stored := &storedFile{file: added, owner: owner, expires: f.now().Add(CacheLifetime)}
	stored.bytes = fileOverhead + len(added.path) + len(added.text)

	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire()
	if old := f.owners[owner][added.path]; old != nil {
		f.remove(old)
	}
	if len(f.owners[owner]) >= maxFilesPerOwner {
		var oldest *storedFile
		for _, candidate := range f.owners[owner] {
			if oldest == nil || candidate.expires.Before(oldest.expires) {
				oldest = candidate
			}
		}
		f.remove(oldest)
	}
	for f.order.Len() >= maxFiles || f.bytes+stored.bytes > maxFilesBytes {
		f.remove(f.order.Front().Value.(*storedFile))
	}
	if f.owners[owner] == nil {
		f.owners[owner] = make(map[string]*storedFile)
	}
	f.owners[owner][added.path] = stored
	f.bytes += stored.bytes
	stored.element = f.order.PushBack(stored)
}

// forget drops the files of owner that wrong reports.
func (f *Files) forget(owner Owner, wrong func(name string) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name, stored := range f.owners[owner] {
		if wrong(name) {
			f.remove(stored)
		}
	}
}

func (f *Files) expire() {
	now := f.now()
	for first := f.order.Front(); first != nil; first = f.order.Front() {
		oldest := first.Value.(*storedFile)
		if now.Before(oldest.expires) {
			return
		}
		f.remove(oldest)
	}
}

func (f *Files) remove(old *storedFile) {
	f.order.Remove(old.element)
	f.bytes -= old.bytes
	delete(f.owners[old.owner], old.path)
	if len(f.owners[old.owner]) == 0 {
		delete(f.owners, old.owner)
	}
}

// UseFiles makes the session remember the files that the client writes. files
// is shared by all sessions of owner. Only an interactive shell has jobs.
func (s *Session) UseFiles(files *Files, owner Owner, interactive bool) {
	s.files, s.owner, s.interactive = files, owner, interactive
}

func (s *Session) lookup(name string) (file, bool) {
	for i := len(s.edits) - 1; i >= 0; i-- {
		if s.edits[i].path == name {
			return s.edits[i], true
		}
	}
	return s.files.get(s.owner, name)
}

// save makes the edits of a command that ran visible to all sessions.
func (s *Session) save(edits []file) {
	for _, edited := range edits {
		s.files.put(s.owner, edited)
	}
}

// may reports whether the user has a permission, given as that of the owner.
func (s *Session) may(f file, permission fs.FileMode) bool {
	return s.user == "root" || f.mode&permission != 0
}

// resolve returns the full path of a word in the command. It fails when the
// path is not known for sure.
func (s *Session) resolve(c *Command, word string) (string, bool) {
	switch {
	case word == "", len(word) > maxDirectoryBytes, strings.HasSuffix(word, "/"):
		return "", false
	case strings.HasPrefix(word, "~"):
		// Between quotes, "~" is a normal character.
		return path.Join(s.home, word[1:]), c.tilde && strings.HasPrefix(word, "~/")
	case strings.HasPrefix(word, "/"):
		return path.Clean(word), true
	}
	return path.Join(s.directory, word), !s.lost
}

// openDirectories exist on every Linux host, and everybody may write there.
var openDirectories = setOf("/tmp", "/var/tmp", "/dev/shm")

// file answers a command that writes, shows or changes files that are known. It
// returns exactly what the program prints.
func (s *Session) file(c *Command, g *segment, now time.Time) (string, bool) {
	if s.files == nil || s.switched || !PlainUser(s.user) {
		return "", false
	}
	switch {
	case c.background:
		return s.startJob(c, g, now)
	case g.name == "echo", g.name == "printf", g.name == "base64":
		return "", s.write(c, g, now)
	}
	return s.useFiles(c, g, now)
}

// write handles a literal text, or the decoding of a known file, whose output
// goes to a file.
func (s *Session) write(c *Command, g *segment, now time.Time) bool {
	if !g.toFile || len(g.read) > 0 || s.options {
		return false
	}
	var added file
	source := ""
	if g.name == "base64" {
		if len(g.args) != 2 || g.args[0] != "-d" && g.args[0] != "--decode" {
			return false
		}
		var ok bool
		if source, ok = s.resolve(c, g.args[1]); !ok {
			return false
		}
		encoded, found := s.lookup(source)
		if !found || encoded.gone || !s.may(encoded, 0o400) {
			return false
		}
		if added.size, ok = encoded.encoded.decodedSize(); !ok {
			return false
		}
		added.encoded.invalid = true // the content is not known
	} else {
		text, ok := literal(c, g)
		if !ok {
			return false
		}
		added.size, added.text, added.hasText = len(text), text, true
		added.encoded.add(text)
	}
	if g.output == "/dev/null" {
		return len(g.written) == 0
	}
	if len(g.written) != 1 || g.written[0] != g.output {
		return false
	}
	name, ok := s.resolve(c, g.output)
	directory := path.Dir(name)
	if !ok || name == source || len(path.Base(name)) > maxFileName || !openDirectories[directory] && directory != s.home {
		return false
	}
	old, known := s.lookup(name)
	exists := known && !old.gone
	switch {
	case exists && !s.may(old, 0o200):
		return false
	case g.appends && !known:
		return true // there may be a file of another size
	case g.appends && exists:
		encoded := old.encoded
		encoded.add(added.text)
		encoded.invalid = encoded.invalid || !added.hasText
		added.size, added.text, added.hasText = old.size+added.size, old.text+added.text, old.hasText && added.hasText
		added.encoded = encoded
	}
	added.path, added.mode, added.modified = strings.Clone(name), 0o644, now
	if exists {
		added.mode = old.mode
	}
	if !added.hasText || len(added.text) > maxFileText {
		added.text, added.hasText = "", false
	}
	s.edits = append(s.edits, added)
	return true
}

// literal returns the output of echo or printf without anything to expand.
func literal(c *Command, g *segment) (string, bool) {
	args := g.args
	if c.tilde && slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, "~") }) {
		return "", false
	}
	if g.name == "echo" {
		end := "\n"
		if len(args) > 0 && args[0] == "-n" {
			args, end = args[1:], ""
		}
		if len(args) > 0 && strings.HasPrefix(args[0], "-") {
			return "", false
		}
		return strings.Join(args, " ") + end, true
	}
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", false
	}
	format := strings.ReplaceAll(args[0], `\n`, "\n")
	rest, hasOperand := strings.CutPrefix(format, "%s")
	switch {
	case strings.ContainsAny(rest, `\%`):
	case hasOperand && len(args) == 2:
		return args[1] + rest, true
	case !hasOperand && len(args) == 1:
		return format, true
	}
	return "", false
}

// startJob answers "sh file &". Nothing runs.
func (s *Session) startJob(c *Command, g *segment, now time.Time) (string, bool) {
	if len(c.segments) != 1 || g.after != "&" || !shells[g.name] || len(g.args) != 1 || len(g.written) > 0 || len(g.read) > 0 {
		return "", false
	}
	name, ok := s.resolve(c, g.args[0])
	if !ok {
		return "", false
	}
	if script, found := s.lookup(name); !found || script.gone || !s.may(script, 0o400) {
		return "", false
	}
	if !s.interactive {
		return "", true
	}
	s.jobs++
	if s.process == 0 {
		s.process = 2000 + int(now.UnixMilli()/7%28000)
	} else {
		s.process += 3
	}
	return fmt.Sprintf("[%d] %d\n", s.jobs, s.process), true
}

// fileOptions are the short options that useFiles understands.
var fileOptions = map[string]string{"ls": "laAh", "cat": "", "wc": "c", "chmod": "", "rm": "rRf"}

var missingFormats = map[string]string{
	"ls":    "ls: cannot access '%s': No such file or directory\n",
	"cat":   "cat: %s: No such file or directory\n",
	"wc":    "wc: %s: No such file or directory\n",
	"chmod": "chmod: cannot access '%s': No such file or directory\n",
	"rm":    "rm: cannot remove '%s': No such file or directory\n",
}

// useFiles answers a command when all its files are known.
func (s *Session) useFiles(c *Command, g *segment, now time.Time) (string, bool) {
	allowed, found := fileOptions[g.name]
	if !found {
		return "", false
	}
	options := ""
	for _, arg := range g.args {
		if strings.HasPrefix(arg, "-") {
			if len(arg) == 1 || strings.Trim(arg, "-"+allowed) != "" || arg[1] == '-' {
				return "", false
			}
			options += arg[1:]
		}
	}
	names, isInput := g.operands(), false
	switch {
	case g.redirects > 0:
		// Only "wc -c < file".
		if g.name != "wc" || g.redirects > 1 || len(g.read) != 1 || len(names) > 0 {
			return "", false
		}
		names, isInput = g.read, true
	case g.name == "chmod" && len(names) > 0:
		names = names[1:]
	}
	if len(names) == 0 {
		return "", false
	}
	files := make([]file, len(names))
	shown := make([]string, len(names))
	for i, word := range names {
		name, ok := s.resolve(c, word)
		if !ok || !isPlainPath(word) {
			return "", false
		}
		if files[i], ok = s.lookup(name); !ok {
			return "", false
		}
		if shown[i] = word; word[0] == '~' {
			shown[i] = name
		}
		if files[i].gone {
			if len(names) > 1 || len(c.segments) > 1 || isInput {
				return "", false
			}
			if g.name == "rm" && strings.Contains(options, "f") {
				return "", true
			}
			return fmt.Sprintf(missingFormats[g.name], shown[i]), true
		}
	}

	switch g.name {
	case "ls":
		return s.list(files, shown, options)
	case "cat":
		var text strings.Builder
		for _, f := range files {
			if !f.hasText || !s.may(f, 0o400) {
				return "", false
			}
			text.WriteString(f.text)
		}
		return text.String(), true
	case "wc":
		return count(files, shown, isInput), options != ""
	case "chmod":
		for i := range files {
			mode, ok := newMode(g.operands()[0], files[i].mode)
			if !ok {
				return "", false
			}
			files[i].mode = mode
		}
	case "rm":
		for i := range files {
			files[i] = file{path: files[i].path, gone: true, modified: now}
		}
	}
	s.edits = append(s.edits, files...)
	return "", true
}

// isPlainPath reports whether ls and other programs show a name without quotes.
func isPlainPath(word string) bool {
	return !strings.ContainsFunc(word, func(r rune) bool {
		return !strings.ContainsRune("/._-+=:@%,~", r) && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	})
}

func (s *Session) list(files []file, shown []string, options string) (string, bool) {
	if !strings.Contains(options, "l") {
		return shown[0] + "\n", len(shown) == 1
	}
	width := 0
	for _, f := range files {
		if strings.Contains(options, "h") && f.size >= 1024 {
			return "", false
		}
		width = max(width, len(strconv.Itoa(f.size)))
	}
	order := make([]int, len(files))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return strings.Compare(shown[a], shown[b]) })
	var lines strings.Builder
	for _, i := range order {
		f := files[i]
		fmt.Fprintf(&lines, "%s 1 %s %s %*d %s %s\n", f.mode, s.user, s.user, width, f.size, f.modified.UTC().Format("Jan _2 15:04"), shown[i])
	}
	return lines.String(), true
}

// count returns the output of "wc -c".
func count(files []file, shown []string, isInput bool) string {
	if isInput {
		return strconv.Itoa(files[0].size) + "\n"
	}
	total := 0
	for _, f := range files {
		total += f.size
	}
	width := len(strconv.Itoa(total))
	var lines strings.Builder
	for i, f := range files {
		fmt.Fprintf(&lines, "%*d %s\n", width, f.size, shown[i])
	}
	if len(files) > 1 {
		fmt.Fprintf(&lines, "%d total\n", total)
	}
	return lines.String()
}

// newMode returns the mode after "chmod change".
func newMode(change string, mode fs.FileMode) (fs.FileMode, bool) {
	switch change {
	case "+x", "a+x":
		return mode | 0o111, true
	case "u+x":
		return mode | 0o100, true
	}
	number, err := strconv.ParseUint(change, 8, 32)
	return fs.FileMode(number), err == nil && len(change) >= 3 && number <= 0o777
}

// followFiles updates the files after a command that something else answered.
func (s *Session) followFiles(c *Command, output string) {
	if s.files == nil || !c.Changes() {
		return
	}
	if !s.switched && !s.lost {
		if next, _, ok := s.run(c, s.files.now(), LevelHost); ok {
			if strings.TrimSpace(output) == "" { // otherwise it failed
				s.save(next.edits)
			}
			return
		}
	}
	// What it changed is not known.
	unclear := c.truncated || c.expands || c.movesDirectory() || s.lost
	s.files.forget(s.owner, func(name string) bool {
		return unclear || strings.Contains(c.text, path.Base(name)) || s.changesAbove(c, name)
	})
}

// changesAbove reports whether the command changes a directory that name is in.
func (s *Session) changesAbove(c *Command, name string) bool {
	return slices.ContainsFunc(c.segments, func(g *segment) bool {
		return g.changes() && slices.ContainsFunc(slices.Concat(g.operands(), g.written), func(word string) bool {
			trimmed := strings.TrimRight(word, "/")
			if trimmed == "" {
				return word != ""
			}
			directory, ok := s.resolve(c, trimmed)
			return ok && strings.HasPrefix(name, strings.TrimSuffix(directory, "/")+"/")
		})
	})
}

// UsesFile reports whether the command is about a file that the client wrote, so
// that an error about its permissions would contradict what ls shows.
func (s *Session) UsesFile(c *Command) bool {
	if s.files == nil {
		return false
	}
	return slices.ContainsFunc(c.segments, func(g *segment) bool {
		if name, ok := s.resolve(c, g.name); ok && strings.Contains(g.name, "/") {
			// Without the permission to run it, that error is the right one.
			if f, found := s.lookup(name); found && (f.gone || f.mode&0o111 != 0) {
				return true
			}
		}
		return slices.ContainsFunc(slices.Concat(g.operands(), g.read), func(word string) bool {
			name, ok := s.resolve(c, word)
			if !ok {
				return false
			}
			_, found := s.lookup(name)
			return found
		})
	})
}
