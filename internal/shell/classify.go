package shell

import (
	"slices"
	"strings"
)

// What a command does decides how long its answer stays true. The lists hold the
// programs that change nothing, so an unknown program counts as a change: that
// costs a cached answer, and never leaves a stale one.

// readers show something and change nothing. The ones in readerArguments do so
// only with certain arguments.
var readers = setOf(
	"[", "arch", "arp", "awk", "base64", "cal", "cat", "cksum", "cmp", "column", "command", "comm", "cut", "date",
	"df", "diff", "dig", "dirname", "basename", "dmesg", "dmidecode", "du", "echo", "egrep", "env", "expr", "false",
	"fgrep", "file", "find", "finger", "free", "gawk", "getconf", "getent", "grep", "groups", "head",
	"hexdump", "history", "host", "hostname", "htop", "id", "ifconfig", "iostat", "ip", "jobs", "journalctl", "last",
	"lastb", "lastlog", "less", "locate", "ls", "lsattr", "lsb_release", "lsblk", "lscpu", "lsmod", "lsof", "lspci",
	"lsusb", "man", "md5sum", "more", "mpstat", "netstat", "nl", "nproc", "nslookup", "od", "pgrep", "ping",
	"printenv", "printf", "ps", "pstree", "pwd", "readlink", "realpath", "rev", "route", "sed", "seq", "sha1sum",
	"sha256sum", "sha512sum", "shuf", "sleep", "sort", "ss", "stat", "strings", "tac", "tail", "test", "top", "tr",
	"traceroute", "tree", "true", ":", "tty", "type", "uname", "uniq", "uptime", "users", "uuidgen", "vmstat", "w",
	"wc", "whatis", "whereis", "which", "who", "whoami", "xxd", "zcat", "zgrep",
	"apropos", "b2sum", "base32", "blkid", "clear", "dir", "dpkg-query", "expand", "factor", "findmnt", "fmt", "fold", "hostid",
	"join", "logname", "look", "lsns", "mountpoint", "namei", "numfmt", "paste", "pidof", "pmap", "pr", "pwdx", "runlevel",
	"sha224sum", "sha384sum", "slabtop", "sum", "tput", "tsort", "unexpand", "vdir", "yes", "zless", "zmore",
)

// readerArguments tell which first arguments of a program change nothing.
var readerArguments = map[string][]string{
	"apt":       {"list", "show", "search", "policy"},
	"crontab":   {"-l"},
	"docker":    {"ps", "images", "info", "version", "inspect", "logs", "stats"},
	"dpkg":      {"-l", "-L", "-s", "-S", "--list"},
	"iptables":  {"-L", "-S", "-nL", "-vnL", "-nvL", "--list"},
	"mount":     {"-l"},
	"rpm":       {"-q", "-qa", "-qi", "-ql"},
	"service":   {"--status-all"},
	"systemctl": {"status", "list-units", "list-unit-files", "is-active", "is-enabled", "show", "cat", "list-timers"},
}

// changingArguments make a reader change something.
var changingArguments = map[string][]string{
	"date": {"-s", "--set"},
	"find": {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"},
	"ip":   {"add", "del", "delete", "set", "flush", "change", "replace"},
	"sed":  {"-i", "--in-place"},
}

// shellState changes only the shell that runs it.
var shellState = setOf("cd", "pushd", "popd", "export", "unset", "set", "alias", "unalias", "umask", "shopt", "declare",
	"typeset", "local", "readonly", "ulimit", "read", "for", "case", "select", "exit", "logout", "return", "break",
	"continue", "wait", "trap", "hash", "bind", "fg", "bg")

// changes reports whether a program may change files or the system.
func (s *segment) changes() bool {
	if len(s.written) > 0 {
		return true
	}
	if s.name == "" || shellState[s.name] {
		return false
	}
	if known(s.name) && len(s.args) == 1 && slices.Contains([]string{"--version", "-V", "--help"}, s.args[0]) {
		return false
	}
	if allowed, found := readerArguments[s.name]; found {
		if len(s.args) == 0 {
			return s.name != "mount"
		}
		return !slices.Contains(allowed, s.args[0])
	}
	if !readers[s.name] {
		return true
	}
	switch s.name {
	case "hostname":
		return len(s.operands()) > 0
	case "ifconfig":
		return len(s.args) > 1
	}
	return slices.ContainsFunc(s.args, func(arg string) bool {
		return slices.ContainsFunc(changingArguments[s.name], func(changing string) bool {
			return arg == changing || s.name == "sed" && strings.HasPrefix(arg, "-i")
		})
	})
}

// Changes reports whether the command may change files or the system.
func (c *Command) Changes() bool {
	return c.truncated || c.hides || slices.ContainsFunc(c.segments, (*segment).changes)
}

var volatilePrograms = setOf("date", "uptime", "w", "ps", "pstree", "top", "htop", "vmstat", "iostat", "mpstat",
	"uuidgen", "mktemp", "shuf", "history", "jobs", "dmesg", "journalctl", "ping", "traceroute")

var volatileTexts = []string{
	"/dev/urandom", "/dev/random", "/proc/uptime", "/proc/loadavg", "/proc/stat", "/random/",
	"$?", "$!", "$_", "$RANDOM", "$SRANDOM", "$SECONDS", "$EPOCH", "$$", "openssl rand", "${RANDOM", "${SECONDS", "${EPOCH",
}

// Volatile reports whether the output should differ from one moment to the next.
func (c *Command) Volatile() bool {
	text := c.text[:min(len(c.text), maxParsedBytes)]
	return slices.ContainsFunc(c.segments, func(s *segment) bool { return volatilePrograms[s.name] }) ||
		slices.ContainsFunc(volatileTexts, func(part string) bool { return strings.Contains(text, part) })
}

// fixedPrograms describe the machine, or only filter what they get.
var (
	fixedPrograms = setOf("arch", "awk", "cat", "cut", "dmidecode", "echo", "egrep", "fgrep", "free", "gawk", "getconf",
		"grep", "head", "hostname", "id", "less", "lsb_release", "lscpu", "lspci", "lsusb", "more", "nproc", "printf",
		"sed", "sort", "tail", "tr", "true", "uname", "uniq", "wc", "whoami")
	fixedPaths = []string{"/proc/", "/sys/", "/etc/os-release", "/etc/lsb-release", "/etc/issue", "/etc/debian_version",
		"/etc/redhat-release", "/etc/centos-release"}
	// expressionPrograms have an expression before the files.
	expressionPrograms = setOf("awk", "gawk", "sed", "grep", "egrep", "fgrep")
)

// fixed reports whether no change to files can make the answer wrong.
func (c *Command) fixed() bool {
	return !c.expands && !c.Changes() && !slices.ContainsFunc(c.segments, func(s *segment) bool { return !s.fixed() })
}

func (s *segment) fixed() bool {
	if !fixedPrograms[s.name] || len(s.read) > 0 {
		return false
	}
	operands := s.operands()
	switch {
	case s.name == "echo", s.name == "printf", s.name == "tr":
		return true
	case expressionPrograms[s.name]:
		// These can read other files, or move the expression to an option.
		if slices.ContainsFunc(s.args, func(arg string) bool { return strings.HasPrefix(arg, "-") && strings.ContainsAny(arg, "rRfe") }) {
			return false
		}
		operands = operands[min(1, len(operands)):]
	}
	return !slices.ContainsFunc(operands, func(operand string) bool {
		return !isNumber(operand) && !slices.ContainsFunc(fixedPaths, func(path string) bool { return strings.HasPrefix(operand, path) })
	})
}

const (
	maxSubjects = 32
	// maxSubjectBytes is more than a file name can have. A longer word is data.
	maxSubjectBytes = 512
)

// commonPaths say nothing about what a command is about.
var commonPaths = setOf("/tmp", "/var/tmp", "/dev/shm", "/var", "/etc", "/usr", "/root", "/home", "/opt", "/dev", "/dev/null",
	"/usr/bin", "/usr/sbin", "/usr/local/bin", "tmp", "var", "etc", "root", "home", "bin", "http", "https", "null")

// subjects returns the names of files, packages and so on in the command. Two
// commands that share one can depend on each other.
func (c *Command) subjects() []string {
	var subjects []string
	add := func(name string) {
		name = strings.TrimRight(name, "/.")
		if len(name) >= 3 && len(name) <= maxSubjectBytes && !commonPaths[name] && len(subjects) < maxSubjects && !slices.Contains(subjects, name) {
			subjects = append(subjects, strings.Clone(name))
		}
	}
	for _, s := range c.segments {
		words := slices.Concat(s.written, s.read, s.operands())
		if strings.Contains(s.name, "/") {
			words = append(words, s.name)
		}
		for _, word := range words {
			for _, part := range strings.FieldsFunc(word, func(r rune) bool {
				return r != '/' && r != '.' && r != '_' && r != '-' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
			}) {
				add(part)
				add(part[strings.LastIndexByte(strings.TrimRight(part, "/"), '/')+1:])
			}
		}
	}
	return subjects
}

// textPrograms print text that somebody wrote, which can say anything.
var textPrograms = setOf("awk", "base64", "cat", "cowsay", "curl", "cut", "echo", "egrep", "fgrep", "fortune", "gawk", "git",
	"grep", "head", "info", "journalctl", "less", "lynx", "mail", "man", "more", "mysql", "nl", "openssl", "perl", "printf",
	"psql", "python", "python2", "python3", "sed", "sort", "strings", "tac", "tail", "tee", "wget", "xxd", "zcat")

// ShowsText reports whether the output can be any text, such as that of a file.
// A program does not count when its output ends in a file.
func (c *Command) ShowsText() bool {
	return !c.Silent() && slices.ContainsFunc(c.segments, func(s *segment) bool { return textPrograms[s.name] && s.reachesClient() })
}

// reachesClient reports whether the client sees the output, directly or after
// other programs and substitutions.
func (s *segment) reachesClient() bool {
	for at := s; at != nil; {
		switch {
		case at.toFile:
			return false
		case at.pipe != nil:
			at = at.pipe
		case at.block != nil:
			at = at.block
		default:
			at = at.group
		}
	}
	return true
}

// quietPrograms print nothing when they work.
var quietPrograms = setOf("true", "false", ":", "test", "[", "[[", "let", "cd", "export", "unset", "set", "unalias", "umask",
	"local", "read", "for", "exit", "return", "break", "continue", "wait", "disown", "kill", "sleep", "sync",
	"chmod", "chown", "chgrp", "chattr", "mkdir", "rmdir", "rm", "mv", "cp", "ln", "touch", "truncate", "mkfifo", "mknod")

// quiet reports whether the program itself prints nothing.
func (s *segment) quiet() bool {
	if s.name == "" {
		return true // only a redirection, a variable or a word such as "done"
	}
	if s.wrapper == "nohup" || !quietPrograms[s.name] {
		return false
	}
	switch s.name {
	case "export", "set", "umask":
		return len(s.args) > 0 // otherwise they show the settings
	case "cd":
		return !slices.Contains(s.args, "-")
	case "kill":
		return !slices.Contains(s.args, "-l") && !slices.Contains(s.args, "-L")
	}
	return !slices.ContainsFunc(s.args, func(arg string) bool {
		return arg == "--verbose" || arg == "--help" || arg == "--version" ||
			strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "v")
	})
}

// prints reports whether the program writes to the client itself.
func (s *segment) prints() bool {
	if s.quiet() {
		return false
	}
	for at := s; at != nil; {
		if at.toFile || at.pipe != nil || at.captured {
			return false
		}
		if at.block != nil {
			at = at.block
		} else {
			at = at.group
		}
	}
	return true
}

// Silent reports whether the command prints nothing but errors, because the
// output of every program that prints goes to a file.
func (c *Command) Silent() bool {
	return !c.unclear && slices.ContainsFunc(c.segments, func(s *segment) bool { return s.toFile }) &&
		!slices.ContainsFunc(c.segments, (*segment).prints)
}

// writes reports whether an output goes to a file.
func (c *Command) writes() bool {
	return slices.ContainsFunc(c.segments, func(s *segment) bool { return len(s.written) > 0 })
}

var (
	shells = setOf("sh", "bash", "dash", "zsh", "ash", "ksh", "fish")
	// switchers start a shell as another user or on another system, or change
	// what a name means.
	switchers = setOf("su", "login", "newgrp", "chroot", "nsenter", "unshare", "ssh", "telnet", "alias", "unalias",
		"function", "eval", "source", ".", "hostnamectl")
	containers = setOf("docker", "podman", "nerdctl", "kubectl", "lxc")
)

// switches reports whether the fixed values may be wrong for what follows in the
// same shell.
func (c *Command) switches() bool {
	if c.truncated || strings.Contains(c.text, "()") || strings.Contains(c.text, "PATH=") {
		return true
	}
	return slices.ContainsFunc(c.segments, func(s *segment) bool {
		switch {
		case switchers[s.name]:
			return true
		case s.name == "hostname":
			return len(s.operands()) > 0
		case shells[s.name]:
			return len(s.operands()) == 0
		case s.wrapper == "sudo" || s.wrapper == "doas":
			// With a program, only that one runs as another user.
			return s.name == s.wrapper && slices.ContainsFunc(s.wrapperOptions, func(option string) bool {
				isShort := strings.HasPrefix(option, "-") && !strings.HasPrefix(option, "--")
				return option == "--login" || option == "--shell" || isShort && strings.ContainsAny(option, "is")
			})
		case containers[s.name]:
			return len(s.args) > 0 && slices.Contains([]string{"exec", "run", "attach", "shell"}, s.args[0])
		}
		return false
	})
}

// startsShell reports whether all that the command does is to start a shell of
// the same user, such as "sh".
func (c *Command) startsShell() bool {
	return !c.truncated && !strings.Contains(c.text, "()") && !strings.Contains(c.text, "PATH=") &&
		!slices.ContainsFunc(c.segments, func(s *segment) bool { return !shells[s.name] || len(s.operands()) > 0 || s.wrapper != "" })
}

// downloaders get a file from another host. "ftp" does too, but the word also
// means other things, see mentions.
var downloaders = setOf("wget", "curl", "tftp", "ftpget")

// Characters that can be next to the name of a program.
const (
	beforeProgram = " \t\r\n;|&(){}`'\"/\\=!,<>"
	afterProgram  = " \t\r\n;|&(){}`'\"\\$,<>"
	// maxLookBehind is how far mentions looks for the start of a URL.
	maxLookBehind = 256
)

// mentions counts the words in text that can start a download, wherever they
// are. Words such as "wget.log" and the path of a URL are none.
func mentions(text string) int {
	count := 0
	find := func(name string, counts func(rest string) bool) {
		for at := 0; ; {
			index := strings.Index(text[at:], name)
			if index < 0 {
				return
			}
			start := at + index
			at = start + len(name)
			// "\n" of printf is a line break.
			isEscape := start > 1 && text[start-2] == '\\' && strings.IndexByte("nrt", text[start-1]) >= 0
			if start > 0 && !isEscape && strings.IndexByte(beforeProgram, text[start-1]) < 0 ||
				at < len(text) && strings.IndexByte(afterProgram, text[at]) < 0 {
				continue
			}
			before := text[max(0, start-maxLookBehind):start]
			before = before[strings.LastIndexAny(before, " \t\r\n;|&()`'\"<>")+1:]
			if !strings.Contains(before, "://") && counts(text[at:]) {
				count++
			}
		}
	}
	for name := range downloaders {
		find(name, func(string) bool { return true })
	}
	find("ftp", namesHost)
	return count
}

// namesHost reports whether the first operand in rest looks like a host.
func namesHost(rest string) bool {
	rest = rest[:min(len(rest), maxLookBehind)]
	if end := strings.IndexAny(rest, "\n;|&()<>`"); end >= 0 {
		rest = rest[:end]
	}
	for _, word := range strings.Fields(rest) {
		if !strings.HasPrefix(word, "-") {
			isPath := strings.HasPrefix(word, "/") || strings.HasPrefix(word, ".") || strings.HasPrefix(word, "~")
			return !isPath && strings.ContainsAny(word, ".:$")
		}
	}
	return false
}

// namers only use the name of a program: they install, remove or look for it.
var namers = setOf("apt", "apt-get", "apt-cache", "aptitude", "yum", "dnf", "apk", "dpkg", "dpkg-query", "rpm", "pacman", "zypper", "opkg",
	"brew", "pip", "pip3", "systemctl", "service", "update-alternatives", "rm", "chmod", "chown", "chgrp", "chattr", "touch", "mkdir",
	"mv", "cp", "ln", "kill", "pkill", "killall", "hash", "unset", "unalias", "info")

// namerArguments tell which first arguments of a program only use a name.
var namerArguments = map[string][]string{
	"docker":  {"pull", "push", "images", "ps", "inspect", "search", "logs", "stop", "rm", "rmi", "tag", "history"},
	"podman":  {"pull", "push", "images", "ps", "inspect", "search", "logs", "stop", "rm", "rmi", "tag", "history"},
	"npm":     {"install", "i", "add", "uninstall", "remove", "view", "ls", "list"},
	"yarn":    {"add", "remove", "info"},
	"pnpm":    {"add", "install", "remove"},
	"gem":     {"install", "uninstall", "list"},
	"cargo":   {"install", "uninstall", "search"},
	"kubectl": {"get", "describe", "logs", "delete"},
}

// namesOnly reports whether the program only uses the names in its arguments.
func (s *segment) namesOnly() bool {
	return namers[s.name] || len(s.args) > 0 && slices.Contains(namerArguments[s.name], s.args[0])
}

// onlyFilters reports whether awk only works on its input. Its language can
// also run programs and write files.
func (s *segment) onlyFilters() bool {
	if s.expands {
		return false // a part of the program is not known
	}
	for _, arg := range s.args {
		isOption := strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "-F") && arg != "-v"
		if isOption || strings.ContainsAny(arg, "|@") || strings.Contains(arg, "system") || strings.Contains(arg, "getline") {
			return false
		}
		// Without a "print" before it, ">" only compares.
		if last := strings.LastIndexByte(arg, '>'); last >= 0 && strings.Contains(arg[:last], "print") {
			return false
		}
	}
	return true
}

// passesOn returns the program that xargs starts, and nil when that is not
// clear.
func (s *segment) passesOn() *segment {
	for i := 0; i < len(s.args); i++ {
		switch arg := s.args[i]; {
		case slices.Contains([]string{"-I", "-n", "-P", "-L", "-d", "-s", "-a", "-E"}, arg):
			i++ // and its value
		case !strings.HasPrefix(arg, "-"):
			inner := &segment{words: s.args[i:], expands: s.expands}
			inner.resolve()
			return inner
		}
	}
	return nil
}

// argumentRunners are only harmless when all of their arguments are known.
var argumentRunners = setOf("find", "awk", "gawk", "ip", "command", "xargs")

// harmless reports whether the program only shows something or changes the
// shell, so that it runs nothing that is among its arguments or its input.
func (s *segment) harmless() bool {
	if s.wrapper == "env" && len(s.wrapperOptions) > 0 {
		return false // "env -S" has a command in the option
	}
	switch s.name {
	case "command":
		return len(s.args) > 0 && (s.args[0] == "-v" || s.args[0] == "-V")
	case "find":
		// "-delete" only removes files, as "rm" does.
		return !slices.ContainsFunc(s.args, func(arg string) bool {
			return strings.HasPrefix(arg, "-exec") || strings.HasPrefix(arg, "-ok") || strings.HasPrefix(arg, "-fprint") || arg == "-fls"
		})
	case "printf":
		return !slices.ContainsFunc(s.args, func(arg string) bool { return strings.HasPrefix(arg, "-v") }) // into a variable
	case "ip":
		return !slices.Contains(s.args, "exec") // as in "ip netns exec"
	case "awk", "gawk":
		return s.onlyFilters()
	case "xargs":
		inner := s.passesOn()
		// The input becomes arguments, which some programs would run.
		return inner != nil && inner.name != inner.wrapper && !carriers[inner.name] && !argumentRunners[inner.name] && (inner.harmless() || inner.namesOnly())
	case "sort":
		// "-o" writes a file, also as in "-uo".
		return !slices.ContainsFunc(s.args, func(arg string) bool {
			return strings.HasPrefix(arg, "--") || strings.HasPrefix(arg, "-") && strings.Contains(arg, "o")
		})
	case "uniq", "xxd":
		return len(s.operands()) < 2 // the second one is written
	case "sed", "alias", "trap", "bind", "case", "for", "select":
		return false
	case "":
		return !s.assigns
	}
	return readers[s.name] || shellState[s.name]
}

// Downloads reports whether the command gets something from another host, or may
// do so. The name of a program such as wget is enough, unless it is clear that
// it is only data, as in "which wget".
func (c *Command) Downloads() bool { return c.downloads(0) }

func (c *Command) downloads(depth int) bool {
	if c.fetches == nil {
		found := slices.ContainsFunc(c.segments, func(s *segment) bool { return s.downloads(depth) })
		if !found {
			if all := mentions(c.text); all > 0 {
				found = c.unclear || c.truncated || c.mentionsMore(all, depth)
			}
		}
		c.fetches = &found
	}
	return *c.fetches
}

// mentionsMore reports whether the words that mentions finds, all of them, are
// more than data. Every one is judged by the segment that it is in.
func (c *Command) mentionsMore(all, depth int) bool {
	runsNothing := !c.runsPrograms()
	// Only what is surely outside of a text after "<<" counts as data.
	text, hasTexts := c.text, strings.Contains(c.text, "<<")
	if hasTexts {
		text, _, _ = strings.Cut(text, "\n")
	}
	count := 0
	for _, s := range c.segments {
		words := slices.Concat(s.words, s.written, s.read)
		found := mentions(strings.Join(words, " "))
		if found == 0 {
			continue
		}
		if !s.isData(runsNothing, depth) {
			return true
		}
		sure := 0
		for _, word := range words {
			inWord := mentions(word)
			found -= inWord
			// A name that is put together from pieces is not in the text.
			if inWord > 0 && strings.Contains(text, word) {
				sure += inWord
			}
		}
		if !hasTexts {
			sure += found // "ftp" with the word behind it
		}
		count += sure
	}
	return all > count // the others are in a comment or in a text after "<<"
}

// runsPrograms reports whether a program in the command could run a text, or a
// file with one.
func (c *Command) runsPrograms() bool {
	return slices.ContainsFunc(c.segments, func(s *segment) bool { return !s.harmless() && !s.namesOnly() && !downloaders[s.name] })
}

// carriers keep a text in the shell, where a later command can use it.
var carriers = setOf("", "read", "set", "export", "declare", "typeset", "local", "readonly")

// isData reports whether the words of the segment stay data. runsNothing is set
// when no program in the command could run them.
func (s *segment) isData(runsNothing bool, depth int) bool {
	switch {
	case s.namesOnly(), downloaders[s.name]: // without a URL, see segment.downloads
	case shells[s.name] && slices.Contains(s.args, "-c") && depth < maxTexts &&
		!slices.ContainsFunc(s.args, func(arg string) bool { return Parse(arg).downloads(depth + 1) }):
	case !s.harmless(), carriers[s.name] && !runsNothing, (s.name == "echo" || s.name == "printf") && len(s.written) > 0:
		return false
	}
	return s.outputStays(runsNothing)
}

// outputStays follows the output through pipes and substitutions, and reports
// whether no program on the way can run it.
func (s *segment) outputStays(runsNothing bool) bool {
	for at := s; at != nil; {
		if len(at.written) > 0 && !runsNothing {
			return false
		}
		switch {
		case at.pipe != nil:
			at = at.pipe
			if len(at.words) > 0 && keywords[at.words[0]] || !at.onlyReads(runsNothing) {
				return false // a loop or group can do anything with it
			}
		case at.block != nil:
			at = at.block
		case at.captured:
			if at = at.group; at == nil || !at.onlyReads(runsNothing) {
				return false
			}
		default:
			at = at.group
		}
	}
	return true
}

// onlyReads reports whether the program does not run what it gets.
func (s *segment) onlyReads(runsNothing bool) bool {
	return s.name != "" && s.name != "cp" && (s.harmless() || s.namesOnly()) && (runsNothing || !carriers[s.name])
}

// downloads reports whether the program itself gets something. mentions does not
// find a name in pieces, such as "w'g'et".
func (s *segment) downloads(depth int) bool {
	hasURL := slices.ContainsFunc(s.args, func(arg string) bool {
		arg = strings.ToLower(arg)
		return strings.Contains(arg, "http://") || strings.Contains(arg, "https://") || strings.Contains(arg, "ftp://")
	})
	switch {
	case downloaders[s.name]:
		// An argument such as "$(cat url)" is not among args.
		return s.expands || slices.ContainsFunc(s.args, func(arg string) bool {
			return !slices.Contains([]string{"--version", "-V", "--help", "-h", "--manual", "-M"}, arg)
		})
	case s.name == "ftp":
		return s.expands || len(s.operands()) > 0
	case shells[s.name], s.name == "su":
		return depth < maxTexts && slices.ContainsFunc(s.args, func(arg string) bool { return Parse(arg).downloads(depth + 1) })
	case s.name == "eval":
		return depth < maxTexts && Parse(strings.Join(s.args, " ")).downloads(depth+1)
	case strings.Contains(s.name, "://"): // "$(which curl) http://..."
		return true
	case s.name == "", namers[s.name], containers[s.name], builtins[s.name], shellState[s.name]:
		return false
	}
	// "$W http://...", "./copy http://..." and the name of a function.
	return hasURL && !known(s.name)
}

// setsShell reports whether the command changes variables or options of the
// shell, apart from the directory.
func (c *Command) setsShell() bool {
	return c.truncated || slices.ContainsFunc(c.segments, func(s *segment) bool {
		return s.assigns && s.name == "" || shellState[s.name] && !directoryPrograms[s.name] || s.name == "source" || s.name == "." || s.name == "eval"
	})
}

var directoryPrograms = setOf("cd", "pushd", "popd")

// MovesDirectory reports whether the command may change the current directory.
func (c *Command) MovesDirectory() bool { return c.movesDirectory() }

func (c *Command) movesDirectory() bool {
	return c.truncated || slices.ContainsFunc(c.segments, func(s *segment) bool { return directoryPrograms[s.name] })
}
