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

// setsShell reports whether the command changes variables or options of the
// shell, apart from the directory.
func (c *Command) setsShell() bool {
	return c.truncated || slices.ContainsFunc(c.segments, func(s *segment) bool {
		return s.assigns && s.name == "" || shellState[s.name] && !directoryPrograms[s.name] || s.name == "source" || s.name == "." || s.name == "eval"
	})
}

var directoryPrograms = setOf("cd", "pushd", "popd")

func (c *Command) movesDirectory() bool {
	return c.truncated || slices.ContainsFunc(c.segments, func(s *segment) bool { return directoryPrograms[s.name] })
}
