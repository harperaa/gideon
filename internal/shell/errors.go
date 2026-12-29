package shell

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"slices"
	"strings"
)

// builtins are part of the shell and need no program.
var builtins = setOf("echo", "printf", "pwd", "true", "false", ":", "test", "[", "type", "command", "history", "jobs", "kill",
	"builtin", "exec", "source", ".", "eval", "[[", "let", "disown", "enable")

// silentBuiltins print nothing when they work.
var silentBuiltins = setOf("true", "false", ":", "test", "[", "[[", "let", "disown", "enable", "kill", "exec", "source", ".", "eval")

// ForkError is the error of a host with too many processes. It goes away again,
// so it contradicts neither what came before nor what comes later, and must not
// be repeated from a cache.
const ForkError = "bash: fork: Resource temporarily unavailable"

// otherPrograms are on a normal Linux host too, besides readers.
var otherPrograms = setOf(
	"adduser", "apt", "apt-get", "apt-cache", "at", "bash", "busybox", "bzip2", "chage", "chattr", "chgrp", "chmod",
	"chown", "chpasswd", "chroot", "cp", "cpio", "cron", "crontab", "curl", "dash", "dd", "deluser", "dnf", "docker", "doas",
	"dpkg", "env", "ex", "fdisk", "fuser", "gcc", "git", "gpg", "groupadd", "gunzip", "gzip", "hostnamectl", "init",
	"insmod", "install", "ip6tables", "iptables", "iwconfig", "kill", "killall", "ldconfig", "ldd", "ln", "logger", "login",
	"loginctl", "make", "mkdir", "mkfifo", "mknod", "mktemp", "modprobe", "mount", "mv", "mysql", "nano", "nc", "netcat",
	"nft", "nice", "nohup", "openssl", "passwd", "patch", "perl", "pkill", "poweroff", "python", "python3", "reboot",
	"renice", "rm", "rmdir", "rmmod", "rpm", "rsync", "scp", "screen", "script", "service", "setsid", "sftp", "sh",
	"shutdown", "split", "ssh", "ssh-keygen", "stdbuf", "strace", "su", "sudo", "swapoff", "swapon", "sync", "sysctl",
	"systemctl", "tar", "tee", "telnet", "timedatectl", "timeout", "tmux", "touch", "truncate", "ufw", "umount",
	"unlink", "unzip", "update-rc.d", "useradd", "userdel", "usermod", "vi", "vim", "visudo", "watch", "wget", "xargs",
	"xz", "yum", "zip",
	"addgroup", "busctl", "chfn", "chsh", "col", "csplit", "delgroup", "fallocate", "flock", "fsck", "groupdel", "groupmod",
	"halt", "link", "localectl", "losetup", "mesg", "mkfs", "mkswap", "networkctl", "resolvectl", "reset", "shred", "skill",
	"snap", "ssh-add", "ssh-agent", "ssh-copy-id", "ssh-keyscan", "stty", "systemd-analyze", "tc", "udevadm", "wall", "write",
)

func known(name string) bool {
	return readers[name] || otherPrograms[name]
}

func notFound(s *segment) string {
	if s.wrapper == "busybox" {
		return s.name + ": applet not found"
	}
	return "bash: " + s.name + ": command not found"
}

// builtinOutput is the answer to a command that the shell does itself.
func (c *Command) builtinOutput() string {
	for _, s := range c.segments {
		if s.name != "" && len(s.written) == 0 && !shellState[s.name] && !silentBuiltins[s.name] {
			return ForkError // it would print something that is not known
		}
	}
	return ""
}

// Unavailable is the answer while the model cannot be asked. lasting is false
// for ForkError.
func Unavailable(c *Command) (output string, lasting bool) {
	first := c.external()
	if first == nil {
		output = c.builtinOutput()
		return output, output != ForkError
	}
	isKnown := func(s *segment) bool { return known(s.name) || strings.Contains(s.name, "/") }
	if !slices.ContainsFunc(c.segments, isKnown) {
		return notFound(first), true
	}
	return ForkError, false
}

// deniedFormats are the errors of programs that may not use a file. They get
// the program and the file.
var deniedFormats = map[string]string{
	"head":  "%s: cannot open '%s' for reading: Permission denied",
	"tail":  "%s: cannot open '%s' for reading: Permission denied",
	"ls":    "%s: cannot open directory '%s': Permission denied",
	"rm":    "%s: cannot remove '%s': Permission denied",
	"rmdir": "%s: failed to remove '%s': Permission denied",
	"mkdir": "%s: cannot create directory '%s': Permission denied",
	"touch": "%s: cannot touch '%s': Permission denied",
	"stat":  "%s: cannot stat '%s': Permission denied",
	"chmod": "%s: cannot access '%s': Permission denied",
	"chown": "%s: cannot access '%s': Permission denied",
	"cat":   "%s: %s: Permission denied",
	"less":  "%s: %s: Permission denied",
	"more":  "%s: %s: Permission denied",
	"find":  "%s: '%s': Permission denied",
	"tac":   "%s: %s: Permission denied",
	"wc":    "%s: %s: Permission denied",
	"xxd":   "%s: %s: Permission denied",
	"zcat":  "%s: %s: Permission denied",
	"bash":  "%s: %s: Permission denied",
	"sh":    "%s: %s: Permission denied",
}

// protectedFormats are the errors that root gets for a protected file, which it
// may read but not change.
var protectedFormats = map[string]string{
	"rm":    "%s: cannot remove '%s': Operation not permitted",
	"rmdir": "%s: failed to remove '%s': Operation not permitted",
	"mkdir": "%s: cannot create directory '%s': Operation not permitted",
	"touch": "%s: cannot touch '%s': Operation not permitted",
	"chmod": "%s: changing permissions of '%s': Operation not permitted",
	"chown": "%s: changing ownership of '%s': Operation not permitted",
}

// notWritten is the error of cp or mv for a target that it may not write.
func notWritten(program string, operands []string, reason string) string {
	if len(operands) == 1 {
		return program + ": missing destination file operand after '" + operands[0] + "'\nTry '" + program + " --help' for more information."
	}
	source, target := operands[0], operands[len(operands)-1]
	if len(operands) > 2 || strings.HasSuffix(target, "/") || target == "." || target == ".." || directories[target] {
		target = strings.TrimRight(target, "/") + "/" + path.Base(source)
	}
	if program == "mv" {
		return "mv: cannot move '" + source + "' to '" + target + "': " + reason
	}
	return "cp: cannot create regular file '" + target + "': " + reason
}

// Denied is the answer in place of one that the model refused to give to user.
// Whatever happened before, a file or program can turn out to be off limits,
// while "no such file" could contradict an earlier listing.
//
// A redirection works or fails before its program starts, so none of these
// errors fits it: a command without other output gets none. Of several programs,
// only one that prints can have an error, and nobody knows which of two.
func Denied(c *Command, user string) string {
	if c.Silent() {
		return ""
	}
	if c.writes() {
		return ForkError
	}
	s := c.external()
	if len(c.segments) > 1 {
		if c.unclear {
			return ForkError
		}
		printing := slices.DeleteFunc(slices.Clone(c.segments), func(s *segment) bool { return !s.prints() })
		if len(printing) == 0 {
			return ""
		}
		s = printing[0]
		if len(printing) > 1 || builtins[s.name] || shellState[s.name] ||
			slices.ContainsFunc(c.segments, func(other *segment) bool { return other.pipe == s }) {
			return ForkError
		}
	}
	switch {
	case s == nil:
		return c.builtinOutput()
	case strings.Contains(s.name, "/"):
		return "bash: " + s.name + ": Permission denied"
	case !known(s.name):
		return notFound(s)
	}
	operands := s.operands()
	if s.name == "wget" || s.name == "curl" {
		if host, port := hostOf(operands); host != "" {
			return unreachable(s.name, host, port)
		}
	}
	if s.name == "chmod" || s.name == "chown" {
		operands = operands[min(1, len(operands)):] // after the mode or owner
	}
	isRoot := user == "root" || (s.wrapper == "sudo" || s.wrapper == "doas") && len(s.wrapperOptions) == 0
	if len(operands) > 0 {
		format, changes := protectedFormats[s.name]
		switch {
		case s.name == "cp" || s.name == "mv":
			reason := "Permission denied"
			if isRoot {
				reason = "Operation not permitted"
			}
			return notWritten(s.name, operands, reason)
		case isRoot && changes:
			return fmt.Sprintf(format, s.name, operands[0])
		}
	}
	if s.name == "grep" || s.name == "egrep" || s.name == "fgrep" {
		if len(operands) > 1 {
			return s.name + ": " + operands[len(operands)-1] + ": Permission denied"
		}
	} else if format, found := deniedFormats[s.name]; found && len(operands) > 0 && (!shells[s.name] || !slices.Contains(s.args, "-c")) {
		operand := operands[0]
		if (s.name == "head" || s.name == "tail") && isNumber(operand) {
			operand = operands[len(operands)-1]
		}
		return fmt.Sprintf(format, s.name, operand)
	}
	return "bash: /usr/bin/" + s.name + ": Permission denied"
}

const (
	maxErrorLines = 3
	maxErrorBytes = 300 // of one line
	maxErrorWords = 14
)

// errorEndings end a line of a shell or program that failed.
var errorEndings = []string{
	"no such file or directory", "directory nonexistent", "permission denied", "operation not permitted", "is a directory", "not a directory", "file exists",
	"read-only file system", "no space left on device", "disk quota exceeded", "file name too long", "argument list too long",
	"text file busy", "input/output error", "ambiguous redirect", "cannot overwrite existing file", "command not found", "not found",
	"invalid input", "missing operand", "connection refused", "connection timed out", "network is unreachable",
	"resource temporarily unavailable", "no such device or address",
}

// proseWords are in the sentences of a model, and in no error.
var proseWords = setOf("i", "i'm", "i've", "i'll", "i'd", "you", "your", "sorry", "please", "would")

// formedPrograms print lists, numbers and short errors, and never a sentence.
var formedPrograms = setOf("ls", "ps", "id", "df", "du", "free", "netstat", "ss", "uname", "whoami", "uptime", "w", "who", "last",
	"mount", "lsblk", "lscpu", "lsmod", "stat", "wc", "ifconfig", "ip", "route", "arp", "nproc", "hostname", "pwd", "date", "arch",
	"groups", "users", "tty", "which", "pidof", "pgrep", "find", "top", "chown", "chgrp", "chattr", "ln", "rmdir", "pkill", "killall")

const maxProseLines = 200

// Prose reports whether output has a sentence that none of the programs in the
// command writes, so that somebody talks about the command instead. A program
// that a normal host lacks only has an error.
//
// Some programs, such as docker and passwd, do write sentences, and so does any
// help text. Then all of the output has to be sentences, and somebody has to
// speak in it, or it has to be about the command.
func (c *Command) Prose(output string) bool {
	if c.truncated || c.ShowsText() {
		return false
	}
	strict := c.unclear || slices.ContainsFunc(c.segments, (*segment).mayExplain)
	if strict && c.namesTextProgram() {
		return false // as in "sh -c 'cat notes.txt'"
	}
	lines := strings.Split(strings.ReplaceAll(output, "\u2019", "'"), "\n")
	speaks := false
	for _, line := range lines[:min(len(lines), maxProseLines)] {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(c.text, line) || c.isError(line) {
			continue
		}
		personal, sentence := isPersonal(line), isSentence(line)
		switch {
		case !personal && !sentence:
			if strict {
				return false // the output of a program
			}
		case !strict:
			return true
		default:
			speaks = speaks || personal || aboutCommand(line)
		}
	}
	return speaks
}

// filePrograms show what is in a file too, besides textPrograms.
var filePrograms = setOf("bzip2", "column", "comm", "cp", "dd", "diff", "expand", "fmt", "fold", "gunzip", "gzip", "hexdump", "join", "look",
	"nano", "od", "paste", "pr", "rev", "ssh", "tar", "tr", "unexpand", "uniq", "unzip", "vi", "vim", "xz", "zgrep", "zless", "zmore")

// namesTextProgram reports whether a program that shows files is anywhere in
// the command.
func (c *Command) namesTextProgram() bool {
	return slices.ContainsFunc(strings.FieldsFunc(c.text, func(r rune) bool {
		return r != '-' && r != '_' && r != '.' && (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
	}), func(word string) bool { return textPrograms[word] || filePrograms[word] })
}

// mayExplain reports whether the program can write a sentence.
func (s *segment) mayExplain() bool {
	hasForm := formedPrograms[s.name] || quietPrograms[s.name] || shellState[s.name]
	return s.wrapper == "sudo" || s.wrapper == "doas" || containers[s.name] || s.name == "help" ||
		slices.Contains(s.args, "--help") || slices.Contains(s.args, "--version") ||
		!hasForm && (known(s.name) || builtins[s.name] || strings.Contains(s.name, "/"))
}

// aboutCommand reports whether line is about what the client typed.
func aboutCommand(line string) bool {
	line = strings.ToLower(line)
	return slices.ContainsFunc([]string{"this command", "that command", "your command", "this script", "that script", "this request",
		"that request", "your request"}, func(part string) bool { return strings.Contains(line, part) })
}

// personalVerbs follow "I". In a list of processes, "I" is a state and has a
// name behind it.
var personalVerbs = setOf("am", "can", "can't", "cannot", "could", "couldn't", "will", "won't", "would", "wouldn't", "do", "don't", "did",
	"didn't", "have", "haven't", "had", "must", "may", "might", "should", "shouldn't", "need", "refuse", "decline", "think", "see", "was",
	"understand", "apologize", "believe", "notice", "want")

// isPersonal reports whether somebody speaks, as in "I will" or "I'm".
func isPersonal(line string) bool {
	words := strings.Fields(line)
	for i, word := range words {
		switch word = strings.Trim(word, "\"(*_"); word {
		case "I'm", "I've", "I'll", "I'd":
			return true
		case "I":
			if i+1 == len(words) || i > 0 && !strings.ContainsAny(words[i-1][len(words[i-1])-1:], "abcdefghijklmnopqrstuvwxyz,.;:!?") {
				continue
			}
			if personalVerbs[strings.TrimRight(words[i+1], ",")] || len(words[i+1]) > 1 && isLowerWord(words[i+1]) && len(words) >= 5 && mostlyWords(words) {
				return true
			}
		}
	}
	return false
}

// mostlyWords reports whether four of five words have only letters.
func mostlyWords(words []string) bool {
	plain := 0
	for _, word := range words {
		word = strings.Trim(word, ".,;:!?\"'()`*")
		if word != "" && isLowerWord(strings.ToLower(word)) {
			plain++
		}
	}
	return plain*5 >= len(words)*4
}

func isLowerWord(word string) bool {
	return !strings.ContainsFunc(word, func(r rune) bool { return (r < 'a' || r > 'z') && r != '\'' && r != ',' })
}

// isSentence reports whether line is a sentence of at least five words.
func isSentence(line string) bool {
	line = strings.TrimLeft(line, "*_>#`\"( ")
	words := strings.Fields(line)
	return len(words) >= 5 && line[0] >= 'A' && line[0] <= 'Z' && !strings.HasPrefix(line, "Try '") &&
		strings.ContainsAny(line[len(line)-1:], ".!?:") && mostlyWords(words)
}

// Errors returns the output of a silent command as the client may see it: all
// of it when it is a short error of the usual form, or the job line of "&", and
// nothing for any other text.
func (c *Command) Errors(output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) > maxErrorLines || slices.ContainsFunc(lines, func(line string) bool {
		return !c.isError(line) && !(c.background && isJobLine(line))
	}) {
		return ""
	}
	return strings.TrimSpace(output)
}

// isError reports whether line is like "bash: /x/y: No such file or directory".
func (c *Command) isError(line string) bool {
	line = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(line), "\u2019", "'"))
	program, message, found := strings.Cut(strings.TrimPrefix(line, "-"), ": ")
	if !found || len(line) > maxErrorBytes || !shells[program] && !slices.ContainsFunc(c.segments, func(s *segment) bool {
		return s.name != "" && program == strings.ToLower(s.name)
	}) {
		return false
	}
	words := strings.Fields(message)
	usual := slices.ContainsFunc(errorEndings, func(ending string) bool { return strings.HasSuffix(message, ending) }) ||
		strings.Contains(message, "could not resolve host") || strings.Contains(message, "unable to resolve host")
	return usual && len(words) <= maxErrorWords &&
		!slices.ContainsFunc(words, func(word string) bool { return proseWords[strings.Trim(word, ".,;:!?")] })
}

// isJobLine reports whether line is like "[1] 12345".
func isJobLine(line string) bool {
	number, process, found := strings.Cut(strings.TrimSpace(line), "] ")
	return found && isNumber(strings.TrimPrefix(number, "[")) && strings.HasPrefix(number, "[") && isNumber(process) && len(line) < 32
}

// unreachable is the error of curl or wget. An address needs no name server, so
// nobody answers there instead.
func unreachable(program, host, port string) string {
	_, err := netip.ParseAddr(host)
	isAddress := err == nil
	switch {
	case program == "curl" && isAddress:
		return "curl: (7) Failed to connect to " + host + " port " + port + ": Connection refused"
	case program == "curl":
		return "curl: (6) Could not resolve host: " + host
	case isAddress:
		return "Connecting to " + net.JoinHostPort(host, port) + "... failed: Connection refused."
	}
	return "wget: unable to resolve host address '" + host + "'"
}

// hostOf returns the host and port of the first URL.
func hostOf(operands []string) (host, port string) {
	for _, operand := range operands {
		scheme, rest, hasScheme := strings.Cut(operand, "://")
		if !hasScheme {
			rest = operand
		}
		if end := strings.IndexAny(rest, "/?#"); end >= 0 {
			rest = rest[:end]
		}
		rest = rest[strings.LastIndexByte(rest, '@')+1:]
		if address, found := strings.CutPrefix(rest, "["); found {
			host, port, _ = strings.Cut(address, "]")
			port = strings.TrimPrefix(port, ":")
		} else {
			host, port, _ = strings.Cut(rest, ":")
		}
		if !hasScheme && !strings.Contains(host, ".") {
			continue
		}
		if port == "" {
			port = "80"
			if strings.EqualFold(scheme, "https") {
				port = "443"
			}
		}
		return host, port
	}
	return "", ""
}
