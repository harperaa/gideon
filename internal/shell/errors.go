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
func Denied(c *Command, user string) string {
	s := c.external()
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
