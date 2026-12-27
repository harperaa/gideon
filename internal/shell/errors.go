package shell

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// builtins are part of the shell and need no program.
var builtins = setOf("echo", "printf", "pwd", "true", "false", ":", "test", "[", "type", "command", "history", "jobs", "kill",
	"builtin", "exec", "source", ".", "eval")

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

// Unavailable is the answer while the model cannot be asked. lasting is false
// for the error of a host with too many processes. That one goes away again, so
// it contradicts neither what came before nor what comes later.
func Unavailable(c *Command) (output string, lasting bool) {
	first := c.external()
	if first == nil {
		return "", true // the shell does these itself, without output
	}
	isKnown := func(s *segment) bool { return known(s.name) || strings.Contains(s.name, "/") }
	if !slices.ContainsFunc(c.segments, isKnown) {
		return notFound(first), true
	}
	return "bash: fork: Resource temporarily unavailable", false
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
	"cp":    "%s: cannot stat '%s': Permission denied",
	"mv":    "%s: cannot stat '%s': Permission denied",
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

// Denied is the answer in place of one that the model refused to give. Whatever
// happened before, a file or program can turn out to be off limits, while "no
// such file" could contradict an earlier listing.
func Denied(c *Command) string {
	s := c.external()
	switch {
	case s == nil:
		return ""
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
