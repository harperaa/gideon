package SSH

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/gliderlabs/ssh"
)

// transferCommand matches the commands that clients such as scp, sftp, rsync,
// git and svn run on the server to talk a protocol of their own, also behind a
// path or another command.
var transferCommand = regexp.MustCompile(`(?s)\bscp\s(?:.*\s)?-[a-zA-Z]*[tf]\b` +
	`|\brsync\b.*\s--(?:server|daemon)\b` +
	`|\bsftp\b` +
	`|\bgit[ -](?:upload-pack|receive-pack|upload-archive|lfs-authenticate|lfs-transfer)\b` +
	`|\bsvnserve\b|\bcvs\s+server\b`)

// writeCommandPrompt shows prompt bait to a client that ran a single command,
// whatever answered it. It goes to the error stream, where servers and programs
// put their notices, so that whoever parses the output of the command gets
// nothing else. It is never part of output, which others store. Commands that
// carry a protocol and binary output get no line at all.
func writeCommandPrompt(sess ssh.Session, prompt, output string) {
	if prompt == "" || transferCommand.MatchString(sess.RawCommand()) ||
		!utf8.ValidString(output) || strings.Contains(output, "\x00") {
		return
	}
	end := "\n"
	if _, _, terminal := sess.Pty(); terminal {
		end = "\r\n"
	}
	sess.Stderr().Write([]byte(prompt + end))
}
