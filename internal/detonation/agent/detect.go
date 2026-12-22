//go:build linux

package agent

import (
	"bytes"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
)

var interpreterDirs = []string{"/bin", "/usr/bin", "/usr/local/bin"}

// interpreters lists the programs that can run each kind of script, best first.
var interpreters = map[string][]string{
	agentreport.MethodShell:  {"bash", "sh"},
	agentreport.MethodPython: {"python3", "python"},
	agentreport.MethodPerl:   {"perl"},
}

// commandFor decides how to run a sample from its first bytes. It returns no
// command when the sandbox cannot run it.
func commandFor(sample string, head []byte) (args []string, method string) {
	if bytes.HasPrefix(head, []byte("\x7fELF")) {
		return []string{sample}, agentreport.MethodELF
	}
	method = scriptMethod(head)
	for _, name := range interpreters[method] {
		for _, dir := range interpreterDirs {
			program := filepath.Join(dir, name)
			if info, err := os.Stat(program); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
				return []string{program, sample}, method
			}
		}
	}
	return nil, method
}

// scriptMethod returns "" for content that is not a known kind of script. Text
// without an interpreter line counts as shell, the way a shell would run it.
func scriptMethod(head []byte) string {
	line, isScript := bytes.CutPrefix(head, []byte("#!"))
	if !isScript {
		if looksLikeShell(head) {
			return agentreport.MethodShell
		}
		return ""
	}
	line, _, _ = bytes.Cut(line, []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) > 0 && path.Base(fields[0]) == "env" {
		fields = fields[1:]
		for len(fields) > 0 && (strings.HasPrefix(fields[0], "-") || strings.Contains(fields[0], "=")) {
			fields = fields[1:]
		}
	}
	if len(fields) == 0 {
		return ""
	}
	switch name := path.Base(fields[0]); {
	case name == "sh" || name == "bash" || name == "dash" || name == "ash" || name == "ksh" || name == "zsh" || name == "busybox":
		return agentreport.MethodShell
	case strings.HasPrefix(name, "python"):
		return agentreport.MethodPython
	case strings.HasPrefix(name, "perl"):
		return agentreport.MethodPerl
	default:
		return ""
	}
}

func looksLikeShell(head []byte) bool {
	text := bytes.TrimSpace(head)
	if len(text) == 0 || bytes.IndexByte([]byte("<{[%"), text[0]) >= 0 {
		return false // markup, JSON or PDF
	}
	return !bytes.ContainsFunc(text, func(r rune) bool {
		return r < ' ' && r != '\n' && r != '\r' && r != '\t'
	})
}
