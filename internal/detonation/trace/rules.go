package trace

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Severities of alerts.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// severities is in ascending order.
var severities = []string{SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}

func moreSevere(a, b string) string {
	if slices.Index(severities, b) > slices.Index(severities, a) {
		return b
	}
	return a
}

// IDs of the rules.
const (
	RuleExecFromTmp         = "exec_from_tmp"
	RuleDownloaderExec      = "downloader_exec"
	RuleInterpreterExec     = "interpreter_exec"
	RuleBase64DecodeExec    = "base64_decode_exec"
	RuleMemfdExec           = "memfd_exec"
	RuleSensitiveFileAccess = "sensitive_file_access"
	RulePersistenceAttempt  = "persistence_attempt"
	RulePtraceUse           = "ptrace_use"
	RuleModuleLoadAttempt   = "module_load_attempt"
	RuleWXMapping           = "wx_mapping"
	RuleOutboundConnect     = "outbound_connect_attempt"
	RuleDNSQuery            = "dns_query"
	RuleListenerOpen        = "listener_open"
	RuleMassFileChange      = "mass_file_change"
)

type rule struct {
	ID    string
	Title string
	// match returns the severity of an event, or "" when it does not match. It
	// is nil for the rule that needs all events at once.
	match func(a *analyzer, e *Event) string
}

// Attempts count as well: in a sandbox without a network, for example, nearly
// every connection fails.
var rules = []rule{
	{RuleExecFromTmp, "Program executed from a temporary directory", matchExecFromTmp},
	{RuleDownloaderExec, "Download or network tool executed", matchDownloader},
	{RuleInterpreterExec, "Interpreter executed with inline code", matchInterpreter},
	{RuleBase64DecodeExec, "Base64-decoded content executed", matchBase64},
	{RuleMemfdExec, "Program executed from memory", matchMemfd},
	{RuleSensitiveFileAccess, "Credentials or other sensitive files accessed", matchSensitiveFile},
	{RulePersistenceAttempt, "Write to a location that starts programs", matchPersistence},
	{RulePtraceUse, "Process tracing used", matchPtrace},
	{RuleModuleLoadAttempt, "Attempt to load a kernel module", matchModuleLoad},
	{RuleWXMapping, "Memory made writable and executable", matchWXMapping},
	{RuleOutboundConnect, "Attempt to reach a remote address", matchOutbound},
	{RuleDNSQuery, "Name looked up in the DNS", matchDNSQuery},
	{RuleListenerOpen, "Port opened for incoming connections", matchListener},
	{RuleMassFileChange, "Many files changed in a short time", nil},
}

func when(matches bool, severity string) string {
	if matches {
		return severity
	}
	return ""
}

// --- Programs ----------------------------------------------------------------

var (
	multiCallPrograms = []string{"busybox", "toybox"}
	shells            = []string{"sh", "bash", "dash", "ash", "zsh", "ksh"}
	downloaders       = []string{"wget", "curl", "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "socat", "tftp", "ftp"}

	urlPattern = regexp.MustCompile(`(?i)\b(?:https?|ftps?|tftp)://`)
)

// inlineCode has, for each interpreter, the options that take code and those
// that take any other value.
var inlineCode = map[string]struct{ code, value string }{
	"sh":     {"c", "oO"},
	"python": {"c", "WX"},
	"perl":   {"eE", "ImM"},
	"php":    {"r", "dcz"},
}

// program returns the name of what is executed, and its arguments. One binary
// can contain many commands and then goes by its first argument.
func (e *Event) program() (string, []string) {
	name, args := path.Base(e.Path), e.Argv
	called := ""
	if len(args) > 0 {
		called, args = strings.TrimPrefix(path.Base(args[0]), "-"), args[1:]
	}
	if !slices.Contains(multiCallPrograms, name) && e.Path != "/proc/self/exe" {
		return name, args
	}
	if called != "" && !slices.Contains(multiCallPrograms, called) {
		return called, args
	}
	if len(args) > 0 {
		return path.Base(args[0]), args[1:]
	}
	return name, nil
}

// interpreter returns the key in inlineCode, without the version in the name.
func interpreter(name string) string {
	if slices.Contains(shells, name) {
		return "sh"
	}
	for _, known := range []string{"python", "perl", "php"} {
		if rest, ok := strings.CutPrefix(name, known); ok && strings.Trim(rest, "0123456789.") == "" {
			return known
		}
	}
	return ""
}

// hasInlineCode reads the options before the first operand.
func hasInlineCode(kind string, args []string) bool {
	options := inlineCode[kind]
	for i := 0; i < len(args); i++ {
		letters, isOption := strings.CutPrefix(args[i], "-")
		if !isOption || letters == "" || letters == "-" {
			return false
		}
		if strings.HasPrefix(letters, "-") {
			continue
		}
		for at, letter := range letters {
			if strings.ContainsRune(options.code, letter) {
				return true
			}
			if strings.ContainsRune(options.value, letter) {
				if at == len(letters)-1 {
					i++ // the value is the next argument
				}
				break
			}
		}
	}
	return false
}

func hasOption(args []string, letter, long string) bool {
	return slices.ContainsFunc(args, func(arg string) bool {
		return arg == long || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, letter))
	})
}

// decodesBase64 recognizes "base64 -d" and "openssl base64 -d".
func (e *Event) decodesBase64() bool {
	switch name, args := e.program(); name {
	case "base64":
		return hasOption(args, "d", "--decode") || slices.Contains(args, "-D")
	case "openssl":
		return slices.Contains(args, "-d") && (slices.Contains(args, "base64") || slices.Contains(args, "-base64") || slices.Contains(args, "-a"))
	default:
		return false
	}
}

// readsScriptFromInput recognizes a shell without a script, as in "... | sh".
func (e *Event) readsScriptFromInput() bool {
	name, args := e.program()
	return slices.Contains(shells, name) && !hasInlineCode("sh", args) &&
		!slices.ContainsFunc(args, func(arg string) bool { return !strings.HasPrefix(arg, "-") })
}

func isBelow(name string, dirs ...string) bool {
	return slices.ContainsFunc(dirs, func(dir string) bool { return strings.HasPrefix(name, dir+"/") })
}

func matchExecFromTmp(_ *analyzer, e *Event) string {
	return when(e.Class == ClassProcessExec && isBelow(e.Path, "/tmp", "/var/tmp", "/dev/shm"), SeverityHigh)
}

func matchDownloader(_ *analyzer, e *Event) string {
	if e.Class != ClassProcessExec {
		return ""
	}
	name, args := e.program()
	if !slices.Contains(downloaders, name) {
		return ""
	}
	if slices.ContainsFunc(args, urlPattern.MatchString) {
		return SeverityHigh
	}
	return SeverityMedium
}

func matchInterpreter(_ *analyzer, e *Event) string {
	if e.Class != ClassProcessExec {
		return ""
	}
	name, args := e.program()
	kind := interpreter(name)
	return when(kind != "" && hasInlineCode(kind, args), SeverityLow)
}

// decodeAndRun finds code that decodes and executes in one line: a pipeline into
// an interpreter, a command substitution, or a function of a script language.
var decodeAndRun = regexp.MustCompile(`(?i)` +
	`\bbase64\b[^|;&\n]*\s-(?:-decode|[a-z]*d[a-z]*)\b[^;&\n]*\|\s*(?:(?:env|exec|sudo|busybox)\s+)?(?:[^\s|;&]*/)?(?:(?:ba|da|a|z|k)?sh|python[0-9.]*|perl|php)\b` +
	`|\b(?:eval|(?:ba|da|a|z|k)?sh\s+-[a-z]*c)\s+["']?(?:\$\(|\x60)[^\n]*\bbase64\b[^\n]*\s-(?:-decode|[a-z]*d[a-z]*)\b` +
	`|\b(?:ba|z|k)?sh\s+<\([^\n]*\bbase64\b[^\n]*\s-(?:-decode|[a-z]*d[a-z]*)\b` +
	`|\b(?:exec|eval|system|popen)\b[^\n]*(?:b64decode|decode_base64|base64_decode)\b`)

func matchBase64(a *analyzer, e *Event) string {
	if e.Class != ClassProcessExec {
		return ""
	}
	if decodeAndRun.MatchString(strings.Join(e.Argv, " ")) || a.decoded[e.Path] {
		return SeverityHigh
	}
	name, args := e.program()
	if interpreter(name) != "" && slices.ContainsFunc(args, func(arg string) bool { return a.decoded[e.absolute(arg)] }) {
		return SeverityHigh
	}
	// The parts of a pipeline start at the same time, in any order, and have the
	// same parent.
	if !e.decodesBase64() && !e.readsScriptFromInput() {
		return ""
	}
	decoder, decodes := a.decoders[e.PPID]
	shell, runs := a.shells[e.PPID]
	return when(decodes && runs && decoder.Sub(shell).Abs() <= maxPipelineGap, SeverityHigh)
}

var openFilePath = regexp.MustCompile(`^(?:/proc/(?:self|thread-self|[0-9]+)/fd|/dev/fd)/[0-9]+$`)

func matchMemfd(a *analyzer, e *Event) string {
	return when(e.Class == ClassProcessExec &&
		(strings.Contains(e.Path, "memfd:") || (a.memfd && openFilePath.MatchString(e.Path))), SeverityCritical)
}

// --- Files -------------------------------------------------------------------

var (
	sensitivePath = regexp.MustCompile(`^/etc/(?:g?shadow-?|sudoers|crontab|cron\.[a-z]+|crontabs)(?:/|$)|^/etc/sudoers\.d(?:/|$)` +
		`|^/var/spool/cron(?:/|$)` +
		`|^/etc/ssh/ssh_host_[^/]*_key$|/\.ssh(?:/|$)` +
		`|/\.aws/(?:credentials|config)$|/\.config/gcloud(?:/|$)|/\.azure(?:/|$)|/\.kube/config$|/\.docker/config\.json$` +
		`|^(?:/var)?/run/secrets(?:/|$)|^/etc/kubernetes(?:/|$)`)
	// accountFile is read by many harmless programs.
	accountFile = regexp.MustCompile(`^/etc/(?:passwd|group)-?$`)

	persistencePath = regexp.MustCompile(`^/etc/(?:crontab|cron\.[a-z]+|crontabs|systemd|init\.d|rc[0-9S]?\.d|rc\.local|rc\.common|inittab|profile|profile\.d|local\.d|ld\.so\.preload|bash\.bashrc|xdg/autostart)(?:/|$)` +
		`|^/var/spool/cron(?:/|$)|^(?:/usr)?/lib/systemd(?:/|$)` +
		`|/\.config/(?:systemd|autostart)(?:/|$)` +
		`|/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zprofile|zshenv)$` +
		`|/\.ssh/(?:authorized_keys2?|rc)$`)
)

// changedPaths returns the files that an event changes, puts in place or
// removes.
func (e *Event) changedPaths() []string {
	switch e.Class {
	case ClassFileUnlink:
		return []string{e.Path}
	case ClassFileRename:
		return []string{e.From, e.To}
	}
	if name := e.written(); name != "" {
		return []string{name}
	}
	return nil
}

func matchSensitiveFile(_ *analyzer, e *Event) string {
	changed := e.changedPaths()
	used := changed
	if e.Class == ClassFileOpen || e.Class == ClassFileRead {
		used = []string{e.Path}
	}
	return when(slices.ContainsFunc(used, sensitivePath.MatchString) ||
		slices.ContainsFunc(changed, accountFile.MatchString), SeverityHigh)
}

func matchPersistence(_ *analyzer, e *Event) string {
	name := e.written()
	if e.Class == ClassFileRename {
		name = e.To
	}
	return when(persistencePath.MatchString(name), SeverityHigh)
}

// --- Processes and memory ----------------------------------------------------

func matchPtrace(_ *analyzer, e *Event) string {
	if e.Class != ClassPtrace {
		return ""
	}
	if containsAny(strings.ToUpper(e.Request), "ATTACH", "SEIZE", "POKE") {
		return SeverityHigh
	}
	return SeverityMedium
}

func matchModuleLoad(_ *analyzer, e *Event) string {
	return when(e.Class == ClassModuleLoad, SeverityHigh)
}

func matchWXMapping(_ *analyzer, e *Event) string {
	return when((e.Class == ClassMemMapExec || e.Class == ClassMemProtect) && e.writableAndExecutable(), SeverityHigh)
}

// --- Network -----------------------------------------------------------------

func matchOutbound(_ *analyzer, e *Event) string {
	if e.Class != ClassNetConnect && e.Class != ClassNetSendto {
		return ""
	}
	address := e.remote()
	return when(address.IsValid() && !address.IsLoopback() && !address.IsUnspecified() && e.Port != 0, SeverityMedium)
}

func matchDNSQuery(_ *analyzer, e *Event) string {
	return when(e.Class == ClassDNSQuery, SeverityLow)
}

func matchListener(_ *analyzer, e *Event) string {
	switch e.Class {
	case ClassNetListen:
		return when(e.maybeInternet(), SeverityMedium)
	case ClassNetBind:
		// Port 0 is what a client asks for.
		return when(e.Port != 0 && e.maybeInternet() && (e.Family != "" || e.remote().IsValid()), SeverityMedium)
	default:
		return ""
	}
}
