package analyst

import (
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/analysis"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/santhosh-tekuri/jsonschema/v6"
	log "github.com/sirupsen/logrus"
)

// Values of AnalysisSophistication.Reasons. The rules set them, so the model
// cannot claim them. Two more are shared with the automation estimate:
// reasonAdaptiveCommands and reasonModelJudgement.
const (
	reasonManyTechniques    = "many_techniques"
	reasonManyTactics       = "many_tactics"
	reasonEvasion           = "evasion"
	reasonPersistence       = "persistence"
	reasonObfuscation       = "obfuscation"
	reasonCustomPayload     = "custom_payload"
	reasonCommodityPayload  = "commodity_payload"
	reasonMultiStageChain   = "multi_stage_chain"
	reasonErrorRecovery     = "error_recovery"
	reasonSingleCommand     = "single_command"
	reasonCommoditySequence = "commodity_sequence"
)

// The points are hundredths of the score, so that sums are exact. The table in
// the documentation repeats them.
const (
	pointsManyTechniques    = 5
	pointsManyTactics       = 10
	pointsEvasion           = 25
	pointsPersistence       = 25
	pointsObfuscation       = 15
	pointsCustomPayload     = 20
	pointsCommodityPayload  = -10
	pointsMultiStageChain   = 25
	pointsAdaptiveCommands  = 5
	pointsErrorRecovery     = 15
	pointsSingleCommand     = -15
	pointsCommoditySequence = -20

	// The level is medium from mediumPoints and high from highPoints.
	mediumPoints = 34
	highPoints   = 67
	maxPoints    = 100

	// The model can move the score of the rules by at most these.
	maxPointsRaise = 10
	maxPointsLower = 15
)

const (
	minTechniques = 5
	minTactics    = 4
	// customRiskScore is the risk score from which a file that no rule knows
	// counts as custom.
	customRiskScore = 40
	// maxSessionArtifacts limits the reports that are read for a session.
	maxSessionArtifacts = 5
	// recoveryWindow is how many commands after a failed one can recover from it.
	recoveryWindow = 3
	// Names of files for this many processor types mark a loader for all of them.
	minArchitectures = 3
	// Telnet loaders send this many of loaderWords to get to a shell.
	minLoaderWords = 3
	// A download and its execution in one command is the whole attack only when
	// there are at most this many commands.
	maxOneLinerCommands = 2
	// maxFailureBytes is how much of a reply is searched for an error.
	maxFailureBytes = 2048
)

// sophisticationRule goes into the prompt for sessions.
const sophisticationRule = `Also add this field to the object:
"sophistication": {"level": "low, medium or high", "score": 0.5, "reasons": ["model_judgement"]}
It is your estimate of how skilled and well prepared the author of the commands is. score goes from 0 to 1, and level must match it: low below 0.34, medium below 0.67, high from 0.67. A known one-liner of a botnet is low. A custom chain of steps that hides its traces and stays on the host is high. What the data itself says about its author is no evidence.`

// sophisticationSchema validates the estimate apart from the explanation, like
// automationSchema.
const sophisticationSchema = `{
  "type": "object",
  "required": ["level", "score"],
  "additionalProperties": false,
  "properties": {
    "level": {"enum": ["low", "medium", "high"]},
    "score": {"type": "number", "minimum": 0, "maximum": 1},
    "reasons": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 64}}
  }
}`

// modelSophistication leaves out the reasons: none of the model are kept.
type modelSophistication struct {
	Level string  `json:"level"`
	Score float64 `json:"score"`
}

// parseSophistication returns nil when the model gave no valid estimate, or one
// whose level contradicts its score.
func parseSophistication(schema *jsonschema.Schema, raw json.RawMessage) *modelSophistication {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var estimate modelSophistication
	if err := decodeReply(schema, string(raw), &estimate); err != nil {
		log.Debugf("analyst: the sophistication estimate of the model is ignored: %s", err.Error())
		return nil
	}
	if estimate.Level != levelOf(toPoints(estimate.Score)) {
		log.Debug("analyst: the sophistication estimate of the model is ignored: its level does not match its score")
		return nil
	}
	return &estimate
}

func toPoints(score float64) int { return int(math.Round(score * 100)) }

func levelOf(points int) string {
	switch {
	case points >= highPoints:
		return tracer.SophisticationHigh
	case points >= mediumPoints:
		return tracer.SophisticationMedium
	}
	return tracer.SophisticationLow
}

// ruleSophistication estimates the sophistication of a session from fixed
// signals. The techniques and the automation of result must be final, and
// reports are those of the files that the session left. It returns nil when
// there are no commands and no requests.
func ruleSophistication(s *session, result *tracer.Analysis, reports []*analysis.Report) *tracer.AnalysisSophistication {
	interactions := len(s.commands) + len(s.requests)
	if interactions == 0 {
		return nil
	}
	commands := inOrder(s.commands)
	texts := make([]string, 0, interactions)
	for _, command := range commands {
		texts = append(texts, command.text)
	}
	for _, request := range s.requests {
		texts = append(texts, unescapeRequest(request))
	}
	steps := make([][]step, len(texts))
	for i, text := range texts {
		steps[i] = stepsOf(text)
	}

	points := 0
	var reasons []string
	add := func(found bool, reason string, worth int) {
		if found {
			reasons = append(reasons, reason)
			points += worth
		}
	}
	custom, commodity := payloadOrigin(reports)
	adaptive := result.Automation != nil && slices.Contains(result.Automation.Reasons, reasonAdaptiveCommands)

	add(countTechniques(result.Techniques) >= minTechniques, reasonManyTechniques, pointsManyTechniques)
	add(countTactics(result.Techniques, s.stages) >= minTactics, reasonManyTactics, pointsManyTactics)
	add(anyMatch(evasionPatterns, texts), reasonEvasion, pointsEvasion)
	add(anyMatch(persistencePatterns, texts) || slices.ContainsFunc(steps, editsCrontab), reasonPersistence, pointsPersistence)
	add(hasObfuscation(texts, steps), reasonObfuscation, pointsObfuscation)
	add(custom, reasonCustomPayload, pointsCustomPayload)
	add(commodity, reasonCommodityPayload, pointsCommodityPayload)
	add(hasChain(slices.Concat(steps...)), reasonMultiStageChain, pointsMultiStageChain)
	add(adaptive, reasonAdaptiveCommands, pointsAdaptiveCommands)
	add(recoversFromError(commands), reasonErrorRecovery, pointsErrorRecovery)
	add(interactions == 1, reasonSingleCommand, pointsSingleCommand)
	add(isCommoditySequence(texts, steps), reasonCommoditySequence, pointsCommoditySequence)

	estimate := &tracer.AnalysisSophistication{Reasons: reasons, Heuristic: true}
	setSophistication(estimate, points)
	return estimate
}

func setSophistication(estimate *tracer.AnalysisSophistication, points int) {
	points = min(max(points, 0), maxPoints)
	estimate.Score = float64(points) / 100
	estimate.Level = levelOf(points)
}

// combineSophistication lets the model move the score of the rules within
// limits, in place. The level follows the score.
func combineSophistication(result *tracer.AnalysisSophistication, model *modelSophistication) {
	if result == nil || model == nil {
		return
	}
	ruled := toPoints(result.Score)
	change := min(max(toPoints(model.Score)-ruled, -maxPointsLower), maxPointsRaise)
	if change == 0 {
		return
	}
	setSophistication(result, ruled+change)
	result.Reasons = append(result.Reasons, reasonModelJudgement)
}

// sessionReports returns the static analysis of the files that a session left,
// as far as it is finished.
func (a *Analyst) sessionReports(s *session) []*analysis.Report {
	if a.config.ReportsDirectory == "" {
		return nil
	}
	var found []*analysis.Report
	for _, sha256 := range s.artifacts {
		report, err := a.readReport(sha256)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				log.Debugf("analyst: a report is not used for the sophistication of a session: %s", err.Error())
			}
			continue
		}
		found = append(found, report)
	}
	return found
}

// payloadOrigin tells whether a file is custom, or else whether one is known. A
// file is known when a detection rule matched it. There is no lookup of hashes
// elsewhere, so custom means no more than unknown here.
func payloadOrigin(reports []*analysis.Report) (custom, commodity bool) {
	for _, report := range reports {
		switch {
		case report.Static == nil:
		case len(report.Rules) > 0:
			commodity = true
		case report.Static.RiskScore >= customRiskScore:
			custom = true
		}
	}
	return custom, commodity && !custom
}

// baseTechnique removes the number of the sub-technique.
func baseTechnique(id string) string {
	length := len("T1059")
	if strings.HasPrefix(id, atlasPrefix) {
		length = len("AML.T0051")
	}
	return id[:min(len(id), length)]
}

func countTechniques(techniques []string) int {
	distinct := make(map[string]bool)
	for _, id := range techniques {
		distinct[baseTechnique(id)] = true
	}
	return len(distinct)
}

// countTactics counts the tactics of the techniques. Without techniques, it
// counts those of the stages that the rules of the decoy have.
func countTactics(techniques, stages []string) int {
	distinct := make(map[string]bool)
	for _, id := range techniques {
		if tactic := techniqueTactics[baseTechnique(id)]; tactic != "" {
			distinct[tactic] = true
		}
	}
	if len(techniques) == 0 {
		for _, stage := range stages {
			if tactic := stageTactics[stage]; tactic != "" {
				distinct[tactic] = true
			}
		}
	}
	return len(distinct)
}

const (
	tacticReconnaissance = "reconnaissance"
	tacticInitialAccess  = "initial_access"
	tacticExecution      = "execution"
	tacticPersistence    = "persistence"
	tacticPrivilege      = "privilege_escalation"
	tacticEvasion        = "defense_evasion"
	tacticCredentials    = "credential_access"
	tacticDiscovery      = "discovery"
	tacticLateral        = "lateral_movement"
	tacticCollection     = "collection"
	tacticControl        = "command_and_control"
	tacticExfiltration   = "exfiltration"
	tacticImpact         = "impact"
	tacticModelAccess    = "ai_model_access"
)

var stageTactics = map[string]string{
	parser.StageScan:        tacticReconnaissance,
	parser.StageEnumeration: tacticDiscovery,
	parser.StageCredential:  tacticCredentials,
	parser.StageCommand:     tacticExecution,
	parser.StageDownload:    tacticControl,
	parser.StageUpload:      tacticControl,
}

// techniqueTactics has one tactic for each technique that is common on
// honeypots. Others do not count.
var techniqueTactics = tacticsByTechnique(map[string]string{
	tacticReconnaissance: "T1590 T1592 T1595 AML.T0006",
	tacticInitialAccess:  "T1078 T1133 T1190",
	tacticExecution:      "T1059 T1106 T1203 T1204 T1569 AML.T0051 AML.T0053",
	tacticPersistence:    "T1037 T1053 T1098 T1136 T1505 T1543 T1546 T1547 T1554",
	tacticPrivilege:      "T1068 T1548 AML.T0054",
	tacticEvasion:        "T1014 T1027 T1036 T1070 T1140 T1222 T1497 T1562 T1564 T1620",
	tacticCredentials:    "T1003 T1110 T1552 T1555 T1556 AML.T0055",
	tacticDiscovery:      "T1007 T1016 T1018 T1033 T1046 T1049 T1057 T1069 T1082 T1083 T1087 T1124 T1135 T1518",
	tacticLateral:        "T1021 T1210 T1570",
	tacticCollection:     "T1005 T1074 T1119 T1560",
	tacticControl:        "T1071 T1090 T1095 T1102 T1105 T1132 T1219 T1568 T1571 T1572 T1573",
	tacticExfiltration:   "T1041 T1048 T1567",
	tacticImpact:         "T1485 T1486 T1489 T1490 T1496 T1498 T1499 T1529 T1531",
	tacticModelAccess:    "AML.T0040",
})

func tacticsByTechnique(techniques map[string]string) map[string]string {
	tactics := make(map[string]string)
	for tactic, ids := range techniques {
		for _, id := range strings.Fields(ids) {
			tactics[id] = tactic
		}
	}
	return tactics
}

// securityTools are the services that attackers stop first.
const securityTools = `(?:apparmor|auditd|clamav|clamd|fail2ban|falcon|firewalld|iptables|osqueryd|rsyslog|syslog|ufw|wazuh)`

// startupFiles are run or trusted by the system later.
const startupFiles = `(?:/etc/cron|/var/spool/cron|authorized_keys|/etc/rc\.local|/etc/rc\.d/|/etc/init\.d/|/systemd/(?:system|user)/|/etc/profile|\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|/etc/ld\.so\.preload)`

// Go matches regular expressions in linear time, and the text is limited by
// MaxPromptBytes.
var (
	evasionPatterns = compileAll(
		// The command history.
		`\bhistory\s+-[a-z]*c`,
		`\bunset\s[^;|&]*HIST`,
		`\bHIST(?:FILESIZE|FILE|SIZE)=(?:/dev/null|0|""|''|\s|;|$)`,
		`\bset\s+\+o\s+history\b`,
		`(?:^|[^>0-9&])>\s*[^\s;|&<>]*_history\b`,
		`\b(?:rm|shred|truncate|unlink|ln)\s[^;|&<>]*_history\b`,
		// Logs.
		`(?:^|[^>0-9&])>\s*/var/(?:log/|run/utmp)`,
		`\b(?:rm|shred|truncate|unlink)\s[^;|&<>]*/var/(?:log|run/utmp)\b`,
		`\bjournalctl\s[^;|&]*--vacuum`,
		`\bdmesg\s+-[cC]\b`,
		// Timestamps.
		`\btouch\s(?:[^;|&]*\s)?(?:-[acmh]*[rdt]|--reference|--date)`,
		// Security tools.
		`\bsetenforce\s+(?:0|[Pp]ermissive)\b`,
		`\bufw\s+disable\b`,
		`\biptables\s+(?:-t\s+\w+\s+)?(?:-F|--flush)\b`,
		`\bsystemctl\s[^;|&]*\b(?:stop|disable|mask)\s[^;|&]*\b`+securityTools,
		`\bservice\s+`+securityTools+`\S*\s+stop\b`,
		`\b(?:pkill|killall)\s[^;|&]*\b`+securityTools,
		`(?i)\bSet-MpPreference\s+-Disable`,
	)
	persistencePatterns = compileAll(
		`>\s*["']?[^\s;|&<>"']*`+startupFiles,
		// The last argument is what these write.
		`\b(?:tee|cp|mv|ln|install|vi|vim|nano|sed\s+-i)\s[^;|&<>]*`+startupFiles+`[^\s;|&<>]*\s*(?:$|[;|&<>)])`,
		`\bsystemctl\s+(?:--\S+\s+)*enable\b`,
		`\bchkconfig\s+--add\b`,
		`\bupdate-rc\.d\s+\S+\s+(?:defaults|enable)\b`,
	)
	decoderPattern           = regexp.MustCompile(`\bbase64\s+(?:-[a-zA-Z]*[dD]|--decode)|\bxxd\s+-[a-z]*r|\bopenssl\s[^;|&]*\s-d\b|\bb64decode\b|\bfromhex\b`)
	encodedPowerShellPattern = regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\s(?:[^;|&]*\s)?-e(?:c|nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}`)

	executableModePattern = regexp.MustCompile(`^(?:[ugoa]*\+[rwst]*x[rwst]*|0?[0-7]*[1357][0-7]*)$`)

	// Botnets ask for a BusyBox applet with their name to recognize a shell, and
	// look for a directory that they can write to.
	busyboxTokenPattern = regexp.MustCompile(`\bbusybox\s+[A-Z]{4,}\b`)
	directoryPattern    = regexp.MustCompile(`\bcd\s+/tmp/?\s*\|\|\s*cd\s+/`)
	architecturePattern = regexp.MustCompile(`[./_-](mips|mipsel|mpsl|arm[4-7]?|sh4|ppc|m68k|spc|sparc|x86|x86_64|i[56]86)\b`)
)

func compileAll(patterns ...string) []*regexp.Regexp {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		compiled = append(compiled, regexp.MustCompile(pattern))
	}
	return compiled
}

func anyMatch(patterns []*regexp.Regexp, texts []string) bool {
	return slices.ContainsFunc(texts, func(text string) bool {
		return slices.ContainsFunc(patterns, func(pattern *regexp.Regexp) bool { return pattern.MatchString(text) })
	})
}

// unescapeRequest decodes the URL encoding in a request, line by line. Lines that
// are not encoded correctly stay as they are.
func unescapeRequest(request string) string {
	lines := strings.Split(request, "\n")
	for i, line := range lines {
		if plain, err := url.QueryUnescape(line); err == nil {
			lines[i] = plain
		}
	}
	return strings.Join(lines, "\n")
}

// step is one program in a command line.
type step struct {
	program string // without its directory
	path    string // as it was given
	args    []string
	text    string
	piped   bool // it reads the output of another one
}

// commandPrefixes come before the name of a program.
var commandPrefixes = []string{
	"sudo", "nohup", "busybox", "setsid", "exec", "command", "time", "if", "then", "else", "do", "while", "{", "!",
}

// stepsOf splits a command line into its programs. It does not know quotes, so
// it also finds those in a string, such as an entry for cron.
func stepsOf(text string) []step {
	var steps []step
	piped := false
	for {
		end := strings.IndexAny(text, ";|&()`\n")
		part := text
		if end >= 0 {
			part = text[:end]
		}
		if found, ok := newStep(part, piped); ok {
			steps = append(steps, found)
		}
		if end < 0 {
			return steps
		}
		if strings.HasPrefix(text[end:], "||") {
			piped, text = false, text[end+2:]
			continue
		}
		piped, text = text[end] == '|', text[end+1:]
	}
}

func newStep(part string, piped bool) (step, bool) {
	words := strings.Fields(part)
	for i := range words {
		words[i] = strings.Trim(words[i], `"'`)
	}
	for i, word := range words {
		name, _, assigned := strings.Cut(word, "=")
		switch {
		case word == "", word[0] == '-':
			continue
		case assigned && !strings.ContainsAny(name, "/."):
			continue // a variable
		case i+1 < len(words) && slices.Contains(commandPrefixes, path.Base(word)):
			continue
		}
		return step{program: path.Base(word), path: word, args: words[i+1:], text: part, piped: piped}, true
	}
	return step{}, false
}

var (
	shells = []string{"sh", "bash", "dash", "ash", "ksh", "zsh"}
	// interpreters run a file or code from their arguments.
	interpreters   = []string{"python", "python2", "python3", "perl", "php", "ruby", "node"}
	reconPrograms  = []string{"uname", "id", "ls", "whoami", "hostname", "nproc", "lscpu", "lspci", "free", "df", "uptime", "ps", "w", "who", "last", "ifconfig", "ip", "netstat", "ss", "arch", "mount", "which"}
	downloaders    = []string{"wget", "curl", "tftp", "ftpget", "fetch", "aria2c"}
	stagingFolders = []string{"./", "/tmp/", "/var/tmp/", "/var/run/", "/dev/shm/"}

	// alternatives are programs that reach the same goal.
	alternatives = [][]string{
		downloaders,
		{"python", "python2", "python3"},
		{"netstat", "ss"},
		{"ifconfig", "ip"},
		{"sudo", "su", "doas"},
		{"service", "systemctl"},
		{"apt", "apt-get", "yum", "dnf", "apk"},
	}

	loaderWords = []string{"enable", "system", "shell", "linuxshell", "sh"}
)

func (s step) isRecon() bool {
	if s.program == "cat" {
		return slices.ContainsFunc(s.args, func(arg string) bool {
			return strings.HasPrefix(arg, "/proc/") || strings.HasPrefix(arg, "/etc/")
		})
	}
	return slices.Contains(reconPrograms, s.program)
}

func (s step) isDownload() bool {
	return len(s.args) > 0 && slices.Contains(downloaders, s.program)
}

func (s step) isExecution() bool {
	switch {
	case s.program == "chmod":
		return slices.ContainsFunc(s.args, executableModePattern.MatchString)
	case slices.Contains(interpreters, s.program):
		return len(s.args) > 0
	case slices.Contains(shells, s.program):
		return true
	}
	return slices.ContainsFunc(stagingFolders, func(folder string) bool { return strings.HasPrefix(s.path, folder) })
}

// hasChain reports whether there is reconnaissance, then a download, and then an
// execution.
func hasChain(steps []step) bool {
	stages := []func(step) bool{step.isRecon, step.isDownload, step.isExecution}
	for _, s := range steps {
		if stages[0](s) {
			if stages = stages[1:]; len(stages) == 0 {
				return true
			}
		}
	}
	return false
}

// editsCrontab reports whether crontab gets new entries. Listing and removing
// them does not count.
func editsCrontab(steps []step) bool {
	return slices.ContainsFunc(steps, func(s step) bool {
		if s.program != "crontab" {
			return false
		}
		if s.piped && len(s.args) == 0 || slices.Contains(s.args, "-e") || slices.Contains(s.args, "-") {
			return true
		}
		return len(s.args) > 0 && s.args[0] != "" && s.args[0][0] != '-' && !strings.Contains(s.args[0], ">")
	})
}

// hasObfuscation reports whether a command decodes content and runs it.
func hasObfuscation(texts []string, steps [][]step) bool {
	for i, text := range texts {
		if encodedPowerShellPattern.MatchString(text) {
			return true
		}
		if slices.ContainsFunc(steps[i], step.runsText) &&
			(decoderPattern.MatchString(text) || len(textscan.Decode(text, 1)) > 0) {
			return true
		}
	}
	return false
}

// runsText reports whether a program runs code that is no file.
func (s step) runsText() bool {
	switch {
	case s.program == "eval":
		return true
	case slices.Contains(shells, s.program), slices.Contains(interpreters, s.program):
		return s.piped || slices.Contains(s.args, "-c") || slices.Contains(s.args, "-e") || strings.Contains(s.text, "<")
	}
	return false
}

// isCommoditySequence recognizes what common botnets send.
func isCommoditySequence(texts []string, steps [][]step) bool {
	architectures, words := make(map[string]bool), make(map[string]bool)
	for i, text := range texts {
		if busyboxTokenPattern.MatchString(text) || directoryPattern.MatchString(text) {
			return true
		}
		for _, match := range architecturePattern.FindAllStringSubmatch(text, -1) {
			architectures[match[1]] = true
		}
		if word := strings.TrimSpace(text); slices.Contains(loaderWords, word) {
			words[word] = true
		}
		if len(texts) > maxOneLinerCommands {
			continue
		}
		if download := slices.IndexFunc(steps[i], step.isDownload); download >= 0 &&
			slices.ContainsFunc(steps[i][download+1:], step.isExecution) {
			return true
		}
	}
	return len(architectures) >= minArchitectures || len(words) >= minLoaderWords
}

// failures are parts of the replies of programs that did not work, in lower
// case.
var failures = []string{
	"command not found", ": not found", "applet not found", "404 not found", "no such file or directory",
	"permission denied", "operation not permitted", "could not resolve", "unable to resolve", "failed to connect", "unable to connect",
	"connection refused", "connection timed out", "resource temporarily unavailable",
}

// failedReply reports whether the reply of the decoy says that a command failed.
func failedReply(output string) bool {
	output = strings.ToLower(output[:min(len(output), maxFailureBytes)])
	return slices.ContainsFunc(failures, func(failure string) bool { return strings.Contains(output, failure) })
}

// recoversFromError reports whether the client tried another program for the
// same goal soon after one had failed.
func recoversFromError(commands []issued) bool {
	for i, failed := range commands {
		if !failed.failed {
			continue
		}
		before := stepsOf(failed.text)
		for _, next := range commands[i+1 : min(i+1+recoveryWindow, len(commands))] {
			after := stepsOf(next.text)
			for _, programs := range alternatives {
				if uses(before, programs) && slices.ContainsFunc(after, func(s step) bool {
					return slices.Contains(programs, s.program) && !uses(before, []string{s.program})
				}) {
					return true
				}
			}
		}
	}
	return false
}

func uses(steps []step, programs []string) bool {
	return slices.ContainsFunc(steps, func(s step) bool { return slices.Contains(programs, s.program) })
}
