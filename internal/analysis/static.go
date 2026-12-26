package analysis

import (
	"fmt"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/staticreport"
	"github.com/harperaa/gideon/v3/internal/textscan"
)

// AnalyzerVersion changes when the keywords, the points or the checks change, so
// that scores of different versions are not compared.
const AnalyzerVersion = "1"

// Points of the risk score. The score is their sum, at most
// staticreport.MaxRiskScore. The table in the documentation repeats them.
const (
	pointsRuleHigh           = 30
	pointsRuleMedium         = 15
	pointsRuleLow            = 5
	pointsExecutable         = 10
	pointsScript             = 5
	pointsScriptInImage      = 20
	pointsHighEntropy        = 10
	pointsEncodedContent     = 10
	pointsURL                = 10
	pointsIP                 = 5
	pointsWallet             = 10
	pointsCommandKeywords    = 10
	pointsMiningKeywords     = 20
	pointsRansomwareKeywords = 30
	pointsC2Keywords         = 20
	pointsPartialFile        = 5

	// maxRuleFactors is enough to reach the highest score with rules alone.
	maxRuleFactors = 20
	// highEntropy is what packed or encrypted executables exceed.
	highEntropy = 7.2
	// minCommandKeywords is how many different commands count. One alone is
	// common in harmless text.
	minCommandKeywords = 2
)

// Categories of keywords.
const (
	categoryCommand    = "command"
	categoryMining     = "mining"
	categoryRansomware = "ransomware"
	categoryC2         = "c2"
)

// keywords are searched for in lower case and as whole words.
var keywords = []struct {
	category string
	words    []string
}{
	{categoryCommand, []string{
		"wget", "curl", "tftp", "chmod", "busybox", "crontab", "nohup", "rm -rf", "base64 -d", "useradd",
		"history -c", "iptables", "powershell", "/etc/passwd", "/etc/shadow", "authorized_keys", "ld.so.preload",
	}},
	{categoryMining, []string{
		"stratum+tcp", "stratum+ssl", "mining.subscribe", "xmrig", "minerd", "randomx", "cryptonight", "--donate-level",
	}},
	{categoryRansomware, []string{
		"files have been encrypted", "files are encrypted", "decrypt your files", "recover your files", "decryption key",
		"vssadmin delete shadows", "wbadmin delete catalog", "ransom",
	}},
	{categoryC2, []string{
		"/dev/tcp/", "bash -i", "nc -e", "mkfifo", "os.dup2", "pty.spawn", "meterpreter", "privmsg", "botnet",
		"udpflood", "synflood", "ackflood", "httpflood",
	}},
}

// executableTypes are the values of FileType.Type for content that a system or
// a virtual machine runs.
var executableTypes = []string{"elf", "pe", "macho", "dos", "dex", "java-class", "wasm", "lnk"}

var imageTypes = []string{"png", "jpeg", "gif"}

// collector gathers what only the structured report needs while the checks run.
type collector struct {
	strings []string
	total   int
	iocs    *textscan.Groups
	found   map[string]bool // keywords
}

func newCollector() *collector {
	return &collector{iocs: textscan.NewGroups(staticreport.MaxIOCs), found: make(map[string]bool)}
}

func (c *collector) addStrings(found []string) {
	c.strings = found[:min(len(found), staticreport.MaxStrings)]
	c.total = len(found)
}

// addText collects the indicators and keywords in the text of the artifact or of
// a decoded layer.
func (c *collector) addText(text string) {
	c.iocs.Add(text)
	lower := strings.ToLower(text)
	for _, group := range keywords {
		for _, word := range group.words {
			if !c.found[word] && containsWord(lower, word) {
				c.found[word] = true
			}
		}
	}
}

// containsWord reports whether text has word without a letter or digit directly
// before or after it.
func containsWord(text, word string) bool {
	for offset := 0; ; {
		i := strings.Index(text[offset:], word)
		if i < 0 {
			return false
		}
		start, end := offset+i, offset+i+len(word)
		if (start == 0 || !alphanumeric(word[0]) || !alphanumeric(text[start-1])) &&
			(end == len(text) || !alphanumeric(word[len(word)-1]) || !alphanumeric(text[end])) {
			return true
		}
		offset = start + 1
	}
}

func alphanumeric(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// count returns how many different keywords of a category were found.
func (c *collector) count(category string) int {
	n := 0
	for _, group := range keywords {
		if group.category != category {
			continue
		}
		for _, word := range group.words {
			if c.found[word] {
				n++
			}
		}
	}
	return n
}

// newStatic builds the structured report from the finished checks. It also works
// when there are none: the hashes and the size are then all it tells.
func newStatic(report *Report, c *collector) *staticreport.Report {
	static := staticreport.Report{
		FileType:     report.FileType.Description,
		MimeType:     report.MimeType,
		Size:         report.Size,
		Truncated:    report.Truncated,
		SHA256:       report.SHA256,
		SHA1:         report.SHA1,
		MD5:          report.MD5,
		SSDeep:       report.SSDeep,
		Entropy:      report.Entropy,
		Strings:      c.strings,
		StringsTotal: c.total,
		IOCs: staticreport.IOCs{
			URLs:    c.iocs.Values(textscan.KindURL),
			IPs:     c.iocs.Values(textscan.KindIP),
			Domains: c.iocs.Values(textscan.KindDomain),
			Emails:  c.iocs.Values(textscan.KindEmail),
		},
		AnalyzedAt:      report.AnalyzedAt,
		AnalyzerVersion: AnalyzerVersion,
	}
	if static.FileType == "" {
		static.FileType = "unknown"
	}
	for _, group := range keywords {
		for _, word := range group.words {
			if c.found[word] {
				static.IOCs.Keywords = append(static.IOCs.Keywords, group.category+":"+word)
			}
		}
	}
	addRisk(&static, report, c)
	static = static.Clean()
	return &static
}

// addRisk computes the score. The same input always gives the same factors in
// the same order.
func addRisk(static *staticreport.Report, report *Report, c *collector) {
	add := func(applies bool, factor, reason string, points int) {
		if !applies {
			return
		}
		static.RiskFactors = append(static.RiskFactors, staticreport.RiskFactor{Factor: factor, Points: points})
		static.RiskReasons = append(static.RiskReasons, fmt.Sprintf("%s (+%d)", reason, points))
		static.RiskScore = min(static.RiskScore+points, staticreport.MaxRiskScore)
	}

	// A rule counts once, however many layers it matched.
	counted := make(map[string]bool)
	for _, rule := range report.Rules {
		if counted[rule.Name] || len(counted) >= maxRuleFactors {
			continue
		}
		counted[rule.Name] = true
		severity, points := strings.ToLower(rule.Severity), pointsRuleLow
		switch severity {
		case "critical", "high":
			points = pointsRuleHigh
		case "medium":
			points = pointsRuleMedium
		default:
			severity = "low"
		}
		add(true, "rule:"+rule.Name, fmt.Sprintf("matches rule %s, severity %s", rule.Name, severity), points)
	}

	executable := slices.Contains(executableTypes, report.FileType.Type)
	script := report.FileType.Script != ""
	inImage := script && slices.Contains(imageTypes, report.FileType.Type)
	add(executable, "executable", "is executable: "+report.FileType.Description, pointsExecutable)
	add(script && !inImage, "script", "is a "+report.FileType.Script+" script", pointsScript)
	add(inImage, "script_in_image", "image with a "+report.FileType.Script+" script in it", pointsScriptInImage)
	add(executable && report.Entropy >= highEntropy, "high_entropy",
		fmt.Sprintf("packed or encrypted executable, entropy %.2f", report.Entropy), pointsHighEntropy)
	add(len(report.Layers) > 0, "encoded_content", "contains base64 or hex encoded content", pointsEncodedContent)

	add(len(c.iocs.Values(textscan.KindURL)) > 0, "url", "contains URL", pointsURL)
	add(len(c.iocs.Values(textscan.KindIP)) > 0, "ip", "contains IP address", pointsIP)
	add(len(c.iocs.Values(textscan.KindWallet)) > 0, "wallet", "contains cryptocurrency wallet address", pointsWallet)

	add(c.count(categoryCommand) >= minCommandKeywords, "keywords_command", "contains command keywords", pointsCommandKeywords)
	add(c.count(categoryMining) > 0, "keywords_mining", "contains mining keywords", pointsMiningKeywords)
	add(c.count(categoryRansomware) > 0, "keywords_ransomware", "contains ransomware keywords", pointsRansomwareKeywords)
	add(c.count(categoryC2) > 0, "keywords_c2", "contains command and control keywords", pointsC2Keywords)

	// The quarantine does not record how large the complete file was.
	add(report.Truncated, "partial_file", fmt.Sprintf("partial file: captured %d of unknown bytes", report.Size), pointsPartialFile)
	// Without this entry, a low score would look like a harmless file.
	add(report.Status == StatusPartial, "incomplete", "analysis incomplete: a check failed or ran out of time", 0)
	add(report.BytesAnalyzed < report.Size, "partly_read",
		fmt.Sprintf("analysis covers the first %d of %d bytes", report.BytesAnalyzed, report.Size), 0)
}
