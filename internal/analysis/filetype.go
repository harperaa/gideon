package analysis

import (
	"bytes"
	"encoding/binary"
	"math"
	"regexp"

	"github.com/harperaa/gideon/v3/internal/textscan"
)

// Script languages.
const (
	scriptShell      = "shell"
	scriptPython     = "python"
	scriptPerl       = "perl"
	scriptPHP        = "php"
	scriptPowerShell = "powershell"
)

// sniffBytes is how much of a text file is searched for script keywords.
const sniffBytes = 64 << 10

var magics = []struct {
	offset      int
	magic       string
	name        string
	description string
}{
	{0, "\x7fELF", "elf", "ELF binary"},
	{0, "\xfe\xed\xfa\xce", "macho", "Mach-O binary"},
	{0, "\xfe\xed\xfa\xcf", "macho", "Mach-O binary"},
	{0, "\xce\xfa\xed\xfe", "macho", "Mach-O binary"},
	{0, "\xcf\xfa\xed\xfe", "macho", "Mach-O binary"},
	{0, "\x1f\x8b", "gzip", "gzip archive"},
	{0, "BZh", "bzip2", "bzip2 archive"},
	{0, "\xfd7zXZ\x00", "xz", "xz archive"},
	{0, "7z\xbc\xaf\x27\x1c", "7z", "7-Zip archive"},
	{0, "PK\x03\x04", "zip", "ZIP archive, or a format based on it"},
	{0, "Rar!\x1a\x07", "rar", "RAR archive"},
	{257, "ustar", "tar", "tar archive"},
	{0, "%PDF-", "pdf", "PDF document"},
	{0, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "OLE compound document"},
	{0, "{\\rtf", "rtf", "RTF document"},
	{0, "dex\n", "dex", "Android DEX bytecode"},
	{0, "\x00asm", "wasm", "WebAssembly module"},
	{0, "L\x00\x00\x00\x01\x14\x02\x00", "lnk", "Windows shortcut"},
	{0, "\x89PNG\r\n\x1a\n", "png", "PNG image"},
	{0, "\xff\xd8\xff", "jpeg", "JPEG image"},
	{0, "GIF8", "gif", "GIF image"},
}

// detectType looks only at the content, never at a name or a claimed type.
func detectType(data []byte) FileType {
	if len(data) == 0 {
		return FileType{Type: "empty", Description: "empty file"}
	}
	// Images are popular disguises for scripts, so a script wins over a magic.
	script := detectScript(data)
	for _, m := range magics {
		if len(data) >= m.offset && bytes.HasPrefix(data[m.offset:], []byte(m.magic)) {
			return FileType{Type: m.name, Description: m.description, Script: script}
		}
	}
	if bytes.HasPrefix(data, []byte("\xca\xfe\xba\xbe")) && len(data) >= 8 {
		// Java class files share this magic; there the next field is a version
		// of at least 45.
		if binary.BigEndian.Uint32(data[4:]) <= maxFatArchs {
			return FileType{Type: "macho", Description: "Mach-O universal binary"}
		}
		return FileType{Type: "java-class", Description: "Java class file"}
	}
	if bytes.HasPrefix(data, []byte("MZ")) {
		if _, ok := peHeaderOffset(data); ok {
			return FileType{Type: "pe", Description: "Windows PE binary"}
		}
		return FileType{Type: "dos", Description: "DOS executable"}
	}
	if script != "" {
		return FileType{Type: "script", Description: script + " script", Script: script}
	}
	if textscan.IsText(data) {
		return FileType{Type: "text", Description: "text"}
	}
	return FileType{Type: "data", Description: "unrecognized binary data"}
}

var (
	shebangPattern = regexp.MustCompile(`^#![^\n]{0,200}?\b(bash|dash|ash|zsh|ksh|sh|busybox|python[0-9.]*|perl|php|pwsh)\b`)

	// scriptPatterns need several distinct hits, or one that no other language
	// shares.
	scriptPatterns = []struct {
		language string
		needed   int
		patterns []*regexp.Regexp
	}{
		{scriptPHP, 1, []*regexp.Regexp{regexp.MustCompile(`(?i)<\?php\b|<\?=`)}},
		{scriptPowerShell, 2, []*regexp.Regexp{
			regexp.MustCompile(`(?i)\b(?:invoke-expression|invoke-webrequest|new-object|write-host|start-process|set-executionpolicy|get-wmiobject)\b`),
			regexp.MustCompile(`(?i)\b(?:downloadstring|downloadfile|frombase64string|net\.webclient)\b`),
			regexp.MustCompile(`(?i)\$env:|\[system\.|-executionpolicy|\biex\b`),
			regexp.MustCompile(`(?m)^\s*\$[A-Za-z_]\w*\s*=`),
		}},
		{scriptPython, 2, []*regexp.Regexp{
			regexp.MustCompile(`(?m)^\s*(?:import [a-z_]\w*|from [a-z_][\w.]* import )`),
			regexp.MustCompile(`(?m)^\s*def \w+\(.*\)\s*(?:->.*)?:\s*$`),
			regexp.MustCompile(`\b(?:socket\.socket|subprocess\.\w+|os\.system|__name__)\b`),
		}},
		{scriptPerl, 2, []*regexp.Regexp{
			regexp.MustCompile(`(?m)^\s*use (?:strict|warnings|Socket|IO::\w+)\b`),
			regexp.MustCompile(`(?m)^\s*my\s+[$@%(]`),
			regexp.MustCompile(`(?m)^\s*sub \w+\s*\{`),
		}},
		{scriptShell, 2, []*regexp.Regexp{
			regexp.MustCompile(`(?m)(?:^|[;&|]\s*)(?:wget|curl|tftp|chmod|nohup|crontab|busybox|export|rm -rf?|cd /\w+)\s`),
			regexp.MustCompile(`(?m)\b(?:then|fi|done|esac)\b\s*(?:$|[;&|#])`),
			regexp.MustCompile(`/dev/null|2>&1|/dev/tcp/|\|\s*(?:ba)?sh\b`),
			regexp.MustCompile(`(?m)(?:^|[;&|]\s*)(?:\./\S+|sh \S+|bash \S+)`),
		}},
	}
)

// detectScript returns the language of a script, or "".
func detectScript(data []byte) string {
	head := data[:min(len(data), sniffBytes)]
	if m := shebangPattern.FindSubmatch(head); m != nil {
		switch name := string(m[1]); {
		case bytes.HasPrefix(m[1], []byte("python")):
			return scriptPython
		case name == "perl":
			return scriptPerl
		case name == "php":
			return scriptPHP
		case name == "pwsh":
			return scriptPowerShell
		default:
			return scriptShell
		}
	}
	for _, script := range scriptPatterns {
		// Only PHP runs when it is embedded in binary content.
		if script.language != scriptPHP && !textscan.IsText(data) {
			continue
		}
		hits := 0
		for _, pattern := range script.patterns {
			if pattern.Match(head) {
				hits++
			}
		}
		if hits >= script.needed {
			return script.language
		}
	}
	return ""
}

// entropy returns the Shannon entropy of data in bits per byte, rounded to two
// decimals.
func entropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	var sum float64
	for _, count := range counts {
		if count > 0 {
			p := float64(count) / float64(len(data))
			sum -= p * math.Log2(p)
		}
	}
	// Adding zero turns a negative zero into zero.
	return math.Round(sum*100)/100 + 0
}
