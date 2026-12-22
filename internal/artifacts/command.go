package artifacts

import (
	"encoding/base64"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxCommandBytes = 256 << 10
	// maxInspectBytes bounds the text read for one command, counting every
	// script nested inside it.
	maxInspectBytes      = 1 << 20
	maxExpansionBytes    = 64 << 10
	maxScriptDepth       = 4
	maxURLsPerCommand    = 16
	maxURLBytes          = 2048
	maxPayloadsPerScript = 8
)

// Findings is what a command would download, and the payloads it carries.
type Findings struct {
	// URLs are download targets, in order and without duplicates. They are
	// text: nothing resolves or requests them.
	URLs []string
	// Payloads are here-documents and decoded base64 data that are complete in
	// the command.
	Payloads [][]byte
}

// InspectCommand reads a shell command without running any of it.
func InspectCommand(command string) Findings {
	i := &inspector{
		budget: maxInspectBytes,
		vars:   make(map[string]string),
		seen:   make(map[string]bool),
	}
	command = command[:min(len(command), maxCommandBytes)]
	// A stray invalid or NUL byte must not hide the rest of the command.
	command = strings.ReplaceAll(strings.ToValidUTF8(command, "\uFFFD"), "\x00", "")
	i.script(command, 0)
	return i.findings
}

type inspector struct {
	findings Findings
	budget   int
	vars     map[string]string
	seen     map[string]bool // URLs and payloads already found
}

func (i *inspector) script(text string, depth int) {
	if depth > maxScriptDepth || !isText(text) {
		return
	}
	i.budget -= len(text)
	if i.budget < 0 {
		return
	}
	lex := &lexer{text: text, vars: i.vars, expansion: maxExpansionBytes}
	lex.run()

	output := ""
	for _, command := range lex.commands {
		input := ""
		switch {
		case command.hasStdin:
			input = command.stdin
		case command.piped:
			input = output
		}
		output = i.command(command, input, depth)
	}
	for _, nested := range lex.nested {
		i.script(nested, depth+1)
	}
}

func isText(text string) bool {
	return text != "" && utf8.ValidString(text) && !strings.Contains(text, "\x00")
}

// command inspects one command and returns what it would print, when that is
// known from the command itself.
func (i *inspector) command(command simpleCommand, input string, depth int) string {
	words := unwrap(command.words, input)
	if len(words) == 0 {
		return ""
	}
	name, args := path.Base(words[0]), words[1:]

	decodes := isBase64Decode(name, args)
	if command.heredoc && !decodes {
		i.addPayload([]byte(input))
	}

	output := ""
	switch {
	case decodes:
		decoded, ok := decodeBase64(input)
		if !ok {
			return ""
		}
		i.addPayload(decoded)
		i.script(string(decoded), depth+1)
		return string(decoded)
	case name == "echo" || name == "printf":
		output = printed(name, args)
	case name == "cat" || name == "tee":
		output = input
	case name == "eval":
		i.script(strings.Join(args, " "), depth+1)
	case shells[name]:
		if script, ok := shellScript(args); ok {
			i.script(script, depth+1)
		} else {
			i.script(input, depth+1)
		}
	case downloaders[name] != "":
		i.download(name, args)
	case name == "tftp" || name == "atftp":
		i.tftp(args, input)
	case name == "ftpget":
		i.ftpget(args)
	case name == "ftp" || name == "lftp":
		i.ftp(args, input)
	case interpreters[strings.TrimRight(name, "0123456789.")]:
		i.scan(strings.Join(args, "\n"))
		i.scan(input)
	default:
		// The downloader itself is hidden, as in $(which curl) http://...
		i.addURL(words[0])
	}

	// A script written to a file is meant to run later.
	if output != "" && (command.redirected || name == "tee") {
		i.script(output, depth+1)
	}
	return output
}

var (
	shells = map[string]bool{
		"sh": true, "bash": true, "ash": true, "dash": true, "zsh": true, "ksh": true, "hush": true,
	}
	interpreters = map[string]bool{
		"python": true, "perl": true, "php": true, "ruby": true, "node": true, "powershell": true, "pwsh": true,
	}
	// wrappers run the command that follows them. The value lists the options
	// that take a value of their own.
	wrappers = map[string]string{
		"busybox": "", "sudo": "ugpCh", "nohup": "", "exec": "a", "command": "", "builtin": "", "time": "",
		"env": "uC", "setsid": "", "nice": "n", "ionice": "cn", "timeout": "ks", "xargs": "aEIdLnPs",
		"if": "", "then": "", "else": "", "elif": "", "do": "", "while": "", "until": "", "!": "", "{": "",
	}
	// downloaders lists the short options that take a value.
	downloaders = map[string]string{
		"wget":   "aoeiBtOTwQPUlARDIXY",
		"wget2":  "aoeiBtOTwQPUlARDIX",
		"curl":   "oAHdXuemxTbcCDEFKPQrtUwyYz",
		"fetch":  "oBSTNihfw",
		"aria2c": "odxsjkiT",
		"axel":   "noSsNHUT",
	}
	// longValueOptions are the long downloader options followed by a value.
	longValueOptions = map[string]bool{
		"--output": true, "--output-document": true, "--output-file": true, "--append-output": true,
		"--directory-prefix": true, "--output-dir": true, "--dir": true, "--out": true, "--base": true,
		"--user-agent": true, "--header": true, "--referer": true, "--proxy": true, "--execute": true,
		"--tries": true, "--timeout": true, "--retry": true, "--retry-delay": true, "--wait": true,
		"--max-time": true, "--connect-timeout": true, "--limit-rate": true, "--range": true,
		"--request": true, "--method": true, "--data": true, "--data-raw": true, "--data-binary": true,
		"--data-urlencode": true, "--post-data": true, "--post-file": true, "--body-data": true,
		"--body-file": true, "--form": true, "--upload-file": true, "--input-file": true,
		"--user": true, "--password": true, "--http-user": true, "--http-password": true,
		"--cookie": true, "--cookie-jar": true, "--load-cookies": true, "--config": true,
		"--interface": true, "--resolve": true, "--cacert": true, "--cert": true, "--key": true,
		"--write-out": true,
	}
)

// unwrap removes leading keywords and wrappers such as "sudo" or "busybox".
func unwrap(words []string, input string) []string {
	for len(words) > 0 {
		name := path.Base(words[0])
		valueOptions, ok := wrappers[name]
		if !ok {
			return words
		}
		words = words[1:]
		for len(words) > 0 && (isOption(words[0]) || assignment.MatchString(words[0])) {
			option := words[0]
			words = words[1:]
			takesValue := len(option) == 2 && option[0] == '-' && strings.IndexByte(valueOptions, option[1]) >= 0
			if takesValue && len(words) > 0 {
				words = words[1:]
			}
		}
		switch {
		case name == "timeout" && len(words) > 0:
			words = words[1:] // the duration
		case name == "xargs":
			words = append(append([]string(nil), words...), strings.Fields(input)...)
		}
	}
	return words
}

func isOption(word string) bool {
	return len(word) > 1 && word[0] == '-'
}

// shellScript returns the argument of -c.
func shellScript(args []string) (string, bool) {
	for n, arg := range args {
		if !isOption(arg) {
			return "", false
		}
		if !strings.HasPrefix(arg, "--") && strings.Contains(arg, "c") && n+1 < len(args) {
			return args[n+1], true
		}
	}
	return "", false
}

// printed returns the output of echo or printf.
func printed(name string, args []string) string {
	newlines := name == "printf"
	if name == "echo" {
		for len(args) > 0 && isOption(args[0]) && strings.Trim(args[0][1:], "neE") == "" {
			newlines = newlines || strings.Contains(args[0], "e")
			args = args[1:]
		}
	} else if len(args) > 1 && strings.Contains(args[0], "%s") {
		args = args[1:]
	}
	text := strings.Join(args, " ")
	if newlines {
		text = strings.ReplaceAll(text, `\n`, "\n")
	}
	return text
}

func isBase64Decode(name string, args []string) bool {
	base64Tool := name == "base64"
	decode := false
	for _, arg := range args {
		switch arg {
		case "-d", "-D", "--decode", "-di", "-id":
			decode = true
		case "base64", "-base64":
			base64Tool = base64Tool || name == "openssl"
		}
	}
	return base64Tool && decode
}

func decodeBase64(text string) ([]byte, bool) {
	text = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, text)
	text = strings.TrimRight(text, "=")
	if text == "" {
		return nil, false
	}
	decoded, err := base64.RawStdEncoding.DecodeString(text)
	return decoded, err == nil
}

func (i *inspector) addPayload(payload []byte) {
	key := "payload:" + string(payload)
	if len(payload) == 0 || i.seen[key] || len(i.findings.Payloads) >= maxPayloadsPerScript {
		return
	}
	i.seen[key] = true
	i.findings.Payloads = append(i.findings.Payloads, payload)
}

// download reads the arguments of an HTTP client such as wget or curl.
func (i *inspector) download(name string, args []string) {
	for n := 0; n < len(args); n++ {
		arg := args[n]
		if !isOption(arg) {
			i.addTarget(arg)
			continue
		}

		takesValue, target := false, true
		if strings.HasPrefix(arg, "--") {
			option, value, attached := strings.Cut(arg, "=")
			target = option != "--referer" && option != "--proxy"
			switch {
			case option == "--url" && attached:
				i.addTarget(value)
			case option == "--url" && n+1 < len(args):
				n++
				i.addTarget(args[n])
			case attached && target:
				i.addURL(value)
			case !attached:
				takesValue = longValueOptions[option]
			}
		} else {
			takesValue, target = shortOption(name, arg)
		}
		if takesValue && n+1 < len(args) {
			n++
			// A value can be a list to download, as in wget -i.
			if target {
				i.addURL(args[n])
			}
		}
	}
}

// shortOption reports whether the word after a group of short options is the
// value of the last one, and whether that value may be a download target.
func shortOption(name, group string) (takesValue, target bool) {
	for n := 1; n < len(group); n++ {
		option := group[n]
		if strings.IndexByte(downloaders[name], option) < 0 {
			continue
		}
		referer := name == "curl" && (option == 'e' || option == 'x')
		return n == len(group)-1, !referer
	}
	return false, true
}

func (i *inspector) tftp(args []string, input string) {
	var positional []string
	var file, local string
	for n := 0; n < len(args); n++ {
		arg := args[n]
		if !isOption(arg) {
			positional = append(positional, arg)
			continue
		}
		if n+1 >= len(args) {
			break
		}
		switch arg[len(arg)-1] {
		case 'r':
			n++
			file = args[n]
		case 'l':
			n++
			local = args[n]
		case 'b', 'B', 'm':
			n++
		case 'c':
			if n+2 < len(args) && args[n+1] == "get" {
				file = args[n+2]
			}
			n = len(args)
		}
	}
	if len(positional) == 0 {
		return
	}
	host, rest := positional[0], positional[1:]
	if strings.Contains(host, "://") {
		i.addURL(host)
		return
	}
	port := ""
	if len(rest) > 0 && isNumber(rest[0]) {
		port, rest = rest[0], rest[1:]
	}
	if len(rest) > 1 && strings.EqualFold(rest[0], "get") {
		file = rest[1]
	}
	if file == "" {
		file = local
	}
	i.addTransfer("tftp", host, port, file, input)
}

func (i *inspector) ftpget(args []string) {
	var positional []string
	port := ""
	for n := 0; n < len(args); n++ {
		switch arg := args[n]; {
		case !isOption(arg):
			positional = append(positional, arg)
		case arg == "-P" && n+1 < len(args):
			n++
			port = args[n]
		case arg == "-u" || arg == "-p":
			n++
		}
	}
	if len(positional) == 0 {
		return
	}
	file := ""
	if len(positional) > 1 {
		file = positional[len(positional)-1]
	}
	i.addTransfer("ftp", positional[0], port, file, "")
}

func (i *inspector) ftp(args []string, input string) {
	var positional []string
	port := ""
	for n := 0; n < len(args); n++ {
		arg := args[n]
		switch {
		case strings.Contains(arg, "://"):
			i.addURL(arg)
		case !isOption(arg):
			positional = append(positional, arg)
		case (arg == "-P" || arg == "-p") && n+1 < len(args) && isNumber(args[n+1]):
			n++
			port = args[n]
		case arg == "-o" || arg == "-u" || arg == "-e":
			n++
		}
	}
	host := ""
	if len(positional) > 0 {
		host = positional[0]
	}
	if len(positional) > 1 && isNumber(positional[1]) {
		port = positional[1]
	}
	i.addTransfer("ftp", host, port, "", input)
}

// addTransfer builds a URL for clients that take host and file separately.
// session holds the commands typed into an interactive client.
func (i *inspector) addTransfer(scheme, host, port, file, session string) {
	files := []string{file}
	for _, line := range strings.Split(session, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "open", "connect":
			host = fields[1]
			if len(fields) > 2 {
				port = fields[2]
			}
		case "get", "mget", "recv":
			files = append(files, fields[1])
		}
	}
	if len(files) > 1 && file == "" {
		files = files[1:]
	}
	if port != "" {
		host += ":" + port
	}
	for _, name := range files {
		i.addURL(scheme + "://" + host + "/" + strings.TrimLeft(name, "/"))
	}
}

const hostPattern = `(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?(?:[/?#]\S*)?`

var (
	downloadURL = regexp.MustCompile(`^(?i:https?|ftps?|tftp|sftp)://(?:[^\s/@]*@)?` + hostPattern + `$`)
	// bareTarget is a host without a scheme, which wget and curl accept: an IP
	// address in any notation, or a name with a dot.
	bareTarget  = regexp.MustCompile(`^(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|0[xX][0-9A-Fa-f]{1,8}|[0-9]{8,10}|localhost|\[[0-9A-Fa-f:.]+\]|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?::[0-9]{1,5})?(?:[/?#]\S*)?$`)
	embeddedURL = regexp.MustCompile("(?i:https?|ftps?|tftp)://[^\\s'\"`<>()|;\\\\]+")
)

// scan finds URLs in the source code of a script language.
func (i *inspector) scan(code string) {
	for _, match := range embeddedURL.FindAllString(code, maxURLsPerCommand) {
		i.addURL(match)
	}
}

func (i *inspector) addTarget(target string) {
	if bareTarget.MatchString(target) {
		target = "http://" + target
	}
	i.addURL(target)
}

// addURL records a well-formed URL. Longer ones are left out rather than cut,
// because half a URL is misleading.
func (i *inspector) addURL(target string) {
	if len(target) > maxURLBytes || len(i.findings.URLs) >= maxURLsPerCommand || i.seen[target] {
		return
	}
	if !downloadURL.MatchString(target) || strings.IndexFunc(target, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return
	}
	i.seen[target] = true
	i.findings.URLs = append(i.findings.URLs, target)
}
