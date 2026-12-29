package shell

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"time"
)

// wget and curl fetch nothing here, and no name is looked up. A download from an
// address works, and gives a file of which only the size exists. A download from
// a host name fails, because no name server answers. The same URL has the same
// size for every client, which follows from a value of the installation that
// nobody else knows.

// Exit statuses of wget and curl.
const (
	wgetFile      = 3
	wgetNetwork   = 4
	curlResolve   = 6
	curlConnect   = 7
	curlWrite     = 23
	curlReceive   = 56
	maxURLBytes   = 2048
	maxFetchTries = 10 // of names such as "x.1"
)

// The time that a download takes.
const (
	minLatency = 90 * time.Millisecond
	maxLatency = 380 * time.Millisecond
	minSpeed   = 180 << 10 // bytes in a second
	maxSpeed   = 900 << 10
)

// location is where a download comes from.
type location struct {
	text string // the whole URL
	host string
	port string
	// name is what a file is called without another name.
	name      string
	isAddress bool
	// refuses is set for an address where nothing listens.
	refuses bool
	secure  bool
}

func parseLocation(text string) (location, bool) {
	if len(text) > maxURLBytes || strings.ContainsFunc(text, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return location{}, false
	}
	if !strings.Contains(text, "://") {
		text = "http://" + text
	}
	parsed, err := url.Parse(text)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return location{}, false
	}
	l := location{host: strings.ToLower(parsed.Hostname()), port: parsed.Port()}
	usual := "80"
	switch parsed.Scheme {
	case "http":
	case "https":
		l.secure, usual = true, "443"
	default:
		return location{}, false
	}
	l.port = orDefault(l.port, usual)
	if address, err := netip.ParseAddr(l.host); err == nil {
		if !address.Is4() {
			return location{}, false
		}
		l.isAddress, l.refuses = true, address.IsLoopback() || address.IsUnspecified()
	} else if last := l.host[strings.LastIndexByte(l.host, '.')+1:]; last == "" || isNumber(last) || strings.HasPrefix(last, "0x") {
		return location{}, false // another way to write an address
	}
	where := orDefault(parsed.EscapedPath(), "/")
	l.name = path.Base(parsed.Path)
	if strings.HasSuffix(where, "/") {
		l.name = ""
	}
	if parsed.RawQuery != "" {
		where += "?" + parsed.RawQuery
		l.name = orDefault(l.name, "index.html") + "?" + parsed.RawQuery
	}
	// With the usual port it is the same file, and wget does not show the port.
	host := strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(parsed.Host), ":"+usual), ":")
	l.text = parsed.Scheme + "://" + host + where
	return l, !strings.Contains(l.name, "/") && len(l.name) < maxFileName-4
}

func orDefault(text, other string) string {
	if text == "" {
		return other
	}
	return text
}

// contentTypes are what a web server says about a file.
var contentTypes = map[string]string{
	".sh": "application/x-sh", ".txt": "text/plain", ".py": "text/x-python", ".pl": "text/x-perl", ".html": "text/html",
	".htm": "text/html", ".php": "text/html", ".js": "application/javascript", ".json": "application/json", ".xml": "application/xml",
	".gz": "application/x-gzip", ".tgz": "application/x-gzip", ".zip": "application/zip", ".tar": "application/x-tar",
}

func (l location) contentType() string {
	if l.name == "" {
		return "text/html"
	}
	name, _, _ := strings.Cut(l.name, "?")
	return orDefault(contentTypes[strings.ToLower(path.Ext(name))], "application/octet-stream")
}

// sizeOf returns how large the file behind a URL is.
func (s *Session) sizeOf(l location) int {
	low, high := int64(30_000), int64(180_000)
	if kind := l.contentType(); strings.HasPrefix(kind, "text/") || kind == "application/x-sh" || kind == "application/json" ||
		kind == "application/xml" || kind == "application/javascript" {
		low, high = 900, 9_000
	}
	return int(s.host.Private("download/"+l.text, low, high))
}

// fetch is one run of wget or curl.
type fetch struct {
	*player
	io streams

	urls []string
	// target is the file of -O or -o, and "-" for the output. named is set for
	// "curl -O", and directory is that of -P.
	target, directory string
	named             bool

	quiet, brief, showsErrors, bar bool
	keeps, resumes, insecure       bool

	from    location
	size    int
	started time.Time
	// elapsed is the time of the transfer, and total that from the start.
	elapsed, total time.Duration
}

// fetch answers wget and curl.
func (p *player) fetch(c *call, io streams) status {
	f := &fetch{player: p, io: io}
	if p.fetches++; p.fetches > maxFetches || !c.known {
		return p.giveUp()
	}
	isBusybox := c.wrapper == "busybox"
	if c.name == "curl" && isBusybox {
		p.print(io.err, notFound(c.segment)+"\n")
		return p.fail(notFoundExit)
	}
	understood := c.name == "curl" && f.parseCurl(c.texts) || c.name == "wget" && f.parseWget(c.texts, isBusybox)
	if understood && f.directory != "" {
		// wget would make the directory.
		understood, _ = p.s.isDirectory(p.s.full(f.directory))
	}
	if !understood || len(f.urls) == 0 || len(f.urls) > 1 && (c.name == "curl" || f.target != "" || !f.quiet) {
		return p.giveUp()
	}
	result := succeeded
	for i, text := range f.urls {
		if i > 0 {
			p.fetches++
		}
		var ok bool
		if f.from, ok = parseLocation(text); !ok || p.fetches > maxFetches {
			return p.giveUp()
		}
		if f.from.secure && f.from.isAddress && !f.from.refuses && !isBusybox && (!f.insecure || c.name == "wget" && !f.quiet && io.err.client) {
			return p.giveUp() // the output has a part of the certificate
		}
		f.size, f.started = p.s.sizeOf(f.from), p.time()
		latency := minLatency + rand.N(maxLatency-minLatency)
		speed := minSpeed + rand.Float64()*(maxSpeed-minSpeed)
		f.elapsed = time.Duration(float64(f.size) / speed * float64(time.Second))
		f.total = latency + f.elapsed
		// The times in the output are the ones that pass, also for the last of
		// several downloads. A faster host is no surprise.
		if limit := p.remaining(); f.total > limit {
			f.elapsed = max(time.Millisecond, time.Duration(float64(f.elapsed)*float64(limit)/float64(f.total)))
			f.total = max(limit, f.elapsed)
		}
		if !p.spend(400) {
			return unsure
		}
		var one status
		switch {
		case c.name == "curl":
			one = f.curl()
		case isBusybox:
			one = f.busybox()
		default:
			one = f.wget()
		}
		if one != succeeded {
			result = one
		}
	}
	return result
}

// split separates the options and URLs. short and long tell which options are
// understood: 0 for one without a value, and 1 for one with a value.
func (f *fetch) split(args []string, short, long map[string]int, apply func(option, value string)) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case arg == "" || arg == "-" || arg == "--":
			return false
		case !strings.HasPrefix(arg, "-"):
			f.urls = append(f.urls, arg)
		case strings.HasPrefix(arg, "--"):
			name, value, hasValue := strings.Cut(arg, "=")
			values, found := long[name]
			if !found || values == 0 && hasValue {
				return false
			}
			if values == 1 && !hasValue {
				if value, found = next(); !found {
					return false
				}
			}
			apply(name, value)
		default:
			for letters := arg[1:]; letters != ""; {
				option := letters[:1]
				if option == "n" && len(letters) > 1 {
					option = letters[:2] // "-nv" of wget
				}
				values, found := short[option]
				if !found {
					return false
				}
				letters = letters[len(option):]
				value := ""
				if values == 1 {
					if value, letters = letters, ""; value == "" {
						if value, found = next(); !found {
							return false
						}
					}
				}
				apply("-"+option, value)
			}
		}
	}
	return true
}

var (
	wgetShort = map[string]int{"q": 0, "c": 0, "4": 0, "N": 0, "nv": 0, "nc": 0, "nd": 0, "nH": 0, "np": 0, "O": 1, "P": 1, "t": 1, "T": 1, "U": 1, "w": 1, "o": 1}
	wgetLong  = map[string]int{
		"--quiet": 0, "--no-verbose": 0, "--continue": 0, "--no-clobber": 0, "--no-check-certificate": 0, "--no-cache": 0, "--no-proxy": 0,
		"--no-dns-cache": 0, "--no-hsts": 0, "--inet4-only": 0, "--output-document": 1, "--directory-prefix": 1, "--tries": 1, "--timeout": 1,
		"--user-agent": 1, "--header": 1, "--referer": 1, "--waitretry": 1, "--connect-timeout": 1, "--dns-timeout": 1, "--read-timeout": 1,
	}
	busyboxShort = map[string]int{"q": 0, "c": 0, "O": 1, "P": 1, "T": 1, "U": 1, "Y": 1, "t": 1}
	busyboxLong  = map[string]int{"--quiet": 0, "--continue": 0, "--no-check-certificate": 0, "--output-document": 1, "--directory-prefix": 1,
		"--timeout": 1, "--user-agent": 1, "--header": 1}
	curlShort = map[string]int{"s": 0, "S": 0, "f": 0, "k": 0, "L": 0, "O": 0, "g": 0, "4": 0, "N": 0, "#": 0, "o": 1, "A": 1, "H": 1, "m": 1,
		"e": 1, "b": 1}
	curlLong = map[string]int{
		"--silent": 0, "--show-error": 0, "--fail": 0, "--insecure": 0, "--location": 0, "--remote-name": 0, "--progress-bar": 0, "--compressed": 0,
		"--ipv4": 0, "--http1.0": 0, "--http1.1": 0, "--output": 1, "--user-agent": 1, "--header": 1, "--max-time": 1, "--connect-timeout": 1,
		"--retry": 1, "--retry-delay": 1, "--referer": 1, "--cookie": 1,
	}
)

func (f *fetch) parseWget(args []string, isBusybox bool) bool {
	short, long, fits := wgetShort, wgetLong, true
	if isBusybox {
		short, long = busyboxShort, busyboxLong
	}
	return f.split(args, short, long, func(option, value string) {
		switch option {
		case "-q", "--quiet":
			f.quiet = true
		case "-nv", "--no-verbose":
			f.brief = true
		case "-nc", "--no-clobber":
			f.keeps = true
		case "-c", "--continue":
			f.resumes = true
		case "--no-check-certificate":
			f.insecure = true
		case "-O", "--output-document":
			f.target, fits = value, fits && value != ""
		case "-P", "--directory-prefix":
			f.directory, fits = value, fits && value != ""
		case "-o": // the file for the messages
			f.quiet, fits = true, fits && value == "/dev/null"
		}
	}) && fits
}

func (f *fetch) parseCurl(args []string) bool {
	fits := true
	return f.split(args, curlShort, curlLong, func(option, value string) {
		switch option {
		case "-s", "--silent":
			f.quiet = true
		case "-S", "--show-error":
			f.showsErrors = true
		case "-k", "--insecure":
			f.insecure = true
		case "-O", "--remote-name":
			f.named = true
		case "-#", "--progress-bar":
			f.bar = true
		case "-o", "--output":
			f.target, fits = value, fits && value != "" && f.target == ""
		}
	}) && fits && !(f.named && f.target != "")
}

// wait lets the time of the download pass.
func (f *fetch) wait(needed time.Duration) { f.waited += min(needed, f.remaining()) }

// remaining is how long the next download may take, so that all of them stay
// below maxDelay.
func (p *player) remaining() time.Duration { return max(0, (maxDelay-p.waited)/2) }

// say writes to the error stream.
func (f *fetch) say(format string, values ...any) { f.print(f.io.err, fmt.Sprintf(format, values...)) }

// missing remembers that a failed download left no file.
func (f *fetch) missing(name string) {
	full := f.s.full(name)
	if _, found := f.s.lookup(full); !found && name != "" && name != "-" && name != "/dev/null" && !isSystemPath(full) {
		if exists, _ := f.s.isDirectory(full); !exists {
			f.edit(file{path: full, gone: true, modified: f.time()})
		}
	}
}

// store puts the download into the record.
func (f *fetch) store(name string) {
	if name == "/dev/null" {
		return
	}
	full := f.s.full(name)
	f.edit(file{path: full, size: f.size, mode: f.s.modeOf(full), modified: f.time(), fetched: true, encoded: base64Text{invalid: true}})
}

// deliver sends the content to the output, where the client does not see it.
func (f *fetch) deliver() {
	switch out := f.io.out; {
	case out.file != "" && !out.appends:
		f.store(out.file)
	case out != f.nowhere:
		f.printUnknown(out, true)
	}
}

// refusal returns why a file cannot be written. The script is given up when that
// is not known.
func (f *fetch) refusal(name string) string {
	if name == "/dev/null" {
		return ""
	}
	reason, sure := f.s.refuses(f.s.full(name))
	if !sure || isTerminal(name) {
		f.giveUp()
	}
	return reason
}

// exists reports whether a file is there, as far as anybody knows.
func (f *fetch) exists(name string) bool {
	full := f.s.full(name)
	found, ok := f.s.lookup(full)
	isDirectory, _ := f.s.isDirectory(full)
	return ok && !found.gone || isDirectory
}

const stamp = time.DateTime

func (f *fetch) wget() status {
	verbose := !f.quiet && !f.brief
	name := path.Join(f.directory, orDefault(f.from.name, "index.html"))
	shown, toOutput := name, f.target == "-"
	if f.target != "" {
		shown = f.target
	}
	if toOutput {
		shown = "STDOUT"
	}
	if f.keeps && !toOutput && f.exists(shown) {
		if !f.quiet {
			f.say("File '%s' already there; not retrieving.\n\n", shown)
		}
		return succeeded
	}
	if f.resumes && !toOutput && f.exists(shown) {
		return f.giveUp() // the answer depends on the server
	}
	if f.target != "" && !toOutput {
		// This file is there before the download starts.
		if reason := f.refusal(shown); f.unclear || reason != "" {
			f.say("%s: %s\n", shown, reason)
			return f.fail(1)
		}
		if shown != "/dev/null" {
			full := f.s.full(shown)
			f.edit(file{path: full, mode: f.s.modeOf(full), modified: f.time(), hasText: true})
		}
	} else if !toOutput {
		for i := 1; f.exists(shown); i++ {
			if i > maxFetchTries {
				return f.giveUp()
			}
			shown = fmt.Sprintf("%s.%d", name, i)
		}
	}

	if verbose {
		f.say("--%s--  %s\n", f.started.UTC().Format(stamp), f.from.text)
	}
	if !f.from.isAddress && f.from.host != "localhost" {
		f.wait(minLatency)
		if verbose {
			f.say("Resolving %s (%s)... failed: Name or service not known.\n", f.from.host, f.from.host)
		}
		if !f.quiet {
			f.say("wget: unable to resolve host address '%s'\n", f.from.host)
		}
		return f.lost(shown)
	}
	where := net.JoinHostPort(f.from.host, f.from.port)
	if f.from.host == "localhost" {
		where = "localhost (localhost)|127.0.0.1|:" + f.from.port
		if verbose {
			f.say("Resolving localhost (localhost)... 127.0.0.1\n")
		}
	}
	if f.from.refuses || f.from.host == "localhost" {
		if !f.quiet {
			f.say("Connecting to %s... failed: Connection refused.\n", where)
		}
		return f.lost(shown)
	}
	if verbose {
		f.say("Connecting to %s... connected.\nHTTP request sent, awaiting response... ", where)
	}
	if toOutput && f.io.out.client {
		f.wait(f.total)
		if verbose {
			f.say("Read error (Connection reset by peer) in headers.\nGiving up.\n\n")
		}
		return f.fail(wgetNetwork)
	}
	if verbose {
		length := fmt.Sprint(f.size)
		if f.size >= 1024 {
			length += fmt.Sprintf(" (%s)", binarySize(float64(f.size), 10, 1))
		}
		f.say("200 OK\nLength: %s [%s]\n", length, f.from.contentType())
	}
	if f.target == "" {
		if reason := f.refusal(shown); f.unclear || reason != "" {
			f.wait(f.total - f.elapsed)
			if !f.quiet {
				f.say("%s: %s\n\nCannot write to '%s' (%s).\n", shown, reason, shown, reason)
			}
			return f.fail(wgetFile)
		}
	}
	f.wait(f.total)
	if toOutput {
		f.deliver()
	} else {
		f.store(shown)
	}
	finished := f.time().UTC().Format(stamp)
	if f.brief && !f.quiet {
		if toOutput {
			shown = "-"
		}
		f.say("%s URL:%s [%d/%d] -> \"%s\" [1]\n", finished, f.from.text, f.size, f.size, shown)
	}
	if !verbose {
		return succeeded
	}
	f.say("Saving to: '%s'\n\n%s\n\n", shown, f.progress(shown))
	saved := "'" + shown + "' saved"
	if toOutput {
		saved = "written to stdout"
	}
	f.say("%s (%s) - %s [%d/%d]\n\n", finished, wgetSpeed(f.speed()), saved, f.size, f.size)
	return succeeded
}

// lost ends a download of wget without a connection. A file of -O stays empty.
func (f *fetch) lost(name string) status {
	if f.target == "" {
		f.missing(name)
	}
	return f.fail(wgetNetwork)
}

// speed is in bytes per second.
func (f *fetch) speed() float64 { return float64(f.size) / f.elapsed.Seconds() }

// progress returns the last state of the bar, or the dots that wget shows
// without a terminal.
func (f *fetch) progress(name string) string {
	seconds := wgetSeconds(f.elapsed.Seconds())
	if f.s.interactive {
		speed := " --.-KB/s"
		if f.elapsed >= 150*time.Millisecond {
			number, unit := scaled(f.speed())
			speed = fmt.Sprintf("%9s", threeDigits(number)+unit)
		}
		return fmt.Sprintf("%-79s", fmt.Sprintf("%-19.19s 100%%[===================>] %7s %s    in %s", name, binarySize(float64(f.size), 1000, 2), speed, seconds+"s"))
	}
	const inRow = 50 // one dot for each kilobyte
	number, unit := scaled(f.speed())
	speed := fmt.Sprintf("%5s", threeDigits(number)+unit[:1])
	var rows []string
	dots := (f.size + 1023) / 1024
	for from := 0; from < dots; from += inRow {
		var row strings.Builder
		fmt.Fprintf(&row, "%6dK", from)
		for i := range inRow {
			if i%10 == 0 {
				row.WriteByte(' ')
			}
			if from+i < dots {
				row.WriteByte('.')
			} else {
				row.WriteByte(' ')
			}
		}
		if from+inRow >= dots {
			fmt.Fprintf(&row, "100%% %s=%ss", speed, seconds)
		} else {
			fmt.Fprintf(&row, "%3d%% %s 0s", min(99, (from+inRow)*1024*100/f.size), speed)
		}
		rows = append(rows, row.String())
	}
	return strings.Join(rows, "\n")
}

// scaled returns a speed with its unit.
func scaled(speed float64) (float64, string) {
	if speed >= 1<<20 {
		return speed / (1 << 20), "MB/s"
	}
	return speed / (1 << 10), "KB/s"
}

func threeDigits(number float64) string {
	switch {
	case number >= 99.95:
		return fmt.Sprintf("%.0f", number)
	case number >= 9.995:
		return fmt.Sprintf("%.1f", number)
	}
	return fmt.Sprintf("%.2f", number)
}

func wgetSpeed(speed float64) string {
	number, unit := scaled(speed)
	return threeDigits(number) + " " + unit
}

func wgetSeconds(seconds float64) string {
	switch {
	case seconds >= 9.95:
		return fmt.Sprintf("%.0f", seconds)
	case seconds >= 0.95:
		return fmt.Sprintf("%.1f", seconds)
	case seconds >= 0.001:
		return fmt.Sprintf("%.1g", seconds)
	}
	return "0.001"
}

// binarySize returns a size in kilobytes, with decimals below limit.
func binarySize(size, limit float64, decimals int) string {
	if size < 1024 {
		return fmt.Sprintf("%.0f", size)
	}
	size /= 1024
	if size >= limit {
		decimals = 0
	}
	return fmt.Sprintf("%.*fK", decimals, size)
}

func (f *fetch) busybox() status {
	name, toOutput := path.Join(f.directory, orDefault(f.from.name, "index.html")), f.target == "-"
	if f.target != "" {
		name = f.target
	}
	where := f.from.host
	if where == "localhost" {
		where = "127.0.0.1"
	}
	if !f.from.isAddress && f.from.host != "localhost" {
		f.wait(minLatency)
		f.say("wget: bad address '%s'\n", f.from.host)
		f.missing(name)
		return f.fail(1)
	}
	if !f.quiet {
		f.say("Connecting to %s (%s)\n", f.from.host, net.JoinHostPort(where, f.from.port))
	}
	if f.from.refuses || f.from.host == "localhost" {
		f.say("wget: can't connect to remote host (%s): Connection refused\n", where)
		f.missing(name)
		return f.fail(1)
	}
	f.wait(f.total)
	if f.from.secure && !f.quiet {
		f.say("wget: note: TLS certificate validation not implemented\n")
	}
	switch {
	case toOutput && f.io.out.client:
		f.say("wget: error getting response: Connection reset by peer\n")
		return f.fail(1)
	case toOutput:
	case f.resumes && f.exists(name):
		return f.giveUp()
	case f.target == "" && f.exists(name):
		f.say("wget: can't open '%s': File exists\n", name)
		return f.fail(1)
	default:
		if reason := f.refusal(name); f.unclear || reason != "" {
			f.say("wget: can't open '%s': %s\n", name, reason)
			return f.fail(1)
		}
	}
	size := fmt.Sprintf("%6d ", f.size)
	if f.size >= 100_000 {
		size = fmt.Sprintf("%5dk ", f.size/1024)
	}
	bar := func(name string) string {
		return fmt.Sprintf("%-20.20s 100%% |%s|%s 0:00:00 ETA\n", name, strings.Repeat("*", 32), size)
	}
	if toOutput {
		f.deliver()
		if !f.quiet {
			f.say("writing to stdout\n%swritten to stdout\n", bar("-"))
		}
		return succeeded
	}
	f.store(name)
	if !f.quiet {
		f.say("saving to '%s'\n%s'%s' saved\n", name, bar(path.Base(name)), name)
	}
	return succeeded
}

const curlHeader = "  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n" +
	"                                 Dload  Upload   Total   Spent    Left  Speed\n"

func (f *fetch) curl() status {
	name := f.target
	if f.named {
		if name = f.from.name; name == "" {
			return f.giveUp()
		}
		name, _, _ = strings.Cut(name, "?")
	}
	toOutput := name == "" || name == "-"
	// The meter would disturb the content on a terminal.
	meter := !f.quiet && !(toOutput && f.io.out.client && f.s.interactive)
	failure := func(code int, format string, values ...any) status {
		if meter && !f.bar {
			f.say("%s%s\n", curlHeader, f.meter(0, 0))
		}
		if !f.quiet || f.showsErrors {
			f.say("curl: (%d) "+format+"\n", append([]any{code}, values...)...)
		}
		return f.fail(code)
	}
	switch {
	case f.from.refuses, f.from.host == "localhost":
		f.missing(name)
		return failure(curlConnect, "Failed to connect to %s port %s: Connection refused", f.from.host, f.from.port)
	case !f.from.isAddress:
		f.wait(minLatency)
		f.missing(name)
		return failure(curlResolve, "Could not resolve host: %s", f.from.host)
	}
	f.wait(f.total)
	if toOutput && f.io.out.client {
		return failure(curlReceive, "Recv failure: Connection reset by peer")
	}
	if !toOutput {
		if reason := f.refusal(name); f.unclear || reason != "" {
			if !f.quiet {
				f.say("Warning: Failed to create the file %s: %s\n", name, reason)
			}
			return failure(curlWrite, "Failure writing output to destination")
		}
	}
	switch {
	case !meter:
	case f.bar:
		f.say("%s 100.0%%\n", strings.Repeat("#", 72))
	default:
		f.say("%s", curlHeader)
		if !f.s.interactive {
			f.say("%s\r", f.meter(0, 0)) // a terminal does not show it any more
		}
		f.say("%s\n", f.meter(f.size, int(float64(f.size)/f.total.Seconds())))
	}
	if toOutput {
		f.deliver()
	} else {
		f.store(name)
	}
	return succeeded
}

// meter returns a line below curlHeader.
func (f *fetch) meter(size, speed int) string {
	short := func(number int) string {
		if number < 100_000 {
			return fmt.Sprintf("%5d", number)
		}
		return fmt.Sprintf("%4dk", number/1024)
	}
	percent, spent, current := 0, "--:--:--", 0
	if size > 0 {
		percent, current = 100, speed+speed*rand.IntN(3)/1000
		if f.total >= time.Second {
			spent = fmt.Sprintf("%2d:%02d:%02d", 0, 0, int(f.total.Seconds()))
		}
	}
	return fmt.Sprintf("%3d %s  %3d %s    0     0  %s      0 %s %s --:--:-- %s", percent, short(size), percent, short(size), short(speed),
		spent, spent, short(current))
}
