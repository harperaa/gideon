package persona

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Live fills the variables that change while a service runs: the clock of the
// decoy host, {{.Clock.X}}, and the request that is answered, {{.Request.X}}.
//
// Every time on that clock follows from the install seed and the current time
// alone. It never depends on when the process started, so neither a value nor a
// restart shows that. A nil Live belongs to a service without a persona.
type Live struct {
	install string
	fqdn    string
	os      string
}

// Live returns the live variables of the persona. It is nil for a nil persona.
func (p *Persona) Live() *Live {
	if p == nil {
		return nil
	}
	return &Live{install: p.Install, fqdn: p.FQDN, os: p.OS}
}

// Request is what a reply may repeat of the request it answers.
type Request struct {
	// Host and Port come from ParseHost, and are safe in every reply.
	Host string
	Port int
}

const (
	maxHostLength  = 253
	maxLabelLength = 63
)

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ParseHost reads the Host header of a client. The result contains only a host
// name or an IP address. Everything else, such as markup, control characters or
// a name that is too long, gives the name of the decoy host instead.
func (l *Live) ParseHost(header string, tls bool) Request {
	request := Request{Port: 80, Host: "localhost"}
	if tls {
		request.Port = 443
	}
	if l != nil {
		request.Host = l.fqdn
	}
	// The longest form is a name, a colon and a port.
	if header == "" || len(header) > maxHostLength+6 {
		return request
	}

	host, port, hasPort := header, "", false
	if strings.HasPrefix(header, "[") {
		address, rest, closed := strings.Cut(header[1:], "]")
		ip, err := netip.ParseAddr(address)
		if !closed || err != nil || !ip.Is6() || ip.Zone() != "" || rest != "" && !strings.HasPrefix(rest, ":") {
			return request
		}
		host, port, hasPort = "["+ip.String()+"]", strings.TrimPrefix(rest, ":"), rest != ""
	} else {
		host, port, hasPort = strings.Cut(header, ":")
		host = strings.ToLower(host)
		if !isHostName(host) {
			return request
		}
	}
	number := request.Port
	if hasPort {
		var err error
		if number, err = strconv.Atoi(port); err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
			return request
		}
	}
	return Request{Host: host, Port: number}
}

// isHostName also accepts IPv4 addresses.
func isHostName(host string) bool {
	if host == "" || len(host) > maxHostLength {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) > maxLabelLength || !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// LiveUse says which live variables a text has.
type LiveUse struct{ Clock, Request, Reply bool }

// Any reports whether there is one.
func (u LiveUse) Any() bool { return u.Clock || u.Request || u.Reply }

// livePattern matches the variables that Persona.Render has checked and kept.
var livePattern = regexp.MustCompile(`\{\{\s*\.(Clock|Request|Reply)\.([A-Za-z][A-Za-z0-9_.]*)\s*\}\}`)

// UsesLive reports the live variables of a text.
func UsesLive(text string) (use LiveUse) {
	if !strings.Contains(text, "{{") {
		return use
	}
	for _, match := range livePattern.FindAllStringSubmatch(text, -1) {
		switch match[1] {
		case "Clock":
			use.Clock = true
		case "Request":
			use.Request = true
		case "Reply":
			use.Reply = true
		}
	}
	return use
}

// Render replaces the live variables in text, which must come from the
// configuration and never from a client. request is nil outside of HTTP.
func (l *Live) Render(text string, now time.Time, request *Request) string {
	if l == nil || !strings.Contains(text, "{{") {
		return text
	}
	usesReply := false
	text = livePattern.ReplaceAllStringFunc(text, func(variable string) string {
		match := livePattern.FindStringSubmatch(variable)
		var value string
		switch match[1] {
		case "Clock":
			// Unknown names were refused when the configuration was loaded.
			value, _ = l.clock(match[2], now)
		case "Request":
			value = request.value(match[2])
		case "Reply":
			usesReply = true
			return variable
		}
		return value
	})
	if !usesReply {
		return text
	}
	// The length does not depend on itself: it counts only what follows the
	// first line, without the last line break.
	_, payload, _ := strings.Cut(text, "\n")
	length := strconv.Itoa(len(strings.TrimSuffix(payload, "\r\n")))
	return livePattern.ReplaceAllLiteralString(text, length)
}

func (r *Request) value(name string) string {
	switch {
	case r == nil:
		return ""
	case name == "Port":
		return strconv.Itoa(r.Port)
	}
	return r.Host
}

// checkLive returns an error for a live variable that does not exist.
func checkLive(namespace, name string) error {
	switch namespace {
	case "Request":
		if name == "Host" || name == "Port" {
			return nil
		}
		return fmt.Errorf("unknown variable {{.Request.%s}}, available: Host, Port", name)
	case "Reply":
		if name == "BulkLength" {
			return nil
		}
		return fmt.Errorf("unknown variable {{.Reply.%s}}, available: BulkLength", name)
	}
	_, err := (&Live{}).clock(name, time.Unix(0, 0))
	return err
}

const day = 24 * time.Hour

// recurring returns the latest time of a series that is at least minAge ago.
// The distance of the series is from period to 1.5 times period.
func (l *Live) recurring(label string, now time.Time, minAge, period time.Duration) time.Time {
	seconds := int64(period / time.Second)
	step := between(l.install, "period/"+label, seconds, seconds*3/2)
	phase := between(l.install, "phase/"+label, 0, step-1)
	limit := now.Add(-minAge).Unix()
	return time.Unix(limit-((limit-phase)%step+step)%step, 0).UTC()
}

// boot is when the decoy host started. It restarts every few months.
func (l *Live) boot(now time.Time) time.Time {
	return l.recurring("boot", now, 20*time.Minute, 60*day)
}

// service is when a service on the decoy host started.
func (l *Live) service(now time.Time) time.Time {
	return l.boot(now).Add(time.Duration(between(l.install, "service", 6, 48)) * time.Second)
}

// setup is when the decoy host was installed.
func (l *Live) setup(now time.Time) time.Time {
	return l.recurring("setup", now, 200*day, 900*day)
}

// File is when a file changed last. A file without a label shares one.
func (l *Live) File(label string, now time.Time) time.Time {
	return l.recurring("file/"+label, now, 9*day, 240*day)
}

// job is a nightly or weekly job that ended before now.
type job struct{ start, end time.Time }

// jobMargin is longer than every job.
const jobMargin = 15 * time.Minute

// nightly returns the job that ran back nights before the latest one.
func (l *Live) nightly(now time.Time, back int) job {
	minute := time.Duration(between(l.install, "nightly", 35, 290)) * time.Minute
	return l.jobAt(now, minute, func(time.Time) bool { return true }, back)
}

func (l *Live) weekly(now time.Time) job {
	minute := time.Duration(between(l.install, "weekly", 35, 290)) * time.Minute
	weekday := time.Weekday(between(l.install, "weekday", 0, 6))
	return l.jobAt(now, minute, func(date time.Time) bool { return date.Weekday() == weekday }, 0)
}

func (l *Live) jobAt(now time.Time, minute time.Duration, onDay func(time.Time) bool, back int) job {
	date := now.UTC().Truncate(day)
	if date.Add(minute + jobMargin).After(now) {
		date = date.AddDate(0, 0, -1)
	}
	for !onDay(date) {
		date = date.AddDate(0, 0, -1)
	}
	date = date.AddDate(0, 0, -back)
	name := date.Format(time.DateOnly)
	start := date.Add(minute + time.Duration(between(l.install, "job/"+name, 1, 50))*time.Second)
	return job{start: start, end: start.Add(time.Duration(between(l.install, "duration/"+name, 90, 600)) * time.Second)}
}

// Day names the current state of the dates that change at night. A tree of
// files that uses them stays valid while it is the same.
func (l *Live) Day(now time.Time) string {
	if l == nil {
		return ""
	}
	return l.nightly(now, 0).start.Format(time.DateOnly) + l.weekly(now).start.Format(time.DateOnly)
}

// Between returns a number from low to high for a label.
func (l *Live) Between(label string, low, high int64) int64 {
	if l == nil {
		return low
	}
	return between(l.install, label, low, high)
}

// Salt makes generated content different for every installation.
func (l *Live) Salt() string {
	if l == nil {
		return ""
	}
	id := digest(l.install, "content", "")
	return string(id[:])
}

// clockValues are the names after {{.Clock.}}, besides jobs and files.
var clockValues = map[string]func(l *Live, now time.Time) string{
	// The decoy host.
	"Uptime":        func(l *Live, now time.Time) string { return uptimeText(now.Sub(l.boot(now))) },
	"UptimeLong":    func(l *Live, now time.Time) string { return uptimeLong(now.Sub(l.boot(now))) },
	"UptimeRounded": func(l *Live, now time.Time) string { return uptimeRounded(now.Sub(l.boot(now))) },
	"UptimeSeconds": func(l *Live, now time.Time) string { return seconds(now.Sub(l.boot(now))) },
	"BootUnix":      func(l *Live, now time.Time) string { return fmt.Sprint(l.boot(now).Unix()) },
	"BootListed":    func(l *Live, now time.Time) string { return listed(l.boot(now), now) },
	"BootStart": func(l *Live, now time.Time) string {
		if boot := l.boot(now); now.Sub(boot) >= day {
			return boot.Format("Jan02")
		}
		return l.boot(now).Format("15:04")
	},
	// A service that started with the host.
	"ServiceSeconds": func(l *Live, now time.Time) string { return seconds(now.Sub(l.service(now))) },
	"ServiceDays":    func(l *Live, now time.Time) string { return fmt.Sprint(int(now.Sub(l.service(now)) / day)) },
	// The installation of the host.
	"SetupUnix":   func(l *Live, now time.Time) string { return fmt.Sprint(l.setup(now).Unix()) },
	"SetupListed": func(l *Live, now time.Time) string { return listed(l.setup(now), now) },
	"SetupTime":   func(l *Live, now time.Time) string { return l.setup(now).Format("2006-01-02T15:04:05") },
	// Now.
	"Time":   func(_ *Live, now time.Time) string { return now.UTC().Format(time.TimeOnly) },
	"Login":  func(_ *Live, now time.Time) string { return now.UTC().Add(-3 * time.Minute).Format("15:04") },
	"Unix":   func(_ *Live, now time.Time) string { return fmt.Sprint(now.Unix()) },
	"Millis": func(_ *Live, now time.Time) string { return now.UTC().Format("2006-01-02T15:04:05.000+00:00") },
}

func (l *Live) clock(name string, now time.Time) (string, error) {
	if value, found := clockValues[name]; found {
		return value(l, now), nil
	}
	group, field, _ := strings.Cut(name, ".")
	var current job
	switch group {
	case "File":
		if field != "" && !strings.Contains(field, ".") {
			return l.File(field, now).Format(time.RFC3339), nil
		}
		return "", fmt.Errorf("variable {{.Clock.%s}} needs one label, such as {{.Clock.File.readme}}", name)
	case "Nightly":
		current = l.nightly(now, 0)
	case "Nightly1":
		current = l.nightly(now, 1)
	case "Nightly2":
		current = l.nightly(now, 2)
	case "Weekly":
		current = l.weekly(now)
	}
	if !current.start.IsZero() {
		switch field {
		case "Date":
			return current.start.Format(time.DateOnly), nil
		case "Start":
			return current.start.Format(time.RFC3339), nil
		case "End":
			return current.end.Format(time.RFC3339), nil
		}
		return "", fmt.Errorf("unknown variable {{.Clock.%s}}, available here: Date, Start, End", name)
	}
	names := append(slices.Sorted(maps.Keys(clockValues)), "File", "Nightly", "Nightly1", "Nightly2", "Weekly")
	return "", fmt.Errorf("unknown variable {{.Clock.%s}}, available: %s", name, strings.Join(names, ", "))
}

func seconds(d time.Duration) string { return fmt.Sprint(int64(d / time.Second)) }

// uptimeText is the part of the output of uptime and w between "up" and the
// number of users.
func uptimeText(d time.Duration) string {
	days, hours, minutes := int(d/day), int(d/time.Hour)%24, int(d/time.Minute)%60
	text := fmt.Sprintf("%2d:%02d", hours, minutes)
	if hours == 0 {
		text = fmt.Sprintf("%d min", minutes)
	}
	switch days {
	case 0:
		return text
	case 1:
		return "1 day, " + text
	}
	return fmt.Sprintf("%d days, %s", days, text)
}

// uptimeLong is how Apache writes it on its status page.
func uptimeLong(d time.Duration) string {
	var parts []string
	for _, unit := range []struct {
		name string
		n    int
	}{{"day", int(d / day)}, {"hour", int(d/time.Hour) % 24}, {"minute", int(d/time.Minute) % 60}, {"second", int(d/time.Second) % 60}} {
		switch {
		case unit.n == 1:
			parts = append(parts, "1 "+unit.name)
		case unit.n > 1:
			parts = append(parts, fmt.Sprintf("%d %ss", unit.n, unit.name))
		}
	}
	return strings.Join(parts, " ")
}

// uptimeRounded is how Docker writes it.
func uptimeRounded(d time.Duration) string {
	switch hours := int(d / time.Hour); {
	case hours < 1:
		return fmt.Sprintf("%d minutes", int(d/time.Minute))
	case hours == 1:
		return "About an hour"
	case hours < 48:
		return fmt.Sprintf("%d hours", hours)
	case hours < 24*14:
		return fmt.Sprintf("%d days", hours/24)
	case hours < 24*60:
		return fmt.Sprintf("%d weeks", hours/24/7)
	default:
		return fmt.Sprintf("%d months", hours/24/30)
	}
}

// listed is how "ls -l" writes a time.
func listed(t, now time.Time) string {
	if now.Sub(t) < 180*day {
		return t.Format("Jan _2 15:04")
	}
	return t.Format("Jan _2  2006")
}
