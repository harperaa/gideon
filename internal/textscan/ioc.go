// Package textscan finds indicators, printable strings and encoded layers in
// untrusted text. It only looks at bytes in memory: it never resolves, fetches
// or executes anything it finds.
package textscan

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kinds of indicator.
const (
	KindURL    = "url"
	KindIP     = "ip"
	KindDomain = "domain"
	KindWallet = "wallet"
	KindEmail  = "email"
)

// IOC is an indicator found in text. Value is defanged.
type IOC struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// All patterns are RE2, so matching time is linear in the input.
var (
	urlPattern    = regexp.MustCompile(`(?i)\b(?:https?|ftps?|tftp|sftp|wss?|stratum\+(?:tcp|ssl))://[^\s"'<>\\^` + "`" + `{}|\x00-\x1f\x7f]{3,1000}`)
	ipv4Pattern   = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Pattern   = regexp.MustCompile(`(?i)\b[23][0-9a-f]{3}:[0-9a-f:]{2,34}[0-9a-f:]`)
	domainPattern = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	emailPattern  = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)

	walletPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`),
		regexp.MustCompile(`\bbc1[02-9ac-hj-np-z]{11,71}\b`),
		regexp.MustCompile(`\b[48][1-9A-HJ-NP-Za-km-z]{94}\b`),
		regexp.MustCompile(`\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b`),
	}

	schemePattern = regexp.MustCompile(`(?i)\b(https?|ftps?)://`)
)

// domainTLDs are the endings that make a dotted name count as a domain. The
// list is short on purpose: file names and code such as "run.sh", "a.pl" or
// "self.id" would match a complete one. Hosts inside URLs are found whatever
// their ending.
var domainTLDs = func() map[string]bool {
	set := make(map[string]bool)
	for _, tld := range strings.Fields(`com net org info biz io co ru su cn top xyz
		site online club shop live pro dev app cc tv pw ws tk ml ga cf gq us uk de
		fr nl eu it es ua br jp kr vn ir tr ro cz se fi ch ca au
		link click cloud space website tech store fun icu vip work onion example
		test invalid bit`) {
		set[tld] = true
	}
	return set
}()

// Extract returns the distinct indicators in text, at most limit of them, in
// the order URLs, wallets, IP addresses, domains.
func Extract(text string, limit int) []IOC {
	var found []IOC
	seen := make(map[IOC]bool)
	add := func(kind, value string) bool {
		if len(found) >= limit {
			return false
		}
		ioc := IOC{Type: kind, Value: value}
		if !seen[ioc] {
			seen[ioc] = true
			found = append(found, ioc)
		}
		return true
	}
	extract(text, add)
	return found
}

// Groups collects distinct indicators by kind. Each kind has a limit of its own,
// so that many of one kind cannot push out the others.
type Groups struct {
	limit  int
	seen   map[IOC]bool
	values map[string][]string
}

// NewGroups returns an empty collection that keeps at most limit values of each
// kind.
func NewGroups(limit int) *Groups {
	return &Groups{limit: limit, seen: make(map[IOC]bool), values: make(map[string][]string)}
}

// Add collects the indicators in text, and also e-mail addresses, which Extract
// leaves out.
func (g *Groups) Add(text string) {
	add := func(kind, value string) bool {
		ioc := IOC{Type: kind, Value: value}
		if len(g.values[kind]) < g.limit && !g.seen[ioc] {
			g.seen[ioc] = true
			g.values[kind] = append(g.values[kind], value)
		}
		// Text full of one kind can still contain another one.
		return true
	}
	extract(text, add)
	scan(text, emailPattern, func(match string) bool {
		if !isDomain(match) {
			return true
		}
		name, host, _ := strings.Cut(match, "@")
		return add(KindEmail, name+"@"+defangHost(strings.ToLower(host)))
	})
}

// Values returns what was collected of one kind, in the order it was found.
func (g *Groups) Values(kind string) []string {
	return g.values[kind]
}

// extract calls add for each indicator in text. The scan for a kind of
// indicator ends when add returns false.
func extract(text string, add func(kind, value string) bool) {
	scan(text, urlPattern, func(match string) bool {
		match = trimURL(match)
		if !add(KindURL, defangURL(match)) {
			return false
		}
		host := hostOf(match)
		if addr, err := netip.ParseAddr(host); err == nil {
			return !usableIP(addr) || add(KindIP, defangHost(host))
		}
		return !strings.Contains(host, ".") || add(KindDomain, defangHost(strings.ToLower(host)))
	})
	for _, pattern := range walletPatterns {
		scan(text, pattern, func(match string) bool {
			return !looksRandom(match) || add(KindWallet, match)
		})
	}
	for _, pattern := range []*regexp.Regexp{ipv4Pattern, ipv6Pattern} {
		scan(text, pattern, func(match string) bool {
			addr, err := netip.ParseAddr(match)
			return err != nil || !usableIP(addr) || add(KindIP, defangHost(match))
		})
	}
	scan(text, domainPattern, func(match string) bool {
		return !isDomain(match) || add(KindDomain, defangHost(strings.ToLower(match)))
	})
}

// scan calls yield for each match, one at a time so that text full of matches
// needs no memory for them, until yield returns false.
func scan(text string, pattern *regexp.Regexp, yield func(string) bool) {
	for text != "" {
		loc := pattern.FindStringIndex(text)
		if loc == nil || !yield(text[loc[0]:loc[1]]) {
			return
		}
		text = text[loc[1]:]
	}
}

func trimURL(url string) string {
	return strings.TrimRight(url, ".,;:!?)]")
}

func hostOf(url string) string {
	_, rest, _ := strings.Cut(url, "://")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if strings.HasPrefix(rest, "[") {
		host, _, _ := strings.Cut(rest[1:], "]")
		return host
	}
	host, _, _ := strings.Cut(rest, ":")
	return host
}

func isDomain(name string) bool {
	return domainTLDs[strings.ToLower(name[strings.LastIndexByte(name, '.')+1:])]
}

func usableIP(addr netip.Addr) bool {
	return !addr.IsUnspecified() && !addr.IsLoopback() && !addr.IsMulticast()
}

// looksRandom filters runs of one repeated character class out of the wallet
// matches, such as long numbers.
func looksRandom(value string) bool {
	return strings.ContainsAny(value, "0123456789") && strings.IndexFunc(value, unicode.IsLetter) >= 0
}

func defangHost(host string) string {
	if strings.Contains(host, ":") {
		return strings.ReplaceAll(host, ":", "[:]")
	}
	return strings.ReplaceAll(host, ".", "[.]")
}

func defangURL(url string) string {
	scheme, rest, _ := strings.Cut(url, "://")
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	host, path := rest[:end], rest[end:]

	separator := "://"
	switch strings.ToLower(scheme) {
	case "http":
		scheme = "hxxp"
	case "https":
		scheme = "hxxps"
	case "ftp":
		scheme = "fxp"
	case "ftps":
		scheme = "fxps"
	default:
		separator = "[://]"
	}
	// A path can contain another URL.
	return scheme + separator + strings.ReplaceAll(host, ".", "[.]") + defangSchemes(path)
}

func defangSchemes(text string) string {
	return schemePattern.ReplaceAllStringFunc(text, func(match string) string {
		return strings.TrimSuffix(match, "://") + "[://]"
	})
}

// Defang rewrites the URLs, IP addresses and domains in text so that no tool
// turns them into links: "http://a.example/" becomes "hxxp://a[.]example/". It
// leaves text that is already defanged as it is.
func Defang(text string) string {
	text = urlPattern.ReplaceAllStringFunc(text, defangURL)
	text = defangSchemes(text)
	text = ipv4Pattern.ReplaceAllStringFunc(text, defangHost)
	return domainPattern.ReplaceAllStringFunc(text, func(match string) string {
		if !isDomain(match) {
			return match
		}
		return defangHost(match)
	})
}

var refanger = strings.NewReplacer(
	"[://]", "://", "[.]", ".", "[:]", ":", "(.)", ".",
	"hxxps://", "https://", "hxxp://", "http://",
	"fxps://", "ftps://", "fxp://", "ftp://",
)

// Refang undoes Defang. Use it only to compare indicators.
func Refang(text string) string {
	return refanger.Replace(text)
}

// Clean makes untrusted text safe to display: control, formatting and invalid
// characters other than newline and tab become U+FFFD, carriage returns are
// removed, and the result is cut to at most maxBytes.
func Clean(text string, maxBytes int) string {
	var out strings.Builder
	for _, r := range text {
		if r == '\r' {
			continue
		}
		if r != '\n' && r != '\t' && !unicode.IsPrint(r) {
			r = utf8.RuneError
		}
		if out.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}
