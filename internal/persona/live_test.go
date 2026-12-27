package persona

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var liveNow = time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC)

// installed returns the implicit persona of an installation.
func installed(t *testing.T, seed uint64) *Persona {
	t.Helper()
	template, err := TemplateFor(DefaultTemplate)
	require.NoError(t, err)
	profile := Invent(picker(seed), template)
	profile.Network = "10.1.2.0/24"
	profile.Install = fmt.Sprintf("install-%d", seed)
	p, err := ImplicitFor(profile)
	require.NoError(t, err)
	return p
}

func TestInstallVariables(t *testing.T) {
	first, second := installed(t, 1), installed(t, 2)
	network := netip.MustParsePrefix(first.Network)
	addresses := map[string]bool{}
	for variable, pattern := range map[string]string{
		"UUID.docker":     `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
		"Hex12.x":         `^[0-9a-f]{12}$`,
		"Hex32.x":         `^[0-9a-f]{32}$`,
		"Hex40.x":         `^[0-9a-f]{40}$`,
		"Hex64.x":         `^[0-9a-f]{64}$`,
		"PID.redis":       `^[0-9]{3,4}$`,
		"Digits4.x":       `^[1-9][0-9]{3}$`,
		"PodSuffix.x":     `^[a-z0-9]{9}-[a-z0-9]{5}$`,
		"Host.unknown":    `^[a-z0-9-]*unknown[a-z0-9-]*$`,
		"NetBIOS.desktop": `^[A-Z0-9-]{1,15}$`,
		"Password.db":     `^[A-Z][a-z]+-[0-9A-Za-z]{16}-example$`,
		"IP.self":         `^10\.1\.2\.[0-9]+$`,
		"IP.admin":        `^10\.1\.2\.[0-9]+$`,
		"IP.db":           `^10\.1\.2\.[0-9]+$`,
		"IP.gateway":      `^10\.1\.2\.1$`,
		"IP.broadcast":    `^10\.1\.2\.255$`,
	} {
		text := "{{.Install." + variable + "}}"
		value, err := first.Render(text)
		require.NoError(t, err, text)
		assert.Regexp(t, pattern, value, text)
		again, err := installed(t, 1).Render(text)
		require.NoError(t, err)
		assert.Equal(t, value, again, "a restart changes nothing")
		if strings.HasPrefix(variable, "IP.") {
			assert.True(t, network.Contains(netip.MustParseAddr(value)))
			assert.False(t, addresses[value], "every role has its own address")
			addresses[value] = true
			continue
		}
		other, err := second.Render(text)
		require.NoError(t, err)
		assert.NotEqual(t, value, other, text)
	}

	picked := map[string]bool{}
	for seed := range uint64(60) {
		value, err := installed(t, seed).Render("{{.Install.Pick.a_b_c}}")
		require.NoError(t, err)
		picked[value] = true
	}
	assert.Equal(t, []string{"a", "b", "c"}, slices.Sorted(maps.Keys(picked)))

	for _, text := range []string{
		"{{.Install.Nope.x}}", "{{.Install.UUID}}", "{{.Install.UUID.a.b}}", "{{.Install.IP.nope}}", "{{.Install.UUID.x | upper}}",
		"{{.Clock.Nope}}", "{{.Clock.File}}", "{{.Clock.Nightly.Nope}}", "{{.Request.Path}}", "{{.Reply.Nope}}",
	} {
		_, err := first.Render(text)
		assert.Error(t, err, text)
	}
}

func TestOnHost_Address(t *testing.T) {
	p := installed(t, 1)
	address := func(p *Persona, role string) string {
		value, err := p.Render("{{.Install.IP." + role + "}}")
		require.NoError(t, err)
		return value
	}
	used := map[string]bool{}
	for _, role := range addressRoles {
		used[address(p, role)] = true
	}
	bastion := p.OnRole("bastion")
	assert.False(t, used[address(bastion, "self")], "another host has its own address")
	assert.Equal(t, address(bastion, "self"), address(installed(t, 1).OnRole("bastion"), "self"))
	assert.Equal(t, address(p, "db"), address(bastion, "db"), "the other hosts stay where they are")
	assert.Equal(t, address(p, "db"), address(p.OnRole("db"), "self"))

	assert.Same(t, p, p.OnRole(p.HostRole))
	assert.Same(t, p, p.OnHost(p.FQDN))
	assert.Equal(t, bastion.Hostname, p.OnHost(bastion.FQDN).Hostname)
	assert.NotEqual(t, p.Hostname, bastion.Hostname, "p itself is not changed")
}

// Every persona gives every value that the shipped services use.
func TestSoftware_IsComplete(t *testing.T) {
	for _, name := range Names() {
		p, err := Load(name, "", nil)
		require.NoError(t, err)
		for key := range p.software() {
			value, err := p.Render("{{.Persona.Software." + key + "}}")
			require.NoError(t, err)
			if strings.HasSuffix(key, "Built") {
				_, err := time.Parse(time.RFC3339, value)
				assert.NoError(t, err, key)
				continue
			}
			assert.NotContains(t, value, ":", "a header value: %s", key)
		}
		uname, err := p.Render("{{.Persona.Kernel.Uname}}")
		require.NoError(t, err)
		assert.Regexp(t, `^Linux `+regexp.QuoteMeta(p.Hostname)+` \d+\.\d+\.\S+ #\d+.* x86_64 GNU/Linux$`, uname, name)
	}
}

func TestEscapedTexts(t *testing.T) {
	p, err := Load("startup", "", []byte(`company: "A & B <i>'s \"C\""`))
	require.NoError(t, err)
	html, err := p.Render("{{.Persona.HTML.Company}}")
	require.NoError(t, err)
	assert.False(t, strings.ContainsAny(html, `<>"'`), html)
	json, err := p.Render("{{.Persona.JSON.Company}}")
	require.NoError(t, err)
	assert.NotContains(t, strings.ReplaceAll(json, `\"`, ""), `"`)
	assert.NotContains(t, json, "'")
}

func TestLive_UptimeGrows(t *testing.T) {
	live := installed(t, 1).Live()
	uptime := func(now time.Time) int {
		value, err := strconv.Atoi(live.Render("{{.Clock.UptimeSeconds}}", now, nil))
		require.NoError(t, err)
		return value
	}
	first := uptime(liveNow)
	assert.GreaterOrEqual(t, first, 20*60)
	assert.LessOrEqual(t, first, 91*24*3600)

	// It grows with the clock, apart from a restart of the host every few
	// months, and a new process continues where the old one was.
	restarts := 0
	for i := range 400 {
		now := liveNow.Add(time.Duration(i) * 24 * time.Hour)
		value, next := uptime(now), uptime(now.Add(90*time.Second))
		if next != value+90 {
			restarts++
		}
		assert.Equal(t, value, uptime(now))
	}
	assert.LessOrEqual(t, restarts, 1)

	other := installed(t, 2).Live()
	assert.NotEqual(t, live.Render("{{.Clock.BootUnix}}", liveNow, nil), other.Render("{{.Clock.BootUnix}}", liveNow, nil))
}

func TestLive_Clock(t *testing.T) {
	for seed := range uint64(40) {
		live := installed(t, seed).Live()
		for i := range 30 {
			now := liveNow.Add(time.Duration(i) * 7 * time.Hour)
			at := func(name string) time.Time {
				value, err := time.Parse(time.RFC3339, live.Render("{{.Clock."+name+"}}", now, nil))
				require.NoError(t, err)
				return value
			}
			for _, name := range []string{"Nightly", "Nightly1", "Nightly2", "Weekly"} {
				assert.True(t, at(name+".Start").Before(at(name+".End")))
				assert.True(t, at(name+".End").Before(now), name)
				assert.Equal(t, at(name+".Start").Format(time.DateOnly), live.Render("{{.Clock."+name+".Date}}", now, nil))
			}
			assert.WithinDuration(t, now, at("Nightly.Start"), 49*time.Hour)
			assert.True(t, at("Nightly2.End").Before(at("Nightly1.Start")))
			assert.True(t, at("Nightly1.End").Before(at("Nightly.Start")))
			assert.True(t, at("File.readme").Before(now.Add(-8*24*time.Hour)))
			assert.True(t, live.setup(now).Before(live.boot(now)))
			assert.False(t, live.service(now).After(now))
		}
	}
	for name := range clockValues {
		assert.NotEmpty(t, installed(t, 1).Live().Render("{{.Clock."+name+"}}", liveNow, nil), name)
	}
}

func TestUptimeText(t *testing.T) {
	for d, want := range map[time.Duration][3]string{
		25 * time.Minute:              {"25 min", "25 minutes", "25 minutes"},
		4*time.Hour + 5*time.Minute:   {" 4:05", "4 hours 5 minutes", "4 hours"},
		25*time.Hour + 61*time.Second: {"1 day,  1:01", "1 day 1 hour 1 minute 1 second", "25 hours"},
		76*time.Hour + 15*time.Minute: {"3 days,  4:15", "3 days 4 hours 15 minutes", "3 days"},
		30 * 24 * time.Hour:           {"30 days, 0 min", "30 days", "4 weeks"},
	} {
		assert.Equal(t, want, [3]string{uptimeText(d), uptimeLong(d), uptimeRounded(d)})
	}
}

func TestParseHost(t *testing.T) {
	live := installed(t, 1).Live()
	decoy := installed(t, 1).FQDN
	for header, want := range map[string]Request{
		"www.corp.test":            {"www.corp.test", 80},
		"WWW.Corp.Test:8080":       {"www.corp.test", 8080},
		"198.51.100.7":             {"198.51.100.7", 80},
		"198.51.100.7:81":          {"198.51.100.7", 81},
		"[2001:DB8::1]:8443":       {"[2001:db8::1]", 8443},
		"[2001:db8::1]":            {"[2001:db8::1]", 80},
		strings.Repeat("a", 63):    {strings.Repeat("a", 63), 80},
		"":                         {decoy, 80},
		strings.Repeat("a", 64):    {decoy, 80},
		strings.Repeat("a.", 200):  {decoy, 80},
		"a\r\nSet-Cookie: x=1":     {decoy, 80},
		"a\nb":                     {decoy, 80},
		"a\n":                      {decoy, 80},
		"a\x00b":                   {decoy, 80},
		"<script>alert()</script>": {decoy, 80},
		`"><b>`:                    {decoy, 80},
		"a b":                      {decoy, 80},
		"a_b":                      {decoy, 80},
		"a..b":                     {decoy, 80},
		"-a":                       {decoy, 80},
		"a-":                       {decoy, 80},
		"user@host":                {decoy, 80},
		"host/path":                {decoy, 80},
		"host:":                    {decoy, 80},
		"host:0":                   {decoy, 80},
		"host:080":                 {decoy, 80},
		"host:+80":                 {decoy, 80},
		"host:65536":               {decoy, 80},
		"host:80<b>":               {decoy, 80},
		"[fe80::1%25eth0]":         {decoy, 80},
		"[<b>]":                    {decoy, 80},
		"[::1":                     {decoy, 80},
		"[::1]x":                   {decoy, 80},
		"{{.Persona.Company}}":     {decoy, 80},
		"bücher.test":              {decoy, 80},
	} {
		assert.Equal(t, want, live.ParseHost(header, false), "%q", header)
	}
	assert.Equal(t, Request{"a", 443}, live.ParseHost("a", true))
	assert.Equal(t, Request{"localhost", 443}, (*Live)(nil).ParseHost("<", true))
}

func TestLive_Render(t *testing.T) {
	live := installed(t, 1).Live()
	request := &Request{Host: "a.test", Port: 81}
	assert.Equal(t, "at a.test Port 81", live.Render("at {{.Request.Host}} Port {{ .Request.Port }}", liveNow, request))
	assert.Equal(t, "04:05:06", live.Render("{{.Clock.Time}}", liveNow, nil))
	assert.Equal(t, "{{ other }}", live.Render("{{ other }}", liveNow, request))
	assert.Equal(t, "{{.Clock.Time}}", (*Live)(nil).Render("{{.Clock.Time}}", liveNow, nil))

	reply := live.Render("${{.Reply.BulkLength}}\r\nuptime:{{.Clock.UptimeSeconds}}\r\n\r\n", liveNow, nil)
	header, payload, _ := strings.Cut(reply, "\r\n")
	assert.Equal(t, fmt.Sprintf("$%d", len(payload)-2), header)

	assert.Equal(t, LiveUse{Clock: true, Request: true, Reply: true}, UsesLive("{{.Clock.Time}}{{.Request.Host}}{{.Reply.BulkLength}}"))
	assert.False(t, UsesLive("{{.Persona.Company}}").Any())
}
