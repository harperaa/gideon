package parser

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const stagedHTTP = `
apiVersion: "v1"
protocol: "http"
address: ":8080"
sessionCookie: "app_session"
commands:
  - regex: "^/login$"
    handler: "login"
    stage: "credential"
  - regex: "^/$"
    handler: "home"
fallbackCommand:
  handler: "not found"
  stage: "scan"
`

func TestStageAndSessionCookie_FromYAML(t *testing.T) {
	svc := readService(t, nil, stagedHTTP)
	assert.Equal(t, StageCredential, svc.Commands[0].Stage)
	assert.Empty(t, svc.Commands[1].Stage)
	assert.Equal(t, StageScan, svc.FallbackCommand.Stage)
	assert.Equal(t, "app_session", svc.SessionCookie)
	assert.Empty(t, ValidateConfigSchema(svc))
}

func TestStageAndSessionCookie_Schema(t *testing.T) {
	service := func(change func(*GideonServiceConfiguration)) GideonServiceConfiguration {
		svc := GideonServiceConfiguration{
			ApiVersion: "v1", Protocol: "http", Address: ":8080",
			Commands: []Command{{RegexStr: ".*", Handler: "ok"}},
		}
		change(&svc)
		return svc
	}
	for _, stage := range Stages {
		assert.Empty(t, ValidateConfigSchema(service(func(svc *GideonServiceConfiguration) { svc.Commands[0].Stage = stage })), stage)
	}
	assert.Empty(t, ValidateConfigSchema(service(func(svc *GideonServiceConfiguration) { svc.SessionCookie = SessionCookieNone })))

	for path, change := range map[string]func(*GideonServiceConfiguration){
		"/commands/0/stage":      func(svc *GideonServiceConfiguration) { svc.Commands[0].Stage = "recon" },
		"/fallbackCommand/stage": func(svc *GideonServiceConfiguration) { svc.FallbackCommand = Command{Handler: "x", Stage: "Scan"} },
		"/sessionCookie":         func(svc *GideonServiceConfiguration) { svc.SessionCookie = "two words" },
	} {
		issues := ValidateConfigSchema(service(change))
		require.NotEmpty(t, issues, path)
		assert.Contains(t, issues[0].Message, path)
	}

	tcp := service(func(svc *GideonServiceConfiguration) { svc.Protocol, svc.SessionCookie = "tcp", "sid" })
	assert.NotEmpty(t, ValidateConfigSchema(tcp), "only HTTP has cookies")
}

// matchesAnything reports whether a rule is a catch-all: it matches inputs that
// have nothing in common. HTTP rules match a path, which starts with a slash.
func matchesAnything(protocol, regex string) bool {
	inputs := []string{"zq1", "cat .env", "/x9/unrelated?k=v"}
	if protocol == "http" {
		inputs = []string{"/zq1", "/.env", "/x9/unrelated?k=v"}
	}
	rex := regexp.MustCompile(regex)
	for _, input := range inputs {
		if !rex.MatchString(input) {
			return false
		}
	}
	return true
}

func TestMatchesAnything(t *testing.T) {
	for _, regex := range []string{"^(.+)$", "^.*$", ".*", `^\s*(\S+).*$`} {
		assert.True(t, matchesAnything("ssh", regex), regex)
		assert.True(t, matchesAnything("http", regex), regex)
	}
	assert.True(t, matchesAnything("http", "^/.*$"))
	for _, regex := range []string{"^ls$", "^echo (.+)$", "^/$", `^/\.env$`} {
		assert.False(t, matchesAnything("ssh", regex), regex)
		assert.False(t, matchesAnything("http", regex), regex)
	}
}

// A stage on a rule that matches anything would hide the more specific stage
// that a consumer of the events can find from the input.
func TestShippedServices_NoStageOnCatchAllRules(t *testing.T) {
	p := installPersona(t, 1)
	catchAlls := map[string]int{}
	for source, data := range shippedServices(t) {
		svc := readService(t, p, data)
		assert.Empty(t, svc.FallbackCommand.Stage, "%s: fallbackCommand", source)
		for i, command := range svc.Commands {
			if command.RegexStr == "" || !matchesAnything(svc.Protocol, command.RegexStr) {
				continue
			}
			catchAlls[source]++
			assert.Empty(t, command.Stage, "%s: command %d (%s)", source, i, command.RegexStr)
		}
	}
	assert.Equal(t, 1, catchAlls["services/ssh-22.yaml"])
	assert.Equal(t, 1, catchAlls["services/telnet-23.yaml"])
}
