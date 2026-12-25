package parser

import (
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
