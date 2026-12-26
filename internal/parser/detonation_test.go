package parser

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func clearDetonationEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"ENABLED", "RUNNER", "WRAPPER_PATH", "REPORTS_DIRECTORY", "OUTPUT_DIRECTORY", "NETWORK_MODE",
		"TIMEOUT_SECONDS", "MAX_CONCURRENT", "MAX_PER_HOUR", "AUTO_ENABLED", "AUTO_MIME_TYPES", "AUTO_MAX_PER_HOUR",
		"API_ENABLED", "API_LISTEN_ADDRESS", "TOKEN", "TRACE",
	} {
		t.Setenv("GIDEON_DETONATION_"+name, "")
	}
}

func TestDetonation_ShippedConfigurationIsOff(t *testing.T) {
	clearDetonationEnv(t)
	shipped, err := os.ReadFile("../../configurations/gideon.yaml")
	require.NoError(t, err)
	core, err := readCoreYAML(t, string(shipped))
	require.NoError(t, err)
	assert.False(t, core.Core.Detonation.Enabled)
	assert.False(t, core.Core.Detonation.Auto.Enabled)
	assert.False(t, core.Core.Detonation.API.Enabled)
	assert.Empty(t, core.Core.Detonation.API.BearerToken, "an unset variable must not leave its reference")
	assert.Empty(t, core.Core.Detonation.WrapperPath)
	assert.Equal(t, DetonationTraceOff, core.Core.Detonation.Trace)
	assert.Equal(t, core.Core.Detonation.WithDefaults(), core.Core.Detonation, "the file shows the defaults")
}

func TestDetonation_Environment(t *testing.T) {
	clearDetonationEnv(t)
	for name, value := range map[string]string{
		"ENABLED": "true", "RUNNER": "fake", "WRAPPER_PATH": "/opt/wrapper", "REPORTS_DIRECTORY": "/d/reports",
		"OUTPUT_DIRECTORY": "/d/output", "NETWORK_MODE": "simulated", "TIMEOUT_SECONDS": "30", "MAX_CONCURRENT": "2",
		"MAX_PER_HOUR": "3", "AUTO_ENABLED": "true", "AUTO_MIME_TYPES": "application/x-elf, text/x-shellscript",
		"AUTO_MAX_PER_HOUR": "1", "API_ENABLED": "true", "API_LISTEN_ADDRESS": "127.0.0.1:9002", "TOKEN": "synthetic-token",
		"TRACE": "required",
	} {
		t.Setenv("GIDEON_DETONATION_"+name, value)
	}
	core, err := readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.Equal(t, Detonation{
		Enabled: true, Runner: "fake", WrapperPath: "/opt/wrapper", ReportsDirectory: "/d/reports", OutputDirectory: "/d/output",
		NetworkMode: "simulated", TimeoutSeconds: 30, MaxConcurrent: 2, MaxPerHour: 3, Trace: "required",
		Auto: DetonationAuto{Enabled: true, MimeTypes: []string{"application/x-elf", "text/x-shellscript"}, MaxPerHour: 1},
		API:  DetonationAPI{Enabled: true, ListenAddress: "127.0.0.1:9002", BearerToken: "synthetic-token"},
	}, core.Core.Detonation)

	for _, name := range []string{"ENABLED", "TIMEOUT_SECONDS"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("GIDEON_DETONATION_"+name, "maybe")
			_, err := readCoreYAML(t, "core: {}")
			assert.ErrorContains(t, err, "GIDEON_DETONATION_"+name)
		})
	}
}

func TestValidateDetonation(t *testing.T) {
	dir := t.TempDir()
	quarantine := filepath.Join(dir, "quarantine")
	require.NoError(t, os.Mkdir(quarantine, 0o700))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(quarantine, link))
	open := filepath.Join(dir, "open")
	require.NoError(t, os.Mkdir(open, 0o700))
	require.NoError(t, os.Chmod(open, 0o750))
	program := func(name string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"), 0o700))
		require.NoError(t, os.Chmod(path, mode))
		return path
	}
	wrapper := program("wrapper", 0o755)

	for name, tc := range map[string]struct {
		change           func(*Detonation)
		errors, warnings string
	}{
		"wrapper":                   {change: func(*Detonation) {}},
		"disabled is not checked":   {change: func(d *Detonation) { *d = Detonation{Runner: "bad"} }},
		"fake":                      {change: func(d *Detonation) { d.Runner, d.WrapperPath = "fake", "" }, warnings: "executes nothing"},
		"unknown runner":            {change: func(d *Detonation) { d.Runner = "other" }, errors: "not valid"},
		"the default is a wrapper":  {change: func(d *Detonation) { d.Runner, d.WrapperPath = "", "" }, errors: "GIDEON_DETONATION_WRAPPER_PATH"},
		"relative wrapper":          {change: func(d *Detonation) { d.WrapperPath = "bin/wrapper" }, errors: "absolute"},
		"missing wrapper":           {change: func(d *Detonation) { d.WrapperPath = filepath.Join(dir, "none") }, errors: "does not exist"},
		"world-writable wrapper":    {change: func(d *Detonation) { d.WrapperPath = program("open-wrapper", 0o777) }, errors: "remove write access"},
		"wrapper is not executable": {change: func(d *Detonation) { d.WrapperPath = program("text", 0o644) }, errors: "not executable"},
		"network mode":              {change: func(d *Detonation) { d.NetworkMode = "host" }, errors: "networkMode"},
		"reports in the quarantine": {change: func(d *Detonation) { d.ReportsDirectory = filepath.Join(quarantine, "r") }, errors: "reportsDirectory must not be in"},
		"output through a link":     {change: func(d *Detonation) { d.OutputDirectory = filepath.Join(link, "o") }, errors: "outputDirectory must not be in"},
		"output around everything":  {change: func(d *Detonation) { d.OutputDirectory = dir }, errors: "must not be in or around"},
		"open directory":            {change: func(d *Detonation) { d.ReportsDirectory = open }, errors: "0750"},
		"long timeout":              {change: func(d *Detonation) { d.TimeoutSeconds = 601 }, errors: "timeoutSeconds"},
		"negative limit":            {change: func(d *Detonation) { d.MaxPerHour = -1 }, errors: "maxPerHour"},
		"trace":                     {change: func(d *Detonation) { d.Trace = "required" }},
		"trace mode":                {change: func(d *Detonation) { d.Trace = "on" }, errors: "detonation trace \"on\""},
		"trace size":                {change: func(d *Detonation) { d.TraceMaxBytes = 65 << 20 }, errors: "traceMaxBytes must be from"},
		"trace fills the output":    {change: func(d *Detonation) { d.Trace, d.MaxOutputBytes = "optional", 16<<20 }, errors: "less than maxOutputBytes"},
		"trace events":              {change: func(d *Detonation) { d.TraceMaxEvents = -1 }, errors: "traceMaxEvents"},
		"alert threshold":           {change: func(d *Detonation) { d.Alerts.MassFileChanges = -1 }, errors: "alerts.massFileChanges"},
		"alert window":              {change: func(d *Detonation) { d.Alerts.MassFileWindowSeconds = 601 }, errors: "alerts.massFileWindowSeconds"},
		"auto without types":        {change: func(d *Detonation) { d.Auto.Enabled = true }, errors: "mimeTypes is empty"},
		"auto with a wildcard": {change: func(d *Detonation) {
			d.Auto = DetonationAuto{Enabled: true, MimeTypes: []string{"*/*"}}
		}, errors: "not a lowercase MIME type"},
		"auto": {change: func(d *Detonation) {
			d.Auto = DetonationAuto{Enabled: true, MimeTypes: []string{"application/x-elf"}}
		}},
		"api":               {change: func(d *Detonation) { d.API = DetonationAPI{Enabled: true, BearerToken: "t"} }},
		"api without token": {change: func(d *Detonation) { d.API.Enabled = true }, errors: DetonationTokenEnvVar},
		"api token reference": {change: func(d *Detonation) {
			d.API = DetonationAPI{Enabled: true, BearerToken: "${OTHER}"}
		}, errors: "not expanded"},
		"api address": {change: func(d *Detonation) {
			d.API = DetonationAPI{Enabled: true, BearerToken: "t", ListenAddress: "2115"}
		}, errors: "host:port"},
		"api port": {change: func(d *Detonation) {
			d.API = DetonationAPI{Enabled: true, BearerToken: "t", ListenAddress: "127.0.0.1:0"}
		}, errors: "port from"},
		"public api": {change: func(d *Detonation) {
			d.API = DetonationAPI{Enabled: true, BearerToken: "t", ListenAddress: "0.0.0.0:2115"}
		}, warnings: "not a loopback address"},
	} {
		t.Run(name, func(t *testing.T) {
			config := Detonation{
				Enabled: true, Runner: "wrapper", WrapperPath: wrapper,
				ReportsDirectory: filepath.Join(dir, "reports"), OutputDirectory: filepath.Join(dir, "output"),
			}
			tc.change(&config)
			issues := validateDetonation(config, quarantine, "gideon.yaml")
			for level, want := range map[string]string{LevelError: tc.errors, LevelWarning: tc.warnings} {
				if want == "" {
					assert.Empty(t, issueText(issues, level))
				} else {
					assert.Contains(t, issueText(issues, level), want)
				}
			}
		})
	}
}

func TestValidateCore_Detonation(t *testing.T) {
	core := &GideonCoreConfigurations{}
	core.Core.Artifacts.Directory = filepath.Join(t.TempDir(), "quarantine")
	core.Core.Detonation = Detonation{Enabled: true, Runner: "fake", ReportsDirectory: core.Core.Artifacts.Directory}
	assert.Equal(t, 1, ValidateCore(core, "f").TotalErrors)
}
