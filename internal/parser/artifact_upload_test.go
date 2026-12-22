package parser

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func clearUploadEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"ENABLED", "LISTEN_ADDRESS", "TOKEN"} {
		t.Setenv("GIDEON_UPLOAD_"+name, "")
	}
}

func TestArtifactUpload_ShippedConfigurationIsOff(t *testing.T) {
	clearUploadEnv(t)
	shipped, err := os.ReadFile("../../configurations/gideon.yaml")
	require.NoError(t, err)
	core, err := readCoreYAML(t, string(shipped))
	require.NoError(t, err)
	upload := core.Core.Artifacts.Upload
	assert.False(t, upload.Enabled)
	assert.Empty(t, upload.BearerToken, "an unset variable must not leave its reference")
	assert.Equal(t, upload.withDefaults(), upload, "the file shows the defaults")
}

func TestArtifactUpload_Environment(t *testing.T) {
	clearUploadEnv(t)
	t.Setenv("GIDEON_UPLOAD_ENABLED", "true")
	t.Setenv("GIDEON_UPLOAD_LISTEN_ADDRESS", "127.0.0.1:9004")
	t.Setenv(UploadTokenEnvVar, "synthetic-token")
	core, err := readCoreYAML(t, "core: {}")
	require.NoError(t, err)
	assert.Equal(t, ArtifactUpload{Enabled: true, ListenAddress: "127.0.0.1:9004", BearerToken: "synthetic-token"}, core.Core.Artifacts.Upload)

	t.Setenv("GIDEON_UPLOAD_ENABLED", "maybe")
	_, err = readCoreYAML(t, "core: {}")
	assert.ErrorContains(t, err, "GIDEON_UPLOAD_ENABLED")
}

func TestValidateCore_ArtifactUpload(t *testing.T) {
	for name, tc := range map[string]struct {
		change           func(*Artifacts)
		errors, warnings string
	}{
		"valid":               {change: func(*Artifacts) {}},
		"off is not checked":  {change: func(a *Artifacts) { a.Upload = ArtifactUpload{RequestsPerMinute: -1} }},
		"capture is disabled": {change: func(a *Artifacts) { a.Enabled = false }, errors: "artifact capture is not"},
		"no token":            {change: func(a *Artifacts) { a.Upload.BearerToken = " " }, errors: UploadTokenEnvVar},
		"other variable":      {change: func(a *Artifacts) { a.Upload.BearerToken = "${OTHER}" }, errors: "not expanded"},
		"no port":             {change: func(a *Artifacts) { a.Upload.ListenAddress = "2116" }, errors: "host:port"},
		"port zero":           {change: func(a *Artifacts) { a.Upload.ListenAddress = "127.0.0.1:0" }, errors: "port from"},
		"negative limit":      {change: func(a *Artifacts) { a.Upload.RequestsPerMinute = -1 }, errors: "requestsPerMinute"},
		"every interface":     {change: func(a *Artifacts) { a.Upload.ListenAddress = ":2116" }, warnings: "not a loopback address"},
	} {
		t.Run(name, func(t *testing.T) {
			core := &GideonCoreConfigurations{}
			core.Core.Artifacts = Artifacts{Enabled: true, Upload: ArtifactUpload{Enabled: true, BearerToken: "token"}}
			tc.change(&core.Core.Artifacts)
			issues := ValidateCore(core, "gideon.yaml").Results[0].Issues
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
