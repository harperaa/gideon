package parser

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// UploadTokenEnvVar holds the bearer token of the sample upload API.
const UploadTokenEnvVar = "GIDEON_UPLOAD_TOKEN"

// Defaults of the sample upload settings.
const (
	DefaultUploadListenAddress     = "127.0.0.1:2116"
	DefaultUploadRequestsPerMinute = 10

	maxUploadRequestsPerMinute = 10_000
)

// ArtifactUpload controls the operator-only API that puts a file in the
// quarantine. It is disabled by default, needs artifact capture, and refuses to
// start without a bearer token.
type ArtifactUpload struct {
	Enabled           bool   `yaml:"enabled"`
	ListenAddress     string `yaml:"listenAddress"`
	BearerToken       string `yaml:"bearerToken"`
	RequestsPerMinute int    `yaml:"requestsPerMinute"`
}

func (u ArtifactUpload) withDefaults() ArtifactUpload {
	u.ListenAddress = strings.TrimSpace(u.ListenAddress)
	if u.ListenAddress == "" {
		u.ListenAddress = DefaultUploadListenAddress
	}
	setDefault(&u.RequestsPerMinute, DefaultUploadRequestsPerMinute)
	return u
}

// applyEnv overrides the settings with the GIDEON_UPLOAD_* variables.
func (u *ArtifactUpload) applyEnv() error {
	resolveEnvSetting(&u.ListenAddress, "GIDEON_UPLOAD_LISTEN_ADDRESS")
	resolveEnvSetting(&u.BearerToken, UploadTokenEnvVar)
	return resolveEnvBool(&u.Enabled, "GIDEON_UPLOAD_ENABLED")
}

// validateArtifactUpload checks the upload settings, unless it is disabled.
func validateArtifactUpload(artifacts Artifacts, filename string) []ValidationIssue {
	if !artifacts.Upload.Enabled {
		return nil
	}
	config := artifacts.Upload.withDefaults()

	var issues []ValidationIssue
	add := func(level, format string, args ...any) {
		issues = append(issues, ValidationIssue{Level: level, Message: fmt.Sprintf(format, args...), Filename: filename})
	}
	if !artifacts.Enabled {
		add(LevelError, "artifacts upload is enabled but artifact capture is not: set artifacts enabled to true")
	}
	switch {
	case strings.TrimSpace(config.BearerToken) == "":
		add(LevelError, "artifacts upload is enabled but bearerToken is empty: set %s", UploadTokenEnvVar)
	case envDefaultPattern.MatchString(config.BearerToken):
		add(LevelError, "artifacts upload bearerToken is not expanded: only ${%s} is read from the environment", UploadTokenEnvVar)
	}
	if config.RequestsPerMinute < 1 || config.RequestsPerMinute > maxUploadRequestsPerMinute {
		add(LevelError, "artifacts upload requestsPerMinute must be from 1 to %d", maxUploadRequestsPerMinute)
	}
	host, port, err := net.SplitHostPort(config.ListenAddress)
	if err != nil {
		add(LevelError, "artifacts upload listenAddress %q must be host:port", config.ListenAddress)
		return issues
	}
	if n, err := strconv.Atoi(port); err != nil || n < minPort || n > maxPort {
		add(LevelError, "artifacts upload listenAddress %q must have a port from %d to %d", config.ListenAddress, minPort, maxPort)
	}
	if !isLoopbackHost(host) {
		add(LevelWarning, "artifacts upload listenAddress %q is not a loopback address: the token and the files are sent without TLS", config.ListenAddress)
	}
	return issues
}
