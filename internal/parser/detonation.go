package parser

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/internal/safefile"
)

// Values of Detonation.Runner.
const (
	DetonationRunnerFake    = "fake"
	DetonationRunnerWrapper = "wrapper"
)

// Values of Detonation.Trace.
const (
	DetonationTraceOff      = "off"
	DetonationTraceOptional = "optional"
	DetonationTraceRequired = "required"
)

// DetonationTokenEnvVar holds the bearer token of the detonation API.
const DetonationTokenEnvVar = "GIDEON_DETONATION_TOKEN"

// Defaults of the detonation settings.
const (
	DefaultDetonationReportsDirectory     = "./detonation/reports"
	DefaultDetonationOutputDirectory      = "./detonation/output"
	DefaultDetonationNetworkMode          = "none"
	DefaultDetonationTimeoutSeconds       = 90
	DefaultDetonationMaxConcurrent        = 1
	DefaultDetonationMaxPerHour           = 10
	DefaultDetonationMaxOutputBytes       = 64 << 20
	DefaultDetonationMaxReportsBytes      = 256 << 20
	DefaultDetonationAutoMaxPerHour       = 5
	DefaultDetonationAPIListenAddress     = "127.0.0.1:2115"
	DefaultDetonationAPIRequestsPerMinute = 30

	DefaultDetonationTraceMaxBytes         = 16 << 20
	DefaultDetonationTraceMaxEvents        = 200_000
	DefaultDetonationMassFileChanges       = 100
	DefaultDetonationMassFileWindowSeconds = 10

	maxDetonationTraceBytes  = 64 << 20
	maxDetonationTraceEvents = 2_000_000

	minDetonationTimeoutSeconds = 5
	maxDetonationTimeoutSeconds = 600
	maxDetonationConcurrent     = 8
	maxDetonationPerHour        = 1000
	minDetonationBytes          = 1 << 20
	maxDetonationOutputBytes    = 1 << 30
	maxDetonationReportsBytes   = 1 << 40
	maxDetonationAPIRequests    = 10_000
)

// detonationNetworkModes are the values of Detonation.NetworkMode.
var detonationNetworkModes = []string{"none", "simulated", "filtered"}

var detonationTraceModes = []string{DetonationTraceOff, DetonationTraceOptional, DetonationTraceRequired}

var mimeTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)

// Detonation controls `gideon detonate`, which runs captured artifacts in a
// sandbox that the operator provides. The honeypot itself never uses it. It is
// disabled by default. Zero values mean the defaults above.
type Detonation struct {
	Enabled bool `yaml:"enabled"`
	// Runner is "wrapper" (the default), a program of the operator that creates
	// the sandbox, or "fake", which executes nothing.
	Runner string `yaml:"runner"`
	// WrapperPath is the absolute path of that program.
	WrapperPath string `yaml:"wrapperPath"`
	// ReportsDirectory and OutputDirectory must be private and outside the
	// quarantine.
	ReportsDirectory string `yaml:"reportsDirectory"`
	OutputDirectory  string `yaml:"outputDirectory"`
	// NetworkMode is what the sandbox gives a sample. It is copied to the
	// reports: gideon does not enforce it.
	NetworkMode    string `yaml:"networkMode"`
	TimeoutSeconds int    `yaml:"timeoutSeconds"`
	MaxConcurrent  int    `yaml:"maxConcurrent"`
	MaxPerHour     int    `yaml:"maxPerHour"`
	// MaxOutputBytes limits what one run may write, MaxReportsBytes the report
	// directory.
	MaxOutputBytes  int64 `yaml:"maxOutputBytes"`
	MaxReportsBytes int64 `yaml:"maxReportsBytes"`

	// Trace tells whether a run may ("optional") or must ("required") come with
	// a trace of the sandbox runtime. It is "off" by default, and a trace is then
	// refused like any other unexpected output.
	Trace          string `yaml:"trace"`
	TraceMaxBytes  int64  `yaml:"traceMaxBytes"`
	TraceMaxEvents int    `yaml:"traceMaxEvents"`

	Alerts DetonationAlerts `yaml:"alerts"`
	Auto   DetonationAuto   `yaml:"auto"`
	API    DetonationAPI    `yaml:"api"`
}

// DetonationAlerts has the thresholds of the alerts derived from a trace.
type DetonationAlerts struct {
	// More than MassFileChanges changed files within MassFileWindowSeconds are
	// an alert.
	MassFileChanges       int `yaml:"massFileChanges"`
	MassFileWindowSeconds int `yaml:"massFileWindowSeconds"`
}

// DetonationAuto detonates new artifacts of some types without a request.
type DetonationAuto struct {
	Enabled    bool     `yaml:"enabled"`
	MimeTypes  []string `yaml:"mimeTypes"`
	MaxPerHour int      `yaml:"maxPerHour"`
}

// DetonationAPI controls the operator-only API. It is disabled by default and
// refuses to start without a bearer token.
type DetonationAPI struct {
	Enabled           bool   `yaml:"enabled"`
	ListenAddress     string `yaml:"listenAddress"`
	BearerToken       string `yaml:"bearerToken"`
	RequestsPerMinute int    `yaml:"requestsPerMinute"`
}

// WithDefaults returns a copy with the defaults in place of zero values.
func (d Detonation) WithDefaults() Detonation {
	for _, field := range []struct {
		value    *string
		fallback string
	}{
		{&d.Runner, DetonationRunnerWrapper},
		{&d.WrapperPath, ""},
		{&d.ReportsDirectory, DefaultDetonationReportsDirectory},
		{&d.OutputDirectory, DefaultDetonationOutputDirectory},
		{&d.NetworkMode, DefaultDetonationNetworkMode},
		{&d.Trace, DetonationTraceOff},
		{&d.API.ListenAddress, DefaultDetonationAPIListenAddress},
	} {
		*field.value = strings.TrimSpace(*field.value)
		if *field.value == "" {
			*field.value = field.fallback
		}
	}
	setDefault(&d.TimeoutSeconds, DefaultDetonationTimeoutSeconds)
	setDefault(&d.MaxConcurrent, DefaultDetonationMaxConcurrent)
	setDefault(&d.MaxPerHour, DefaultDetonationMaxPerHour)
	setDefault(&d.MaxOutputBytes, DefaultDetonationMaxOutputBytes)
	setDefault(&d.MaxReportsBytes, DefaultDetonationMaxReportsBytes)
	setDefault(&d.TraceMaxBytes, DefaultDetonationTraceMaxBytes)
	setDefault(&d.TraceMaxEvents, DefaultDetonationTraceMaxEvents)
	setDefault(&d.Alerts.MassFileChanges, DefaultDetonationMassFileChanges)
	setDefault(&d.Alerts.MassFileWindowSeconds, DefaultDetonationMassFileWindowSeconds)
	setDefault(&d.Auto.MaxPerHour, DefaultDetonationAutoMaxPerHour)
	setDefault(&d.API.RequestsPerMinute, DefaultDetonationAPIRequestsPerMinute)
	return d
}

// applyEnv overrides the settings with the GIDEON_DETONATION_* variables.
func (d *Detonation) applyEnv() error {
	for name, target := range map[string]*string{
		"GIDEON_DETONATION_RUNNER":             &d.Runner,
		"GIDEON_DETONATION_WRAPPER_PATH":       &d.WrapperPath,
		"GIDEON_DETONATION_REPORTS_DIRECTORY":  &d.ReportsDirectory,
		"GIDEON_DETONATION_OUTPUT_DIRECTORY":   &d.OutputDirectory,
		"GIDEON_DETONATION_NETWORK_MODE":       &d.NetworkMode,
		"GIDEON_DETONATION_TRACE":              &d.Trace,
		"GIDEON_DETONATION_API_LISTEN_ADDRESS": &d.API.ListenAddress,
		DetonationTokenEnvVar:                  &d.API.BearerToken,
	} {
		resolveEnvSetting(target, name)
	}
	for name, target := range map[string]*bool{
		"GIDEON_DETONATION_ENABLED":      &d.Enabled,
		"GIDEON_DETONATION_AUTO_ENABLED": &d.Auto.Enabled,
		"GIDEON_DETONATION_API_ENABLED":  &d.API.Enabled,
	} {
		if err := resolveEnvBool(target, name); err != nil {
			return err
		}
	}
	for name, target := range map[string]*int{
		"GIDEON_DETONATION_TIMEOUT_SECONDS":   &d.TimeoutSeconds,
		"GIDEON_DETONATION_MAX_CONCURRENT":    &d.MaxConcurrent,
		"GIDEON_DETONATION_MAX_PER_HOUR":      &d.MaxPerHour,
		"GIDEON_DETONATION_AUTO_MAX_PER_HOUR": &d.Auto.MaxPerHour,
	} {
		if err := resolveEnvInt(target, name); err != nil {
			return err
		}
	}
	if v := strings.TrimSpace(os.Getenv("GIDEON_DETONATION_AUTO_MIME_TYPES")); v != "" {
		d.Auto.MimeTypes = nil
		for mimeType := range strings.SplitSeq(v, ",") {
			d.Auto.MimeTypes = append(d.Auto.MimeTypes, strings.TrimSpace(mimeType))
		}
	}
	return nil
}

// validateDetonation checks the detonation settings. Nothing runs while it is
// disabled, so its other fields are not checked then.
func validateDetonation(config Detonation, quarantine, filename string) []ValidationIssue {
	if !config.Enabled {
		return nil
	}
	config = config.WithDefaults()

	var issues []ValidationIssue
	add := func(level, format string, args ...any) {
		issues = append(issues, ValidationIssue{Level: level, Message: fmt.Sprintf(format, args...), Filename: filename})
	}

	switch config.Runner {
	case DetonationRunnerFake:
		add(LevelWarning, "detonation runner fake executes nothing: its reports are synthetic")
	case DetonationRunnerWrapper:
		if config.WrapperPath == "" {
			add(LevelError, "detonation runner wrapper requires wrapperPath: set GIDEON_DETONATION_WRAPPER_PATH")
		} else if err := safefile.CheckExecutable(config.WrapperPath); err != nil {
			add(LevelError, "detonation wrapperPath %q %s", config.WrapperPath, err)
		}
	default:
		add(LevelError, "detonation runner %q is not valid, use %s or %s", config.Runner, DetonationRunnerFake, DetonationRunnerWrapper)
	}
	if !slices.Contains(detonationNetworkModes, config.NetworkMode) {
		add(LevelError, "detonation networkMode %q is not valid, use one of %s", config.NetworkMode, strings.Join(detonationNetworkModes, ", "))
	}
	if !slices.Contains(detonationTraceModes, config.Trace) {
		add(LevelError, "detonation trace %q is not valid, use one of %s", config.Trace, strings.Join(detonationTraceModes, ", "))
	}
	if config.Trace != DetonationTraceOff && config.TraceMaxBytes >= config.MaxOutputBytes {
		add(LevelError, "detonation traceMaxBytes must be less than maxOutputBytes, which includes the trace")
	}

	for _, dir := range []struct{ name, path string }{
		{"reportsDirectory", config.ReportsDirectory},
		{"outputDirectory", config.OutputDirectory},
	} {
		if message := directoryConflict(dir.path, quarantine); message != "" {
			add(LevelError, "detonation %s %s the artifact quarantine", dir.name, message)
		}
		// A missing directory is created with the right mode.
		if err := safefile.CheckPrivateDir(dir.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			add(LevelError, "detonation %s: %s", dir.name, err)
		}
	}
	if message := directoryConflict(config.ReportsDirectory, config.OutputDirectory); message != "" {
		add(LevelError, "detonation reportsDirectory %s outputDirectory", message)
	}

	for _, field := range []struct {
		name            string
		value, min, max int64
	}{
		{"timeoutSeconds", int64(config.TimeoutSeconds), minDetonationTimeoutSeconds, maxDetonationTimeoutSeconds},
		{"maxConcurrent", int64(config.MaxConcurrent), 1, maxDetonationConcurrent},
		{"maxPerHour", int64(config.MaxPerHour), 1, maxDetonationPerHour},
		{"maxOutputBytes", config.MaxOutputBytes, minDetonationBytes, maxDetonationOutputBytes},
		{"maxReportsBytes", config.MaxReportsBytes, minDetonationBytes, maxDetonationReportsBytes},
		{"traceMaxBytes", config.TraceMaxBytes, minDetonationBytes, maxDetonationTraceBytes},
		{"traceMaxEvents", int64(config.TraceMaxEvents), 1, maxDetonationTraceEvents},
		{"alerts.massFileChanges", int64(config.Alerts.MassFileChanges), 1, maxDetonationTraceEvents},
		{"alerts.massFileWindowSeconds", int64(config.Alerts.MassFileWindowSeconds), 1, maxDetonationTimeoutSeconds},
		{"auto.maxPerHour", int64(config.Auto.MaxPerHour), 1, maxDetonationPerHour},
		{"api.requestsPerMinute", int64(config.API.RequestsPerMinute), 1, maxDetonationAPIRequests},
	} {
		if field.value < field.min || field.value > field.max {
			add(LevelError, "detonation %s must be from %d to %d", field.name, field.min, field.max)
		}
	}

	if config.Auto.Enabled {
		if len(config.Auto.MimeTypes) == 0 {
			add(LevelError, "detonation auto is enabled but mimeTypes is empty")
		}
		for _, mimeType := range config.Auto.MimeTypes {
			if !mimeTypePattern.MatchString(mimeType) {
				add(LevelError, "detonation auto mimeTypes: %q is not a lowercase MIME type such as text/x-shellscript", mimeType)
			}
		}
	}
	if !config.API.Enabled {
		return issues
	}

	switch {
	case strings.TrimSpace(config.API.BearerToken) == "":
		add(LevelError, "detonation api is enabled but bearerToken is empty: set %s", DetonationTokenEnvVar)
	case envDefaultPattern.MatchString(config.API.BearerToken):
		add(LevelError, "detonation api bearerToken is not expanded: only ${%s} is read from the environment", DetonationTokenEnvVar)
	}
	host, port, err := net.SplitHostPort(config.API.ListenAddress)
	if err != nil {
		add(LevelError, "detonation api listenAddress %q must be host:port", config.API.ListenAddress)
		return issues
	}
	if n, err := strconv.Atoi(port); err != nil || n < minPort || n > maxPort {
		add(LevelError, "detonation api listenAddress %q must have a port from %d to %d", config.API.ListenAddress, minPort, maxPort)
	}
	if !isLoopbackHost(host) {
		add(LevelWarning, "detonation api listenAddress %q is not a loopback address: the token and the reports are sent without TLS", config.API.ListenAddress)
	}
	return issues
}

// directoryConflict returns why two directories cannot be used together, or "".
func directoryConflict(a, b string) string {
	overlap, err := safefile.Overlap(a, b)
	switch {
	case err != nil:
		return "cannot be compared with"
	case overlap:
		return "must not be in or around"
	default:
		return ""
	}
}
