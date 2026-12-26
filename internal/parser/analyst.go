package parser

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Values of Analyst.Provider.
const (
	AnalystProviderLocal  = "local"
	AnalystProviderOpenAI = "openai"
	AnalystProviderNone   = "none"
)

// Environment names of the analyst secrets.
const (
	AnalystAPIKeyEnvVar = "GIDEON_ANALYST_API_KEY"
	AnalystTokenEnvVar  = "GIDEON_ANALYST_TOKEN"
)

// Defaults of the analyst settings.
const (
	DefaultAnalystMaxInteractions       = 50
	DefaultAnalystIdleTimeoutSeconds    = 300
	DefaultAnalystMaxAnalysesPerMinute  = 6
	DefaultAnalystSourceCooldownSeconds = 300
	DefaultAnalystQueueSize             = 64
	DefaultAnalystMaxPromptBytes        = 16_384
	DefaultAnalystMaxResponseTokens     = 2048
	DefaultAnalystChatListenAddress     = "127.0.0.1:2114"
	DefaultAnalystChatRequestsPerMinute = 10

	DefaultAnalystChatReanalyzesPerMinute = 6

	minAnalystPromptBytes = 1024
	maxAnalystPromptBytes = 256 << 10
	maxAnalystLimit       = 10_000
	maxAnalystSeconds     = 7 * 24 * 3600
	maxAnalystTokens      = 32_768
)

// Analyst controls the explanation of sessions and static analysis reports by
// a language model. It is disabled by default. Zero limits mean the defaults
// above.
type Analyst struct {
	Enabled bool `yaml:"enabled"`
	// Provider is "local" (an Ollama server, the default), "openai" (any service
	// with an OpenAI-compatible chat completions API) or "none" (no language
	// model: artifacts have only their static analysis, and sessions their
	// timing).
	Provider string `yaml:"provider"`
	// Host, Model and APIKey are required for "openai". For "local", they
	// default to an Ollama server on this machine.
	Host   string `yaml:"host"`
	Model  string `yaml:"model"`
	APIKey string `yaml:"apiKey"`
	// ReportsDirectory is where `gideon analyze` writes its reports. Artifacts
	// are not explained when it is empty.
	ReportsDirectory string `yaml:"reportsDirectory"`
	// DetonationReportsDirectory is where `gideon detonate` writes its reports.
	// They are not explained when it is empty.
	DetonationReportsDirectory string `yaml:"detonationReportsDirectory"`
	// MaxInteractions and IdleTimeoutSeconds end a session that has no end
	// event yet.
	MaxInteractions    int `yaml:"maxInteractions"`
	IdleTimeoutSeconds int `yaml:"idleTimeoutSeconds"`
	// MaxAnalysesPerMinute and SourceCooldownSeconds limit the cost.
	MaxAnalysesPerMinute  int `yaml:"maxAnalysesPerMinute"`
	SourceCooldownSeconds int `yaml:"sourceCooldownSeconds"`
	QueueSize             int `yaml:"queueSize"`
	MaxPromptBytes        int `yaml:"maxPromptBytes"`
	MaxResponseTokens     int `yaml:"maxResponseTokens"`

	Chat AnalystChat `yaml:"chat"`
}

// AnalystChat controls the operator-only chat listener. It is disabled by
// default and refuses to start without a bearer token.
type AnalystChat struct {
	Enabled           bool   `yaml:"enabled"`
	ListenAddress     string `yaml:"listenAddress"`
	BearerToken       string `yaml:"bearerToken"`
	RequestsPerMinute int    `yaml:"requestsPerMinute"`
	// ReanalyzesPerMinute limits the requests to analyze an artifact again.
	ReanalyzesPerMinute int `yaml:"reanalyzesPerMinute"`
}

// WithDefaults returns a copy with the defaults in place of zero values.
func (a Analyst) WithDefaults() Analyst {
	a.Provider = strings.ToLower(strings.TrimSpace(a.Provider))
	if a.Provider == "" {
		a.Provider = AnalystProviderLocal
	}
	setDefault(&a.MaxInteractions, DefaultAnalystMaxInteractions)
	setDefault(&a.IdleTimeoutSeconds, DefaultAnalystIdleTimeoutSeconds)
	setDefault(&a.MaxAnalysesPerMinute, DefaultAnalystMaxAnalysesPerMinute)
	setDefault(&a.SourceCooldownSeconds, DefaultAnalystSourceCooldownSeconds)
	setDefault(&a.QueueSize, DefaultAnalystQueueSize)
	setDefault(&a.MaxPromptBytes, DefaultAnalystMaxPromptBytes)
	setDefault(&a.MaxResponseTokens, DefaultAnalystMaxResponseTokens)
	setDefault(&a.Chat.RequestsPerMinute, DefaultAnalystChatRequestsPerMinute)
	setDefault(&a.Chat.ReanalyzesPerMinute, DefaultAnalystChatReanalyzesPerMinute)
	a.Chat.ListenAddress = strings.TrimSpace(a.Chat.ListenAddress)
	if a.Chat.ListenAddress == "" {
		a.Chat.ListenAddress = DefaultAnalystChatListenAddress
	}
	return a
}

// envDefaultPattern matches a value that is exactly "${VAR}" or
// "${VAR:-default}".
var envDefaultPattern = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*))?\}$`)

// resolveEnvSetting replaces a reference to the variable name in target, and
// lets the variable override any other value. References to other variables stay
// as they are, and validation rejects them: a configuration file must not be
// able to send an unrelated secret to an LLM host.
func resolveEnvSetting(target *string, name string) {
	value := strings.TrimSpace(*target)
	if m := envDefaultPattern.FindStringSubmatch(value); m != nil && m[1] == name {
		value = strings.TrimSpace(m[2])
	}
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		value = v
	}
	*target = value
}

func resolveEnvBool(target *bool, name string) error {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("%s must be a boolean: %w", name, err)
	}
	*target = parsed
	return nil
}

func resolveEnvInt(target *int, name string) error {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	parsed, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("%s must be an integer: %w", name, err)
	}
	*target = parsed
	return nil
}

// applyEnv overrides the settings with the GIDEON_ANALYST_* variables.
func (a *Analyst) applyEnv() error {
	for name, target := range map[string]*string{
		"GIDEON_ANALYST_PROVIDER":                     &a.Provider,
		"GIDEON_ANALYST_HOST":                         &a.Host,
		"GIDEON_ANALYST_MODEL":                        &a.Model,
		AnalystAPIKeyEnvVar:                           &a.APIKey,
		"GIDEON_ANALYSIS_REPORTS_DIRECTORY":           &a.ReportsDirectory,
		"GIDEON_ANALYST_DETONATION_REPORTS_DIRECTORY": &a.DetonationReportsDirectory,
		"GIDEON_ANALYST_CHAT_LISTEN_ADDRESS":          &a.Chat.ListenAddress,
		AnalystTokenEnvVar:                            &a.Chat.BearerToken,
	} {
		resolveEnvSetting(target, name)
	}
	for name, target := range map[string]*bool{
		"GIDEON_ANALYST_ENABLED":      &a.Enabled,
		"GIDEON_ANALYST_CHAT_ENABLED": &a.Chat.Enabled,
	} {
		if err := resolveEnvBool(target, name); err != nil {
			return err
		}
	}
	return resolveEnvInt(&a.MaxAnalysesPerMinute, "GIDEON_ANALYST_MAX_ANALYSES_PER_MINUTE")
}

// validateAnalyst checks the analyst settings. Nothing runs while it is
// disabled, so its other fields are not checked then. The messages never repeat
// the host, which can contain credentials.
func validateAnalyst(config Analyst, filename string) []ValidationIssue {
	if !config.Enabled {
		return nil
	}
	config = config.WithDefaults()

	var issues []ValidationIssue
	add := func(level, format string, args ...any) {
		issues = append(issues, ValidationIssue{Level: level, Message: fmt.Sprintf(format, args...), Filename: filename})
	}

	for _, field := range []struct{ name, value, env string }{
		{"host", config.Host, "GIDEON_ANALYST_HOST"},
		{"model", config.Model, "GIDEON_ANALYST_MODEL"},
		{"apiKey", config.APIKey, AnalystAPIKeyEnvVar},
	} {
		switch {
		case envDefaultPattern.MatchString(field.value):
			add(LevelError, "analyst %s is not expanded: only ${%s} is read from the environment", field.name, field.env)
		case field.value == "" && config.Provider == AnalystProviderOpenAI:
			add(LevelError, "analyst provider openai requires %s: set %s", field.name, field.env)
		}
	}
	switch config.Provider {
	case AnalystProviderLocal, AnalystProviderOpenAI, AnalystProviderNone:
	default:
		add(LevelError, "analyst provider %q is not valid, use %s, %s or %s", config.Provider, AnalystProviderLocal, AnalystProviderOpenAI, AnalystProviderNone)
	}
	if config.Host != "" && !envDefaultPattern.MatchString(config.Host) {
		parsed, err := url.Parse(config.Host)
		switch {
		case err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "":
			add(LevelError, "analyst host must be an http or https URL")
		case parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()):
			add(LevelWarning, "analyst host uses plain http: captured content and the API key are sent without encryption")
		}
	}

	for _, field := range []struct {
		name            string
		value, min, max int
	}{
		{"maxInteractions", config.MaxInteractions, 1, maxAnalystLimit},
		{"idleTimeoutSeconds", config.IdleTimeoutSeconds, 1, maxAnalystSeconds},
		{"maxAnalysesPerMinute", config.MaxAnalysesPerMinute, 1, maxAnalystLimit},
		{"sourceCooldownSeconds", config.SourceCooldownSeconds, 1, maxAnalystSeconds},
		{"queueSize", config.QueueSize, 1, maxAnalystLimit},
		{"maxPromptBytes", config.MaxPromptBytes, minAnalystPromptBytes, maxAnalystPromptBytes},
		{"maxResponseTokens", config.MaxResponseTokens, 1, maxAnalystTokens},
		{"chat.requestsPerMinute", config.Chat.RequestsPerMinute, 1, maxAnalystLimit},
		{"chat.reanalyzesPerMinute", config.Chat.ReanalyzesPerMinute, 1, maxAnalystLimit},
	} {
		if field.value < field.min || field.value > field.max {
			add(LevelError, "analyst %s must be from %d to %d", field.name, field.min, field.max)
		}
	}

	if !config.Chat.Enabled {
		return issues
	}
	switch {
	case strings.TrimSpace(config.Chat.BearerToken) == "":
		add(LevelError, "analyst chat is enabled but bearerToken is empty: set %s", AnalystTokenEnvVar)
	case envDefaultPattern.MatchString(config.Chat.BearerToken):
		add(LevelError, "analyst chat bearerToken is not expanded: only ${%s} is read from the environment", AnalystTokenEnvVar)
	}
	host, port, err := net.SplitHostPort(config.Chat.ListenAddress)
	if err != nil {
		add(LevelError, "analyst chat listenAddress %q must be host:port", config.Chat.ListenAddress)
		return issues
	}
	if n, err := strconv.Atoi(port); err != nil || n < minPort || n > maxPort {
		add(LevelError, "analyst chat listenAddress %q must have a port from %d to %d", config.Chat.ListenAddress, minPort, maxPort)
	}
	if !isLoopbackHost(host) {
		add(LevelWarning, "analyst chat listenAddress %q is not a loopback address: the token and the answers are sent without TLS", config.Chat.ListenAddress)
	}
	return issues
}

func isLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
