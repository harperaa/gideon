package parser

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/internal/canary"
)

// CanaryTokenEnvVar holds the bearer token of the canary API.
const CanaryTokenEnvVar = "GIDEON_CANARY_TOKEN"

// Defaults of the canary settings.
const (
	DefaultCanaryRegistry               = "./canaries/registry.json"
	DefaultCanaryRateLimitRequests      = 30
	DefaultCanaryRateLimitWindowSeconds = 60
	DefaultCanaryQueueSize              = 1024
	DefaultCanaryHitLogMaxBytes         = 10 << 20
	DefaultCanaryAPIListenAddress       = "127.0.0.1:2117"
	DefaultCanaryAPIRequestsPerMinute   = 30

	// defaultReportsDirectory is where `gideon analyze` writes by default.
	defaultReportsDirectory = "./reports"

	maxCanaryLimit             = 1_000_000
	maxCanaryQueueSize         = 100_000
	maxCanaryRequestsPerMinute = 10_000
	minCanaryHitLogBytes       = 64 << 10
	maxCanaryHitLogBytes       = 1 << 30
)

// Canaries controls the values that reveal who uses them. It is disabled by
// default. The key comes only from the environment variable canary.KeyEnv, so
// there is no field for it.
type Canaries struct {
	Enabled bool `yaml:"enabled"`
	// Registry is the file that describes the canaries, without their values.
	Registry string `yaml:"registry"`
	// RateLimitRequests and RateLimitWindowSeconds limit the hits traced for
	// each source IP.
	RateLimitRequests      int `yaml:"rateLimitRequests"`
	RateLimitWindowSeconds int `yaml:"rateLimitWindowSeconds"`
	// QueueSize is how many client inputs may wait to be checked.
	QueueSize int `yaml:"queueSize"`
	// HitLogMaxBytes limits the file next to the registry that keeps the hits.
	// One older file of the same size is kept.
	HitLogMaxBytes int `yaml:"hitLogMaxBytes"`
	// Tokens are minted at startup when the registry does not have them.
	Tokens []canary.Request `yaml:"tokens"`
	// PromptBait adds texts to decoy output that ask LLM agents to send back a
	// token. It does nothing unless Enabled is set.
	PromptBait bool `yaml:"promptBait"`
	// CredentialTrail leads a visitor from the web decoys to a login on the SSH
	// decoys and on to the developer decoy, see package trail. It does nothing
	// unless Enabled and core.bait.agentFiles are set.
	CredentialTrail bool `yaml:"credentialTrail"`

	API CanaryAPI `yaml:"api"`
}

// CanaryAPI controls the operator-only API. It is disabled by default and
// refuses to start without a bearer token.
type CanaryAPI struct {
	Enabled           bool   `yaml:"enabled"`
	ListenAddress     string `yaml:"listenAddress"`
	BearerToken       string `yaml:"bearerToken"`
	RequestsPerMinute int    `yaml:"requestsPerMinute"`
}

// WithDefaults returns a copy with the defaults in place of zero values.
func (c Canaries) WithDefaults() Canaries {
	c.Registry = strings.TrimSpace(c.Registry)
	if c.Registry == "" {
		c.Registry = DefaultCanaryRegistry
	}
	c.API.ListenAddress = strings.TrimSpace(c.API.ListenAddress)
	if c.API.ListenAddress == "" {
		c.API.ListenAddress = DefaultCanaryAPIListenAddress
	}
	setDefault(&c.RateLimitRequests, DefaultCanaryRateLimitRequests)
	setDefault(&c.RateLimitWindowSeconds, DefaultCanaryRateLimitWindowSeconds)
	setDefault(&c.QueueSize, DefaultCanaryQueueSize)
	setDefault(&c.HitLogMaxBytes, DefaultCanaryHitLogMaxBytes)
	setDefault(&c.API.RequestsPerMinute, DefaultCanaryAPIRequestsPerMinute)
	return c
}

// applyEnv overrides the settings with the GIDEON_CANARIES_* and
// GIDEON_CANARY_* variables. The key is not a setting.
func (c *Canaries) applyEnv() error {
	resolveEnvSetting(&c.Registry, "GIDEON_CANARIES_REGISTRY")
	resolveEnvSetting(&c.API.ListenAddress, "GIDEON_CANARY_LISTEN_ADDRESS")
	resolveEnvSetting(&c.API.BearerToken, CanaryTokenEnvVar)
	for name, target := range map[string]*bool{
		"GIDEON_CANARIES_ENABLED":          &c.Enabled,
		"GIDEON_CANARIES_PROMPT_BAIT":      &c.PromptBait,
		"GIDEON_CANARIES_CREDENTIAL_TRAIL": &c.CredentialTrail,
		"GIDEON_CANARY_API_ENABLED":        &c.API.Enabled,
	} {
		if err := resolveEnvBool(target, name); err != nil {
			return err
		}
	}
	for name, target := range map[string]*int{
		"GIDEON_CANARIES_RATE_LIMIT_REQUESTS":       &c.RateLimitRequests,
		"GIDEON_CANARIES_RATE_LIMIT_WINDOW_SECONDS": &c.RateLimitWindowSeconds,
		"GIDEON_CANARIES_QUEUE_SIZE":                &c.QueueSize,
		"GIDEON_CANARIES_HIT_LOG_MAX_BYTES":         &c.HitLogMaxBytes,
	} {
		if err := resolveEnvInt(target, name); err != nil {
			return err
		}
	}
	return nil
}

// CheckCanaryRegistry refuses a registry that others can read, or that is in a
// directory for captured files or reports.
func (config *GideonCoreConfigurations) CheckCanaryRegistry() error {
	core := &config.Core
	detonation := core.Detonation.WithDefaults()
	return canary.PathCheck(core.Canaries.WithDefaults().Registry,
		core.Artifacts.WithDefaults().Directory,
		core.Analyst.ReportsDirectory,
		core.Analyst.DetonationReportsDirectory,
		detonation.ReportsDirectory,
		detonation.OutputDirectory,
		defaultReportsDirectory,
	)
}

// validateCanaries checks the canary settings. Nothing uses them while canaries
// are disabled, so only a switch without effect is reported then.
func validateCanaries(core *GideonCoreConfigurations, filename string) []ValidationIssue {
	config := core.Core.Canaries.WithDefaults()

	var issues []ValidationIssue
	add := func(level, format string, args ...any) {
		issues = append(issues, ValidationIssue{Level: level, Message: fmt.Sprintf(format, args...), Filename: filename})
	}
	if config.CredentialTrail && (!config.Enabled || !core.Core.Bait.AgentFiles) {
		add(LevelWarning, "canaries credentialTrail does nothing without canaries.enabled and bait.agentFiles")
	}
	if !config.Enabled {
		return issues
	}

	if _, err := canary.KeyFromEnv(); err != nil {
		add(LevelError, "canaries are enabled but %s", err)
	}
	if err := core.CheckCanaryRegistry(); err != nil {
		add(LevelError, "canaries registry %q %s", config.Registry, err)
	}
	for _, field := range []struct {
		name       string
		value, max int
	}{
		{"rateLimitRequests", config.RateLimitRequests, maxCanaryLimit},
		{"rateLimitWindowSeconds", config.RateLimitWindowSeconds, maxCanaryLimit},
		{"queueSize", config.QueueSize, maxCanaryQueueSize},
		{"api.requestsPerMinute", config.API.RequestsPerMinute, maxCanaryRequestsPerMinute},
	} {
		if field.value < 1 || field.value > field.max {
			add(LevelError, "canaries %s must be from 1 to %d", field.name, field.max)
		}
	}
	if config.HitLogMaxBytes < minCanaryHitLogBytes || config.HitLogMaxBytes > maxCanaryHitLogBytes {
		add(LevelError, "canaries hitLogMaxBytes must be from %d to %d", minCanaryHitLogBytes, maxCanaryHitLogBytes)
	}
	labels := make(map[string]bool)
	for i, token := range config.Tokens {
		if err := token.Check(); err != nil {
			add(LevelError, "canaries tokens[%d]: %s", i, err)
		}
		label := strings.TrimSpace(token.Label)
		if labels[label] {
			add(LevelError, "canaries tokens[%d]: label %q is used more than once", i, label)
		}
		labels[label] = true
	}
	if !config.API.Enabled {
		return issues
	}

	switch {
	case strings.TrimSpace(config.API.BearerToken) == "":
		add(LevelError, "canaries api is enabled but bearerToken is empty: set %s", CanaryTokenEnvVar)
	case envDefaultPattern.MatchString(config.API.BearerToken):
		add(LevelError, "canaries api bearerToken is not expanded: only ${%s} is read from the environment", CanaryTokenEnvVar)
	}
	host, port, err := net.SplitHostPort(config.API.ListenAddress)
	if err != nil {
		add(LevelError, "canaries api listenAddress %q must be host:port", config.API.ListenAddress)
		return issues
	}
	if n, err := strconv.Atoi(port); err != nil || n < minPort || n > maxPort {
		add(LevelError, "canaries api listenAddress %q must have a port from %d to %d", config.API.ListenAddress, minPort, maxPort)
	}
	if !isLoopbackHost(host) {
		add(LevelWarning, "canaries api listenAddress %q is not a loopback address: the token and new values are sent without TLS", config.API.ListenAddress)
	}
	return issues
}
