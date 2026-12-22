package parser

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Defaults of the artifact capture settings.
const (
	DefaultArtifactsDirectory              = "./quarantine"
	DefaultArtifactsMinBodyBytes           = 256
	DefaultArtifactsMaxArtifactBytes       = 5 << 20
	DefaultArtifactsMaxTotalBytes          = 1 << 30
	DefaultArtifactsRateLimitRequests      = 30
	DefaultArtifactsRateLimitWindowSeconds = 60
	DefaultArtifactsQueueSize              = 64

	// maxArtifactBytesCeiling keeps the memory used by uploads bounded.
	maxArtifactBytesCeiling = 64 << 20
	maxArtifactQueueSize    = 10_000
)

// Artifacts controls the capture of uploaded files and payloads into a local
// quarantine directory. It is disabled by default. Zero values mean the
// defaults above.
type Artifacts struct {
	Enabled bool `yaml:"enabled"`
	// Directory is the quarantine. Only its owner may have access to it.
	Directory string `yaml:"directory"`
	// MinBodyBytes is the smallest HTTP body captured. Uploaded files are
	// captured whatever their size.
	MinBodyBytes int64 `yaml:"minBodyBytes"`
	// MaxArtifactBytes truncates longer artifacts.
	MaxArtifactBytes int64 `yaml:"maxArtifactBytes"`
	// MaxTotalBytes is the size at which the quarantine stops storing.
	MaxTotalBytes int64 `yaml:"maxTotalBytes"`
	// RateLimitRequests and RateLimitWindowSeconds limit the artifacts taken
	// from each source IP.
	RateLimitRequests      int `yaml:"rateLimitRequests"`
	RateLimitWindowSeconds int `yaml:"rateLimitWindowSeconds"`
	// QueueSize is how many artifacts may wait to be hashed and stored.
	QueueSize int `yaml:"queueSize"`

	Upload ArtifactUpload `yaml:"upload"`
}

// WithDefaults returns a copy with the defaults in place of zero values.
func (a Artifacts) WithDefaults() Artifacts {
	a.Directory = strings.TrimSpace(a.Directory)
	if a.Directory == "" {
		a.Directory = DefaultArtifactsDirectory
	}
	setDefault(&a.MinBodyBytes, DefaultArtifactsMinBodyBytes)
	setDefault(&a.MaxArtifactBytes, DefaultArtifactsMaxArtifactBytes)
	setDefault(&a.MaxTotalBytes, DefaultArtifactsMaxTotalBytes)
	setDefault(&a.RateLimitRequests, DefaultArtifactsRateLimitRequests)
	setDefault(&a.RateLimitWindowSeconds, DefaultArtifactsRateLimitWindowSeconds)
	setDefault(&a.QueueSize, DefaultArtifactsQueueSize)
	a.Upload = a.Upload.withDefaults()
	return a
}

func setDefault[T int | int64](value *T, fallback T) {
	if *value == 0 {
		*value = fallback
	}
}

// applyEnv overrides the settings with the GIDEON_ARTIFACTS_* variables.
func (a *Artifacts) applyEnv() error {
	if v := os.Getenv("GIDEON_ARTIFACTS_ENABLED"); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("GIDEON_ARTIFACTS_ENABLED must be a boolean: %w", err)
		}
		a.Enabled = parsed
	}
	if v := os.Getenv("GIDEON_ARTIFACTS_DIRECTORY"); v != "" {
		a.Directory = v
	}
	for name, target := range map[string]*int64{
		"GIDEON_ARTIFACTS_MIN_BODY_BYTES":     &a.MinBodyBytes,
		"GIDEON_ARTIFACTS_MAX_ARTIFACT_BYTES": &a.MaxArtifactBytes,
		"GIDEON_ARTIFACTS_MAX_TOTAL_BYTES":    &a.MaxTotalBytes,
	} {
		if v := os.Getenv(name); v != "" {
			parsed, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return fmt.Errorf("%s must be an integer: %w", name, err)
			}
			*target = parsed
		}
	}
	for name, target := range map[string]*int{
		"GIDEON_ARTIFACTS_RATE_LIMIT_REQUESTS":       &a.RateLimitRequests,
		"GIDEON_ARTIFACTS_RATE_LIMIT_WINDOW_SECONDS": &a.RateLimitWindowSeconds,
		"GIDEON_ARTIFACTS_QUEUE_SIZE":                &a.QueueSize,
	} {
		if v := os.Getenv(name); v != "" {
			parsed, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("%s must be an integer: %w", name, err)
			}
			*target = parsed
		}
	}
	return a.Upload.applyEnv()
}

// validateArtifacts checks the capture settings. Nothing is captured while it
// is disabled, so its other fields are not checked then, except that the upload
// API cannot work without it.
func validateArtifacts(config Artifacts, filename string) []ValidationIssue {
	issues := validateArtifactUpload(config, filename)
	if !config.Enabled {
		return issues
	}
	config = config.WithDefaults()

	add := func(format string, args ...any) {
		issues = append(issues, ValidationIssue{Level: LevelError, Message: fmt.Sprintf(format, args...), Filename: filename})
	}
	for _, field := range []struct {
		name  string
		value int64
	}{
		{"minBodyBytes", config.MinBodyBytes},
		{"maxArtifactBytes", config.MaxArtifactBytes},
		{"maxTotalBytes", config.MaxTotalBytes},
		{"rateLimitRequests", int64(config.RateLimitRequests)},
		{"rateLimitWindowSeconds", int64(config.RateLimitWindowSeconds)},
		{"queueSize", int64(config.QueueSize)},
	} {
		if field.value < 0 {
			add("artifacts %s must be greater than zero", field.name)
		}
	}
	if config.MaxArtifactBytes > maxArtifactBytesCeiling {
		add("artifacts maxArtifactBytes must be at most %d", maxArtifactBytesCeiling)
	}
	if config.QueueSize > maxArtifactQueueSize {
		add("artifacts queueSize must be at most %d", maxArtifactQueueSize)
	}
	if config.MaxTotalBytes > 0 && config.MaxTotalBytes < config.MaxArtifactBytes {
		add("artifacts maxTotalBytes must not be smaller than maxArtifactBytes")
	}
	return issues
}
