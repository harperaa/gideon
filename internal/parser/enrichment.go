package parser

import (
	"fmt"
	"os"
	"strings"
)

// Environment names of the reputation service keys. They have no field in the
// configuration file.
const (
	AbuseIPDBKeyEnvVar = "ABUSEIPDB_API_KEY"
	GreyNoiseKeyEnvVar = "GREYNOISE_API_KEY"
)

// Defaults of the enrichment settings.
const (
	DefaultEnrichmentCacheTTLSeconds  = 86_400
	DefaultEnrichmentLookupsPerMinute = 30
	DefaultEnrichmentQueueSize        = 256

	maxEnrichmentLimit      = 10_000
	maxEnrichmentTTLSeconds = 30 * 24 * 3600
)

// Enrichment controls the passive lookups about source addresses. It is
// disabled by default. Zero limits mean the defaults above.
type Enrichment struct {
	Enabled bool `yaml:"enabled"`
	// ASNDatabase is the path of a MaxMind-format (.mmdb) ASN database.
	ASNDatabase string `yaml:"asnDatabase"`
	// ReverseDNS asks the system resolver for the name of each address. The
	// name server that answers can belong to the owner of the address, who then
	// sees the query of the resolver.
	ReverseDNS       bool `yaml:"reverseDNS"`
	CacheTTLSeconds  int  `yaml:"cacheTTLSeconds"`
	LookupsPerMinute int  `yaml:"lookupsPerMinute"`
	QueueSize        int  `yaml:"queueSize"`

	// AbuseIPDBKey and GreyNoiseKey come only from the environment.
	AbuseIPDBKey string `yaml:"-"`
	GreyNoiseKey string `yaml:"-"`
}

// WithDefaults returns a copy with the defaults in place of zero values.
func (e Enrichment) WithDefaults() Enrichment {
	setDefault(&e.CacheTTLSeconds, DefaultEnrichmentCacheTTLSeconds)
	setDefault(&e.LookupsPerMinute, DefaultEnrichmentLookupsPerMinute)
	setDefault(&e.QueueSize, DefaultEnrichmentQueueSize)
	return e
}

// applyEnv overrides the settings with the environment and reads the keys.
func (e *Enrichment) applyEnv() error {
	e.AbuseIPDBKey = strings.TrimSpace(os.Getenv(AbuseIPDBKeyEnvVar))
	e.GreyNoiseKey = strings.TrimSpace(os.Getenv(GreyNoiseKeyEnvVar))
	resolveEnvSetting(&e.ASNDatabase, "GIDEON_ENRICHMENT_ASN_DATABASE")
	if err := resolveEnvBool(&e.Enabled, "GIDEON_ENRICHMENT_ENABLED"); err != nil {
		return err
	}
	return resolveEnvBool(&e.ReverseDNS, "GIDEON_ENRICHMENT_REVERSE_DNS")
}

func validateEnrichment(config Enrichment, filename string) []ValidationIssue {
	if !config.Enabled {
		return nil
	}
	config = config.WithDefaults()

	var issues []ValidationIssue
	add := func(format string, args ...any) {
		issues = append(issues, ValidationIssue{Level: LevelError, Message: fmt.Sprintf(format, args...), Filename: filename})
	}
	if config.ASNDatabase == "" && !config.ReverseDNS && config.AbuseIPDBKey == "" && config.GreyNoiseKey == "" {
		add("enrichment is enabled but has no source: set asnDatabase, reverseDNS, %s or %s", AbuseIPDBKeyEnvVar, GreyNoiseKeyEnvVar)
	}
	for _, field := range []struct {
		name       string
		value, max int
	}{
		{"cacheTTLSeconds", config.CacheTTLSeconds, maxEnrichmentTTLSeconds},
		{"lookupsPerMinute", config.LookupsPerMinute, maxEnrichmentLimit},
		{"queueSize", config.QueueSize, maxEnrichmentLimit},
	} {
		if field.value < 1 || field.value > field.max {
			add("enrichment %s must be from 1 to %d", field.name, field.max)
		}
	}
	return issues
}
