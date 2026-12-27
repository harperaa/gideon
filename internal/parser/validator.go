package parser

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	LevelError   = "error"
	LevelWarning = "warning"
	minPort      = 1
	maxPort      = 65535
)

// ValidationIssue is a single validation finding, either an error or a warning
type ValidationIssue struct {
	Level    string
	Message  string
	Filename string
}

// ValidationResult holds all validation issues for a single configuration file
type ValidationResult struct {
	Filename string
	Issues   []ValidationIssue
}

// ValidateResult aggregates validation results across all configuration files
type ValidateResult struct {
	Results       []ValidationResult
	TotalErrors   int
	TotalWarnings int
}

// ServiceValidator is the interface that protocol and plugin validators implement
type ServiceValidator interface {
	Name() string
	Validate(config GideonServiceConfiguration) []ValidationIssue
}

var (
	serviceValidators   []ServiceValidator
	serviceValidatorsMu sync.Mutex
)

// RegisterServiceValidator adds a ServiceValidator to the global registry
func RegisterServiceValidator(v ServiceValidator) {
	serviceValidatorsMu.Lock()
	defer serviceValidatorsMu.Unlock()
	serviceValidators = append(serviceValidators, v)
}

// ResetServiceValidators clears the global validator registry (for test isolation)
func ResetServiceValidators() {
	serviceValidatorsMu.Lock()
	defer serviceValidatorsMu.Unlock()
	serviceValidators = nil
}

// GetServiceValidators returns a copy of the current validator registry
func GetServiceValidators() []ServiceValidator {
	serviceValidatorsMu.Lock()
	defer serviceValidatorsMu.Unlock()
	return append([]ServiceValidator(nil), serviceValidators...)
}

var validProtocols = []string{"http", "ssh", "tcp", "mcp", "telnet", "ftp"}

// Validate checks service configurations and returns all errors and warnings
func Validate(services []GideonServiceConfiguration, parseIssues []ValidationIssue) ValidateResult {
	resultMap := make(map[string]*ValidationResult)

	for _, issue := range parseIssues {
		r, ok := resultMap[issue.Filename]
		if !ok {
			r = &ValidationResult{Filename: issue.Filename}
			resultMap[issue.Filename] = r
		}
		r.Issues = append(r.Issues, issue)
	}

	for i := range services {
		r := getResult(resultMap, services[i].Filename)
		services[i].Address = strings.TrimSpace(services[i].Address)

		r.Issues = append(r.Issues, validateAddress(services[i])...)
		r.Issues = append(r.Issues, validateCommands(services[i])...)
		r.Issues = append(r.Issues, validateFallbackCommand(services[i])...)
		r.Issues = append(r.Issues, validatePluginConfig(services[i])...)
		r.Issues = append(r.Issues, validateDerivedConfiguration(services[i])...)

		for _, v := range GetServiceValidators() {
			r.Issues = append(r.Issues, v.Validate(services[i])...)
		}

		protocolSchemaError := false
		for _, issue := range r.Issues {
			if issue.Level == LevelError && strings.Contains(issue.Message, "/protocol") && strings.Contains(issue.Message, "must be one of") {
				protocolSchemaError = true
				break
			}
		}
		if !protocolSchemaError {
			r.Issues = append(r.Issues, validateProtocol(services[i])...)
		}
	}

	detectCollisions(services, resultMap)

	return buildResult(resultMap)
}

// Validate is also a public entry point, so these invariants must not depend
// on the file/JSON parser having run first.
func validateDerivedConfiguration(svc GideonServiceConfiguration) []ValidationIssue {
	var issues []ValidationIssue
	for _, problem := range svc.Plugin.rateLimitProblems() {
		issues = append(issues, ValidationIssue{Level: LevelError, Message: "invalid rate limiting config: " + problem})
	}
	if err := svc.CompileTrustedProxies(); err != nil {
		issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error()})
	}
	if _, rendered := svc.baitState(); !rendered {
		issues = append(issues, ValidationIssue{Level: LevelError, Message: "bait templates were not rendered"})
	}
	if len(svc.Apps) != len(svc.Mounts.apps()) {
		issues = append(issues, ValidationIssue{Level: LevelError, Message: "mounts were not prepared: they need an HTTP service and the core configuration"})
	}
	return issues
}

func getResult(resultMap map[string]*ValidationResult, filename string) *ValidationResult {
	r, ok := resultMap[filename]
	if !ok {
		r = &ValidationResult{Filename: filename}
		resultMap[filename] = r
	}
	return r
}

func validateProtocol(svc GideonServiceConfiguration) []ValidationIssue {
	if slices.Contains(validProtocols, strings.ToLower(svc.Protocol)) {
		return nil
	}

	return []ValidationIssue{{
		Level:   LevelError,
		Message: fmt.Sprintf("invalid protocol %q, valid: %s", svc.Protocol, strings.Join(validProtocols, ", ")),
	}}
}
func validateAddress(svc GideonServiceConfiguration) []ValidationIssue {
	address := svc.Address
	if address == "" {
		return []ValidationIssue{{Level: LevelError, Message: "address is empty"}}
	}

	if strings.Contains(address, "/") {
		return nil
	}

	lastColon := strings.LastIndex(address, ":")
	if lastColon == -1 {
		return []ValidationIssue{{
			Level:   LevelWarning,
			Message: fmt.Sprintf("address %q has invalid port format or port out of range (%d-%d)", address, minPort, maxPort),
		}}
	}
	portStr := address[lastColon+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < minPort || port > maxPort {
		return []ValidationIssue{{
			Level:   LevelWarning,
			Message: fmt.Sprintf("address %q has invalid port format or port out of range (%d-%d)", address, minPort, maxPort),
		}}
	}
	return nil
}

func validateCommands(svc GideonServiceConfiguration) []ValidationIssue {
	var issues []ValidationIssue
	for j, cmd := range svc.Commands {
		if cmd.RegexStr == "" {
			issues = append(issues, ValidationIssue{
				Level:   LevelError,
				Message: fmt.Sprintf("command[%d] has empty regex", j),
			})
		}

		if !IsValidSeverity(cmd.Severity) {
			issues = append(issues, ValidationIssue{
				Level:   LevelError,
				Message: fmt.Sprintf("command[%d] has invalid severity %q, must be one of: %s", j, cmd.Severity, strings.Join(Severities, ", ")),
			})
		}

		if !IsValidStage(cmd.Stage) {
			issues = append(issues, ValidationIssue{
				Level:   LevelError,
				Message: fmt.Sprintf("command[%d] has invalid stage %q, must be one of: %s", j, cmd.Stage, strings.Join(Stages, ", ")),
			})
		}

		// An FTP rule may only classify what it matches: the reply is built in.
		if cmd.Handler == "" && cmd.Plugin == "" && cmd.Bait == "" && svc.Protocol != "ftp" && !isIntentionalHTTPEmptyResponse(svc, cmd) {
			issues = append(issues, ValidationIssue{
				Level:   LevelWarning,
				Message: fmt.Sprintf("command[%d] has empty handler and no plugin, matched requests will produce no output", j),
			})
		}

		for _, header := range cmd.Headers {
			if !strings.Contains(header, ":") {
				issues = append(issues, ValidationIssue{
					Level:   LevelWarning,
					Message: fmt.Sprintf("command[%d].headers has malformed entry (no colon): %q", j, header),
				})
			}
		}
	}
	return issues
}

func validateFallbackCommand(svc GideonServiceConfiguration) []ValidationIssue {
	var issues []ValidationIssue
	fb := svc.FallbackCommand
	if fb.Handler == "" && fb.Plugin == "" && fb.Bait == "" {
		return nil
	}

	if fb.RegexStr != "" {
		if _, err := regexp.Compile(fb.RegexStr); err != nil {
			issues = append(issues, ValidationIssue{
				Level:   LevelError,
				Message: fmt.Sprintf("fallbackCommand has invalid regex: %v", err),
			})
		}
	}

	if !IsValidSeverity(fb.Severity) {
		issues = append(issues, ValidationIssue{
			Level:   LevelError,
			Message: fmt.Sprintf("fallbackCommand has invalid severity %q, must be one of: %s", fb.Severity, strings.Join(Severities, ", ")),
		})
	}

	if !IsValidStage(fb.Stage) {
		issues = append(issues, ValidationIssue{
			Level:   LevelError,
			Message: fmt.Sprintf("fallbackCommand has invalid stage %q, must be one of: %s", fb.Stage, strings.Join(Stages, ", ")),
		})
	}
	return issues
}

func validatePluginConfig(svc GideonServiceConfiguration) []ValidationIssue {
	var issues []ValidationIssue
	if svc.Protocol == "tcp" && svc.DeadlineTimeoutSeconds == 0 && len(svc.Commands) > 0 {
		issues = append(issues, ValidationIssue{
			Level:   LevelWarning,
			Message: "deadlineTimeoutSeconds is not set, connections have no deadline",
		})
	} else if (svc.Protocol == "telnet" || svc.Protocol == "ssh") && svc.DeadlineTimeoutSeconds == 0 && len(svc.Commands) > 0 {
		issues = append(issues, ValidationIssue{
			Level:   LevelWarning,
			Message: "deadlineTimeoutSeconds is not set, connections may be closed immediately",
		})
	}

	// ExpandPluginEnv has already resolved allowed references, so any
	// reference left here names a variable the field may not read.
	for _, field := range []struct{ name, value, allowed string }{
		{"plugin.host", svc.Plugin.Host, LLMHostEnvVar},
		{"plugin.llmModel", svc.Plugin.LLMModel, LLMModelEnvVar},
	} {
		if IsPluginEnvRefSyntax(field.value) {
			issues = append(issues, ValidationIssue{
				Level:   LevelError,
				Message: fmt.Sprintf("%s %q is not expanded: only ${%s} (optionally ${%s:-default}) is read from the environment", field.name, strings.TrimSpace(field.value), field.allowed, field.allowed),
			})
		}
	}

	if _, isRef := EnvRef(svc.Plugin.OpenAISecretKey); IsEnvRefSyntax(svc.Plugin.OpenAISecretKey) && !isRef {
		issues = append(issues, ValidationIssue{
			Level:   LevelWarning,
			Message: fmt.Sprintf("openAISecretKey %q is not expanded: only ${OPEN_AI_SECRET_KEY} and ${*_API_KEY} references are read from the environment, so this variable is never read", strings.TrimSpace(svc.Plugin.OpenAISecretKey)),
		})
	} else if svc.Plugin.OpenAISecretKey != "" && !isRef {
		issues = append(issues, ValidationIssue{
			Level:   LevelWarning,
			Message: "openAISecretKey is set inline in config — prefer OPEN_AI_SECRET_KEY, or a \"${PROVIDER_API_KEY}\" reference for a custom host, to avoid exposing secrets in version control",
		})
	}
	return issues
}

func isIntentionalHTTPEmptyResponse(svc GideonServiceConfiguration, cmd Command) bool {
	if svc.Protocol != "http" || cmd.Handler != "" || cmd.Plugin != "" {
		return false
	}
	if cmd.StatusCode == 204 || cmd.StatusCode == 205 || cmd.StatusCode == 304 ||
		(cmd.StatusCode >= 300 && cmd.StatusCode < 400 && hasHeader(cmd.Headers, "Location")) ||
		(cmd.StatusCode == 401 && hasHeader(cmd.Headers, "WWW-Authenticate")) {
		return true
	}
	return false
}

func hasHeader(headers []string, name string) bool {
	for _, header := range headers {
		parts := strings.SplitN(header, ":", 2)
		if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), name) {
			return true
		}
	}
	return false
}

func detectCollisions(services []GideonServiceConfiguration, resultMap map[string]*ValidationResult) {
	collisionMap := make(map[string][]int)
	for i, svc := range services {
		key := svc.Protocol + " " + strings.TrimSpace(svc.Address)
		collisionMap[key] = append(collisionMap[key], i)
	}

	for _, indices := range collisionMap {
		if len(indices) > 1 {
			for _, idx := range indices {
				svc := services[idx]
				r := resultMap[svc.Filename]
				r.Issues = append(r.Issues, ValidationIssue{
					Level:   LevelError,
					Message: fmt.Sprintf("address %s:%s is used by multiple services", svc.Protocol, svc.Address),
				})
			}
		}
	}
}

func buildResult(resultMap map[string]*ValidationResult) ValidateResult {
	var results []ValidationResult
	var totalErrors, totalWarnings int
	for _, r := range resultMap {
		results = append(results, *r)

		for _, issue := range r.Issues {
			switch issue.Level {
			case LevelError:
				totalErrors++
			case LevelWarning:
				totalWarnings++
			}
		}
	}
	return ValidateResult{
		Results:       results,
		TotalErrors:   totalErrors,
		TotalWarnings: totalWarnings,
	}
}

// Print writes validation results to stdout, sorted by filename
func (r ValidateResult) Print() {
	sort.Slice(r.Results, func(i, j int) bool {
		return r.Results[i].Filename < r.Results[j].Filename
	})

	for _, result := range r.Results {
		hasErrors := false
		for _, issue := range result.Issues {
			if issue.Level == LevelError {
				hasErrors = true
				break
			}
		}

		if len(result.Issues) == 0 {
			fmt.Printf("OK %s\n", result.Filename)
		} else if hasErrors {
			fmt.Printf("FAIL %s\n", result.Filename)
			for _, issue := range result.Issues {
				fmt.Printf("  %s: %s\n", strings.ToUpper(issue.Level), issue.Message)
			}
		} else {
			fmt.Printf("WARN %s\n", result.Filename)
			for _, issue := range result.Issues {
				fmt.Printf("  %s: %s\n", strings.ToUpper(issue.Level), issue.Message)
			}
		}
	}

	fmt.Printf("\n%d errors, %d warnings\n", r.TotalErrors, r.TotalWarnings)
}

// ExitCode returns 1 if there are errors, 0 otherwise
func (r ValidateResult) ExitCode() int {
	if r.TotalErrors > 0 {
		return 1
	}
	return 0
}

// validateLiveEvents checks the live event stream settings. A disabled stream
// opens no listener, so its other fields are not checked.
func validateLiveEvents(config LiveEvents, filename string) []ValidationIssue {
	if !config.Enabled {
		return nil
	}

	var issues []ValidationIssue
	add := func(level, message string) {
		issues = append(issues, ValidationIssue{Level: level, Message: message, Filename: filename})
	}

	switch {
	case strings.TrimSpace(config.BearerToken) == "":
		add(LevelError, "liveEvents is enabled but bearerToken is empty: set "+LiveEventsTokenEnvVar)
	case IsEnvRefSyntax(config.BearerToken):
		add(LevelError, fmt.Sprintf("liveEvents bearerToken is not expanded: only ${%s} is read from the environment", LiveEventsTokenEnvVar))
	}

	// An empty address means the loopback default.
	if config.ListenAddress == "" {
		return issues
	}
	host, port, err := net.SplitHostPort(config.ListenAddress)
	if err != nil {
		add(LevelError, fmt.Sprintf("liveEvents listenAddress %q must be host:port", config.ListenAddress))
		return issues
	}
	if n, err := strconv.Atoi(port); err != nil || n < minPort || n > maxPort {
		add(LevelError, fmt.Sprintf("liveEvents listenAddress %q must have a port from %d to %d", config.ListenAddress, minPort, maxPort))
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		add(LevelWarning, fmt.Sprintf("liveEvents listenAddress %q is not a loopback address: events contain captured credentials and are served without TLS", config.ListenAddress))
	}
	return issues
}

// ValidateCore checks the core configuration and returns all errors and warnings
func ValidateCore(config *GideonCoreConfigurations, filename string) ValidateResult {
	var issues []ValidationIssue

	switch config.Core.Banner {
	case "", BannerAuto, BannerAlways, BannerNever:
	default:
		issues = append(issues, ValidationIssue{
			Level:    LevelError,
			Message:  fmt.Sprintf("banner %q must be auto, always, or never", config.Core.Banner),
			Filename: filename,
		})
	}

	if config.Core.Tracings.RabbitMQ.Enabled && config.Core.Tracings.RabbitMQ.URI == "" {
		issues = append(issues, ValidationIssue{
			Level:    LevelError,
			Message:  "rabbitMQ is enabled but URI is empty",
			Filename: filename,
		})
	}

	if config.Core.GideonCloud.Enabled {
		if config.Core.GideonCloud.URI == "" {
			issues = append(issues, ValidationIssue{
				Level:    LevelError,
				Message:  "gideon-cloud is enabled but URI is empty",
				Filename: filename,
			})
		}
		if config.Core.GideonCloud.AuthToken == "" {
			issues = append(issues, ValidationIssue{
				Level:    LevelError,
				Message:  "gideon-cloud is enabled but auth-token is empty",
				Filename: filename,
			})
		}
	}

	if config.Core.MCPDeploy.Enabled && config.Core.MCPDeploy.AuthToken == "" {
		issues = append(issues, ValidationIssue{
			Level:    LevelError,
			Message:  "mcp-deploy is enabled but auth-token is empty",
			Filename: filename,
		})
	}

	if config.Core.Prometheus.Enabled {
		if config.Core.Prometheus.Path == "" {
			issues = append(issues, ValidationIssue{
				Level:    LevelError,
				Message:  "prometheus is configured but path is empty",
				Filename: filename,
			})
		} else if !strings.HasPrefix(config.Core.Prometheus.Path, "/") {
			issues = append(issues, ValidationIssue{
				Level:    LevelError,
				Message:  fmt.Sprintf("prometheus path %q must start with /", config.Core.Prometheus.Path),
				Filename: filename,
			})
		}
		if config.Core.Prometheus.Port == "" {
			issues = append(issues, ValidationIssue{
				Level:    LevelError,
				Message:  "prometheus is configured but port is empty",
				Filename: filename,
			})
		}
	}

	issues = append(issues, validateArtifacts(config.Core.Artifacts, filename)...)
	issues = append(issues, validateAnalyst(config.Core.Analyst, filename)...)
	issues = append(issues, validateEnrichment(config.Core.Enrichment, filename)...)
	issues = append(issues, validateDetonation(config.Core.Detonation, config.Core.Artifacts.WithDefaults().Directory, filename)...)
	issues = append(issues, validateCanaries(config, filename)...)

	if config.Core.Logging.LogsPath != "" {
		parentDir := filepath.Dir(config.Core.Logging.LogsPath)
		if _, err := os.Stat(parentDir); os.IsNotExist(err) {
			issues = append(issues, ValidationIssue{
				Level:    LevelWarning,
				Message:  fmt.Sprintf("logs path %q: parent directory %q does not exist", config.Core.Logging.LogsPath, parentDir),
				Filename: filename,
			})
		}
	}

	issues = append(issues, validateLiveEvents(config.Core.Tracings.LiveEvents, filename)...)

	var totalErrors int
	for _, issue := range issues {
		if issue.Level == LevelError {
			totalErrors++
		}
	}

	return ValidateResult{
		Results: []ValidationResult{
			{Filename: filename, Issues: issues},
		},
		TotalErrors:   totalErrors,
		TotalWarnings: len(issues) - totalErrors,
	}
}
