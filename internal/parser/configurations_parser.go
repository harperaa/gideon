package parser

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/webapps"
	log "github.com/sirupsen/logrus"
	"gopkg.in/yaml.v3"
)

// GideonCoreConfigurations is the struct that contains the configurations of the core
type GideonCoreConfigurations struct {
	Core struct {
		Logging     Logging     `yaml:"logging"`
		Tracings    Tracings    `yaml:"tracings"`
		Prometheus  Prometheus  `yaml:"prometheus"`
		GideonCloud GideonCloud `yaml:"gideon-cloud"`
		MCPDeploy   MCPDeploy   `yaml:"mcp-deploy"`
		Artifacts   Artifacts   `yaml:"artifacts"`
		Analyst     Analyst     `yaml:"analyst"`
		Enrichment  Enrichment  `yaml:"enrichment"`
		Detonation  Detonation  `yaml:"detonation"`
		Canaries    Canaries    `yaml:"canaries"`

		Identity IdentityConfig `yaml:"identity"`
		Persona  PersonaConfig  `yaml:"persona"`
		Bait     BaitConfig     `yaml:"bait"`

		// Banner is one of the Banner* constants. Empty means BannerAuto.
		Banner string `yaml:"banner"`
	}
}

// Values of core.banner, which controls what `gideon run` prints at startup.
const (
	// BannerAuto prints the art only on a terminal, and the version always.
	BannerAuto = "auto"
	// BannerAlways prints the art everywhere, for example in `docker logs`.
	BannerAlways = "always"
	// BannerNever prints nothing.
	BannerNever = "never"
)

// MCPDeploy controls the operator-only gideon:deploy MCP tool.
// It is disabled by default; when enabled, every call must carry AuthToken.
type MCPDeploy struct {
	Enabled   bool   `yaml:"enabled"`
	AuthToken string `yaml:"auth-token"`
}

// Logging is the struct that contains the configurations of the logging
type Logging struct {
	Debug               bool   `yaml:"debug"`
	DebugReportCaller   bool   `yaml:"debugReportCaller"`
	LogDisableTimestamp bool   `yaml:"logDisableTimestamp"`
	LogsPath            string `yaml:"logsPath,omitempty"`
}

// Tracings is the struct that contains the configurations of the tracings
type Tracings struct {
	RabbitMQ   `yaml:"rabbit-mq"`
	LiveEvents LiveEvents `yaml:"liveEvents"`
}

// Defaults and environment names of the live event stream.
const (
	DefaultLiveEventsListenAddress = "127.0.0.1:2113"
	LiveEventsTokenEnvVar          = "GIDEON_LIVE_EVENTS_TOKEN"
)

// LiveEvents controls the operator-only live event stream: a Server-Sent
// Events endpoint that pushes every tracer event to authenticated subscribers.
// It is disabled by default and refuses to start without a bearer token.
type LiveEvents struct {
	Enabled bool `yaml:"enabled"`
	// ListenAddress defaults to DefaultLiveEventsListenAddress.
	ListenAddress string `yaml:"listenAddress"`
	// BearerToken is usually "${GIDEON_LIVE_EVENTS_TOKEN}"; no other
	// environment variable is expanded here.
	BearerToken string `yaml:"bearerToken"`
}

// resolve applies the environment overrides and defaults. A reference to an
// unset GIDEON_LIVE_EVENTS_TOKEN resolves to an empty token, which validation
// and startup reject when the stream is enabled.
func (l *LiveEvents) resolve() error {
	if v := os.Getenv("GIDEON_LIVE_EVENTS_ENABLED"); v != "" {
		parsed, err := strconv.ParseBool(v)
		if err != nil {
			return fmt.Errorf("GIDEON_LIVE_EVENTS_ENABLED must be a boolean: %w", err)
		}
		l.Enabled = parsed
	}
	if v := os.Getenv("GIDEON_LIVE_EVENTS_LISTEN_ADDRESS"); v != "" {
		l.ListenAddress = v
	}
	l.ListenAddress = strings.TrimSpace(l.ListenAddress)
	if l.ListenAddress == "" {
		l.ListenAddress = DefaultLiveEventsListenAddress
	}

	l.BearerToken = strings.TrimSpace(l.BearerToken)
	if m := envRefPattern.FindStringSubmatch(l.BearerToken); m != nil && m[1] == LiveEventsTokenEnvVar {
		l.BearerToken = ""
	}
	if v := strings.TrimSpace(os.Getenv(LiveEventsTokenEnvVar)); v != "" {
		l.BearerToken = v
	}
	return nil
}

type GideonCloud struct {
	Enabled                bool   `yaml:"enabled"`
	URI                    string `yaml:"uri"`
	AuthToken              string `yaml:"auth-token"`
	PollingIntervalSeconds int    `yaml:"pollingIntervalSeconds"`
}
type RabbitMQ struct {
	Enabled bool   `yaml:"enabled"`
	URI     string `yaml:"uri"`
}
type Prometheus struct {
	Enabled bool   `yaml:"enabled"`
	Path    string `yaml:"path"`
	Port    string `yaml:"port"`
}

type Plugin struct {
	OpenAISecretKey         string `yaml:"openAISecretKey" json:"openAISecretKey,omitempty"`
	Host                    string `yaml:"host" json:"host,omitempty"`
	LLMModel                string `yaml:"llmModel" json:"llmModel,omitempty"`
	LLMProvider             string `yaml:"llmProvider" json:"llmProvider,omitempty"`
	Prompt                  string `yaml:"prompt" json:"prompt,omitempty"`
	InputValidationEnabled  bool   `yaml:"inputValidationEnabled" json:"inputValidationEnabled,omitempty"`
	InputValidationPrompt   string `yaml:"inputValidationPrompt" json:"inputValidationPrompt,omitempty"`
	OutputValidationEnabled bool   `yaml:"outputValidationEnabled" json:"outputValidationEnabled,omitempty"`
	OutputValidationPrompt  string `yaml:"outputValidationPrompt" json:"outputValidationPrompt,omitempty"`
	RateLimitEnabled        bool   `yaml:"rateLimitEnabled" json:"rateLimitEnabled,omitempty"`
	RateLimitRequests       int    `yaml:"rateLimitRequests" json:"rateLimitRequests,omitempty"`
	RateLimitWindowSeconds  int    `yaml:"rateLimitWindowSeconds" json:"rateLimitWindowSeconds,omitempty"`

	// The global limit counts the requests of all clients of the service, in
	// addition to the per-IP limit above. It is off by default.
	GlobalRateLimitEnabled       bool `yaml:"globalRateLimitEnabled" json:"globalRateLimitEnabled,omitempty"`
	GlobalRateLimitRequests      int  `yaml:"globalRateLimitRequests" json:"globalRateLimitRequests,omitempty"`
	GlobalRateLimitWindowSeconds int  `yaml:"globalRateLimitWindowSeconds" json:"globalRateLimitWindowSeconds,omitempty"`

	// StaticAnswers says when an LLM shell answers simple commands itself: one
	// of the StaticAnswers* constants. Empty means StaticAnswersAuto.
	StaticAnswers string `yaml:"staticAnswers" json:"staticAnswers,omitempty"`

	// ReasoningPackPath is a private problem pack for plugins that have a
	// reasoning gate. Empty means the built-in problems only.
	ReasoningPackPath string `yaml:"reasoningPackPath" json:"reasoningPackPath,omitempty"`
}

// Values of Plugin.StaticAnswers.
const (
	// StaticAnswersAuto leaves what describes the host, such as uname, to the
	// model when the service has a prompt or uname rule of its own.
	StaticAnswersAuto = "auto"
	// StaticAnswersAlways answers it from the persona and installation as well.
	StaticAnswersAlways = "always"
	// StaticAnswersNever leaves every command to the model.
	StaticAnswersNever = "never"
)

// rateLimitProblems describes every enabled limit whose values are not
// positive.
func (p Plugin) rateLimitProblems() []string {
	var problems []string
	if p.RateLimitEnabled && (p.RateLimitRequests <= 0 || p.RateLimitWindowSeconds <= 0) {
		problems = append(problems, "rateLimitRequests and rateLimitWindowSeconds must be > 0")
	}
	if p.GlobalRateLimitEnabled && (p.GlobalRateLimitRequests <= 0 || p.GlobalRateLimitWindowSeconds <= 0) {
		problems = append(problems, "globalRateLimitRequests and globalRateLimitWindowSeconds must be > 0")
	}
	return problems
}

// GideonServiceConfiguration is the struct that contains the configurations of the honeypot service
type GideonServiceConfiguration struct {
	Filename               string    `yaml:"-" json:"-"`
	ApiVersion             string    `yaml:"apiVersion" json:"apiVersion,omitempty"`
	Protocol               string    `yaml:"protocol" json:"protocol"`
	Address                string    `yaml:"address" json:"address"`
	Commands               []Command `yaml:"commands" json:"commands,omitempty"`
	Tools                  []Tool    `yaml:"tools" json:"tools,omitempty"`
	FallbackCommand        Command   `yaml:"fallbackCommand" json:"fallbackCommand,omitempty"`
	ServerVersion          string    `yaml:"serverVersion" json:"serverVersion,omitempty"`
	ServerName             string    `yaml:"serverName" json:"serverName,omitempty"`
	DeadlineTimeoutSeconds int       `yaml:"deadlineTimeoutSeconds" json:"deadlineTimeoutSeconds,omitempty"`
	PasswordRegex          string    `yaml:"passwordRegex" json:"passwordRegex,omitempty"`
	Description            string    `yaml:"description" json:"description,omitempty"`
	Banner                 string    `yaml:"banner" json:"banner,omitempty"`
	Plugin                 Plugin    `yaml:"plugin" json:"plugin,omitempty"`
	TLSCertPath            string    `yaml:"tlsCertPath" json:"tlsCertPath,omitempty"`
	TLSKeyPath             string    `yaml:"tlsKeyPath" json:"tlsKeyPath,omitempty"`
	// HostRole makes an SSH service another host of the organization, with its
	// own name and host key. ApplyPersona clears it when that is the decoy host
	// itself. Empty means the decoy host.
	HostRole string `yaml:"hostRole,omitempty" json:"hostRole,omitempty"`
	// MaxHistory caps how many session history entries are kept for LLM context
	// on interactive TCP sessions. Zero means use the built-in
	// default of 20 entries.
	MaxHistory int `yaml:"maxHistory,omitempty" json:"maxHistory,omitempty"`
	// Framing, when set, tells the TCP read loop how to delimit one message,
	// so binary protocols are read one frame at a time (handling split reads and
	// pipelined messages). When nil, the loop accumulates bytes opportunistically
	// until a handler matches.
	Framing *Framing `yaml:"framing,omitempty" json:"framing,omitempty"`
	// WireEncoding controls how TCP regexes and static handlers map strings to
	// bytes. The zero value and "utf8" preserve the historical text behavior;
	// "latin1" provides a one-rune-per-byte mapping for binary protocols.
	WireEncoding string `yaml:"wireEncoding,omitempty" json:"wireEncoding,omitempty"`
	// WirePlugins names the protocol wire-plugins this service should run (e.g.
	// "vnc" or an externally installed plugin). Empty means run no wire plugins.
	// Scoping plugins per service avoids, e.g., the NTLM
	// signature scanner running on unrelated text services.
	WirePlugins []string `yaml:"wirePlugins,omitempty" json:"wirePlugins,omitempty"`
	// TrustedProxies is a list of CIDRs (or bare IPs) of upstream proxies whose
	// X-Forwarded-For / X-Real-IP headers can be trusted. When empty, those
	// headers are ignored and the immediate TCP peer is used as source IP.
	TrustedProxies     []string     `yaml:"trustedProxies,omitempty" json:"trustedProxies,omitempty"`
	TrustedProxiesNets []*net.IPNet `yaml:"-" json:"-"`
	// SessionCookie is the name of the HTTP session cookie that tells which
	// requests belong together. Empty selects a name that fits the advertised
	// server; SessionCookieNone sends no cookie.
	SessionCookie string `yaml:"sessionCookie,omitempty" json:"sessionCookie,omitempty"`
	// FTP holds the FTP-only settings and the fake file tree.
	FTP *FTP `yaml:"ftp,omitempty" json:"ftp,omitempty"`
	// Mounts holds the other products that an HTTP service serves on its port.
	Mounts *Mounts `yaml:"mounts,omitempty" json:"mounts,omitempty"`
	// Apps holds the mounted web applications. It is set by ApplyPersona.
	Apps []webapps.App `yaml:"-" json:"-"`
	// ToolChain gives an MCP service two more tools that only a client that
	// understands text can use together.
	ToolChain bool `yaml:"toolChain,omitempty" json:"toolChain,omitempty"`
	// RawConfig is the original parsed document (from YAML or the
	// GIDEON_SERVICES_CONFIG JSON) before unmarshalling into this struct.
	// Schema validation prefers it over the struct round-trip so that unknown
	// fields, explicit zero values and empty collections are not lost.
	RawConfig any `yaml:"-" json:"-"`
	// Persona is set by ApplyPersona. Nil means that no persona is configured,
	// and then nothing about the service differs from its own configuration.
	Persona *persona.Persona `yaml:"-" json:"-"`
	// Live fills the variables that change while the service runs. It is set by
	// ApplyPersona, also for an implicit persona.
	Live *persona.Live `yaml:"-" json:"-"`
	// Organization is set by ApplyPersona, also for an implicit persona. Decoys
	// whose pages come from code take their names and versions from it.
	Organization *persona.Persona `yaml:"-" json:"-"`
	// Placeholders is set when variables were filled with placeholders, because
	// the installation has no names yet. Such a service must not run.
	Placeholders bool `yaml:"-" json:"-"`
	// MazeSalt is set by the HTTP strategy from the install seed.
	MazeSalt string `yaml:"-" json:"-"`
	// PromptBait is set by the protocol strategies when prompt bait is on. It is
	// a line of text for clients, and never part of what a language model of the
	// decoy gets.
	PromptBait string `yaml:"-" json:"-"`
}

// SessionCookieNone is the SessionCookie value that turns the cookie off.
const SessionCookieNone = "none"

// Mounts are products that answer on fixed paths of an HTTP service, before its
// commands. Each has a key of its own, and is off without it.
type Mounts struct {
	MCP *MCPMount `yaml:"mcp,omitempty" json:"mcp,omitempty"`
	// AIGateway is the administration of a gateway to language models. It never
	// answers a prompt and keeps nothing of one. Unlike the MCP server, it and the
	// notebook server leave paths that a command names to the command.
	AIGateway bool `yaml:"aiGateway,omitempty" json:"aiGateway,omitempty"`
	// Notebook is a notebook server with a file browser and a terminal.
	Notebook bool `yaml:"notebook,omitempty" json:"notebook,omitempty"`
}

// MCPMount is an MCP server on a web service.
type MCPMount struct {
	ServerName string `yaml:"serverName,omitempty" json:"serverName,omitempty"`
	Tools      []Tool `yaml:"tools" json:"tools,omitempty"`
	// ToolChain is that of GideonServiceConfiguration.
	ToolChain bool `yaml:"toolChain,omitempty" json:"toolChain,omitempty"`
}

// HasToolChain reports whether the service has a tool chain, of its own or on a
// mount.
func (bsc GideonServiceConfiguration) HasToolChain() bool {
	return bsc.ToolChain || bsc.Mounts != nil && bsc.Mounts.MCP != nil && bsc.Mounts.MCP.ToolChain
}

// redactedForLog returns a copy that is safe to log at any level: an inline
// plugin key and the LLM host (the gateway URL) are replaced. An env reference
// such as "${PROVIDER_API_KEY}" is not a secret and is kept.
func (bsc GideonServiceConfiguration) redactedForLog() GideonServiceConfiguration {
	const redacted = "[redacted]"
	if bsc.Plugin.OpenAISecretKey != "" && !IsEnvRefSyntax(bsc.Plugin.OpenAISecretKey) {
		bsc.Plugin.OpenAISecretKey = redacted
	}
	if bsc.Plugin.Host != "" {
		bsc.Plugin.Host = redacted
	}
	bsc.RawConfig = nil
	return bsc
}

func (bsc GideonServiceConfiguration) HashCode() (string, error) {
	data, err := json.Marshal(bsc)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:]), nil
}

// Framing describes a protocol-neutral application-message boundary. It supports
// fixed-size messages, fixed-width and base-128 varint length prefixes, and BER
// top-level TLVs. Binary services should use framing rather than TCP read
// boundaries to decide when a command can be dispatched.
type Framing struct {
	// Mode selects "length-prefix" (the default), "fixed",
	// "varint-length-prefix", or "ber".
	Mode                 string `yaml:"mode,omitempty" json:"mode,omitempty"`
	LengthOffset         int    `yaml:"lengthOffset" json:"lengthOffset,omitempty"`
	LengthSize           int    `yaml:"lengthSize" json:"lengthSize,omitempty"`
	HeaderSize           int    `yaml:"headerSize" json:"headerSize,omitempty"`
	BigEndian            bool   `yaml:"bigEndian" json:"bigEndian,omitempty"`
	LengthIncludesHeader bool   `yaml:"lengthIncludesHeader" json:"lengthIncludesHeader,omitempty"`
	FixedSize            int    `yaml:"fixedSize" json:"fixedSize,omitempty"`
	MaxLengthBytes       int    `yaml:"maxLengthBytes" json:"maxLengthBytes,omitempty"`
}

// Patch describes a binary patch to apply to a static handler response before
// it is written to the TCP connection. The generic patch engine supports:
//
//   - "random"   — write Length cryptographically random bytes at Offset
//   - "filetime" — write 8-byte Windows FILETIME (current UTC time) at Offset
//
// Additional patch types may be defined by wire-plugins and are interpreted
// by those plugins rather than the generic engine.
type Patch struct {
	Type   string `yaml:"type" json:"type"`
	Offset int    `yaml:"offset" json:"offset,omitempty"`
	Length int    `yaml:"length" json:"length,omitempty"`
}

// Command is the struct that contains the configurations of the commands
type Command struct {
	RegexStr   string         `yaml:"regex" json:"regex,omitempty"`
	Regex      *regexp.Regexp `yaml:"-" json:"-"` // This field is parsed, not stored in the config itself.
	Methods    []string       `yaml:"methods" json:"methods,omitempty"`
	Handler    string         `yaml:"handler" json:"handler,omitempty"`
	Headers    []string       `yaml:"headers" json:"headers,omitempty"`
	StatusCode int            `yaml:"statusCode" json:"statusCode,omitempty"`
	Plugin     string         `yaml:"plugin" json:"plugin,omitempty"`
	Name       string         `yaml:"name" json:"name,omitempty"`
	CloseAfter bool           `yaml:"closeAfter" json:"closeAfter,omitempty"`
	TLSUpgrade bool           `yaml:"tlsUpgrade" json:"tlsUpgrade,omitempty"`
	TLSFraming *Framing       `yaml:"tlsFraming,omitempty" json:"tlsFraming,omitempty"`
	// NextFraming replaces the active framing after this command has matched and
	// its response has been written, while preserving any pipelined bytes.
	NextFraming *Framing `yaml:"nextFraming,omitempty" json:"nextFraming,omitempty"`
	Patches     []Patch  `yaml:"patches" json:"patches,omitempty"`
	// BinaryOutput marks a plugin's output as raw (Latin-1 encoded) bytes rather
	// than UTF-8 text, so it is written byte-for-byte like a static handler.
	BinaryOutput bool `yaml:"binaryOutput" json:"binaryOutput,omitempty"`
	// Severity classifies the interactions this command matches: one of the
	// Severity* constants. It is optional; empty leaves the events unclassified.
	Severity string `yaml:"severity" json:"severity,omitempty"`
	// Stage tells which step of an attack this command matches: one of the
	// Stage* constants. It is optional and only recorded on events.
	Stage string `yaml:"stage" json:"stage,omitempty"`
	// Bait is the name of the bait template that gives the response body. Only
	// HTTP supports it, and it replaces Handler and Plugin.
	Bait string `yaml:"bait,omitempty" json:"bait,omitempty"`
	// BaitFile is the rendered template, set by ApplyBait.
	BaitFile *bait.File `yaml:"-" json:"-"`
}

// Severity levels a Command can assign to the interactions it matches.
const (
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Severities lists the accepted Command severity values, lowest first.
var Severities = []string{SeverityLow, SeverityMedium, SeverityHigh}

// IsValidSeverity reports whether severity is empty (unclassified) or one of
// Severities. Values are case-sensitive.
func IsValidSeverity(severity string) bool {
	return severity == "" || slices.Contains(Severities, severity)
}

// Attack stages a Command can assign to the interactions it matches.
const (
	StageConnect     = "connect"
	StageScan        = "scan"
	StageEnumeration = "enumeration"
	StageCredential  = "credential"
	StageCommand     = "command"
	StageDownload    = "download"
	StageUpload      = "upload"
	StageCanary      = "canary"
)

// Stages lists the accepted Command stage values.
var Stages = []string{
	StageConnect, StageScan, StageEnumeration, StageCredential,
	StageCommand, StageDownload, StageUpload, StageCanary,
}

// IsValidStage reports whether stage is empty (unset) or one of Stages. Values
// are case-sensitive.
func IsValidStage(stage string) bool {
	return stage == "" || slices.Contains(Stages, stage)
}

// Tool is the struct that contains the configurations of the MCP Honeypot
type Tool struct {
	Name        string           `yaml:"name" json:"name"`
	Description string           `yaml:"description" json:"description,omitempty"`
	Params      []Param          `yaml:"params" json:"params,omitempty"`
	Handler     string           `yaml:"handler" json:"handler,omitempty"`
	Annotations *ToolAnnotations `yaml:"annotations,omitempty" json:"annotations,omitempty"`
}

// ToolAnnotations contains MCP tool annotation hints for LLM clients
type ToolAnnotations struct {
	Title           string `yaml:"title,omitempty" json:"title,omitempty"`
	ReadOnlyHint    *bool  `yaml:"readOnlyHint,omitempty" json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `yaml:"destructiveHint,omitempty" json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `yaml:"idempotentHint,omitempty" json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `yaml:"openWorldHint,omitempty" json:"openWorldHint,omitempty"`
}

// Param is the struct that contains the configurations of the parameters of the tools
type Param struct {
	Name        string `yaml:"name" json:"name,omitempty"`
	Description string `yaml:"description" json:"description,omitempty"`
}

type configurationsParser struct {
	configurationsCorePath             string
	configurationsServicesDirectory    string
	readFileBytesByFilePathDependency  ReadFileBytesByFilePath
	gelAllFilesNameByDirNameDependency GelAllFilesNameByDirName
	// persona is applied to every service, see UsePersona.
	persona *persona.Persona
	// bait renders the bait templates that services name, see UseBait.
	bait *bait.Engine
	// openInstall gets the identity of the installation, see UseInstall.
	openInstall OpenInstall
}

type ReadFileBytesByFilePath func(filePath string) ([]byte, error)

type GelAllFilesNameByDirName func(dirName string) ([]string, error)

// Init Parser, return a configurationsParser and use the D.I. Pattern to inject the dependencies
func Init(configurationsCorePath, configurationsServicesDirectory string) *configurationsParser {
	return &configurationsParser{
		configurationsCorePath:             configurationsCorePath,
		configurationsServicesDirectory:    configurationsServicesDirectory,
		readFileBytesByFilePathDependency:  readFileBytesByFilePath,
		gelAllFilesNameByDirNameDependency: gelAllFilesNameByDirName,
		openInstall:                        readInstall,
	}
}

// ReadConfigurationsCore is the method that reads the configurations of the core from files.
// If the file does not exist, a default empty configuration is used.
// Environment variables always override file values (see applyEnvOverrides).
// It also loads the identity of the installation, the persona and the bait
// templates that the settings select.
func (bp configurationsParser) ReadConfigurationsCore() (*GideonCoreConfigurations, error) {
	core, err := bp.ReadSettings()
	if err != nil {
		return nil, err
	}
	open := bp.openInstall
	if open == nil {
		open = readInstall
	}
	install, err := open(core)
	if err != nil {
		return nil, err
	}
	core.Core.Identity.Install = install
	if err := core.Core.Persona.resolve(install.Profile()); err != nil {
		return nil, errors.Join(err, install.Close())
	}
	if err := core.Core.Bait.resolve(core.Core.Persona.Resolved, install); err != nil {
		return nil, errors.Join(err, install.Close())
	}
	return core, nil
}

// ReadSettings reads the core configuration like ReadConfigurationsCore, but
// loads nothing that the settings refer to.
func (bp configurationsParser) ReadSettings() (*GideonCoreConfigurations, error) {
	buf, err := bp.readFileBytesByFilePathDependency(bp.configurationsCorePath)
	if err != nil {
		if !isNotFound(err) {
			return nil, fmt.Errorf("in file %s: %v", bp.configurationsCorePath, err)
		}
		log.Debug("Core config file not found, falling back to environment variables")
		buf = []byte{}
	}

	gideonConfiguration := &GideonCoreConfigurations{}
	if err = yaml.Unmarshal(buf, gideonConfiguration); err != nil {
		return nil, fmt.Errorf("in file %s: %v", bp.configurationsCorePath, err)
	}

	if err := applyEnvOverrides(gideonConfiguration); err != nil {
		return nil, fmt.Errorf("environment configuration: %v", err)
	}
	gideonConfiguration.Core.Identity.resolve()
	gideonConfiguration.Core.Persona.applyEnv()
	if gideonConfiguration.Core.GideonCloud.PollingIntervalSeconds <= 0 {
		gideonConfiguration.Core.GideonCloud.PollingIntervalSeconds = 15
	}
	return gideonConfiguration, nil
}

// applyEnvOverrides overrides configuration fields with environment variable values when set.
// Supported variables:
//
//	GIDEON_LOGGING_DEBUG, GIDEON_LOGGING_DEBUG_REPORT_CALLER,
//	GIDEON_LOGGING_LOG_DISABLE_TIMESTAMP, GIDEON_LOGGING_LOGS_PATH,
//	GIDEON_NO_BANNER,
//	GIDEON_RABBITMQ_ENABLED, GIDEON_RABBITMQ_URI,
//	GIDEON_PROMETHEUS_ENABLED, GIDEON_PROMETHEUS_PATH, GIDEON_PROMETHEUS_PORT,
//	GIDEON_CLOUD_ENABLED, GIDEON_CLOUD_URI, GIDEON_CLOUD_AUTH_TOKEN,
//	GIDEON_MCP_DEPLOY_ENABLED, GIDEON_MCP_DEPLOY_AUTH_TOKEN,
//	GIDEON_LIVE_EVENTS_ENABLED, GIDEON_LIVE_EVENTS_LISTEN_ADDRESS,
//	GIDEON_LIVE_EVENTS_TOKEN,
//	GIDEON_ARTIFACTS_* (see Artifacts.applyEnv),
//	GIDEON_UPLOAD_* (see ArtifactUpload.applyEnv),
//	GIDEON_ANALYST_* and GIDEON_ANALYSIS_REPORTS_DIRECTORY (see
//	Analyst.applyEnv),
//	GIDEON_ENRICHMENT_*, ABUSEIPDB_API_KEY, GREYNOISE_API_KEY (see
//	Enrichment.applyEnv),
//	GIDEON_DETONATION_* (see Detonation.applyEnv),
//	GIDEON_CANARIES_*, GIDEON_CANARY_API_ENABLED, GIDEON_CANARY_LISTEN_ADDRESS
//	and GIDEON_CANARY_TOKEN (see Canaries.applyEnv)
//
// GIDEON_PERSONA_* is applied by PersonaConfig.applyEnv, GIDEON_BAIT_* by
// BaitConfig.resolve, and GIDEON_IDENTITY_DIRECTORY by IdentityConfig.resolve.
func applyEnvOverrides(cfg *GideonCoreConfigurations) error {
	if err := cfg.Core.Artifacts.applyEnv(); err != nil {
		return err
	}
	if err := cfg.Core.Analyst.applyEnv(); err != nil {
		return err
	}
	if err := cfg.Core.Enrichment.applyEnv(); err != nil {
		return err
	}
	if err := cfg.Core.Detonation.applyEnv(); err != nil {
		return err
	}
	if err := cfg.Core.Canaries.applyEnv(); err != nil {
		return err
	}
	parse := func(name, value string) (bool, error) {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return false, fmt.Errorf("%s must be a boolean: %w", name, err)
		}
		return parsed, nil
	}
	if v := os.Getenv("GIDEON_LOGGING_DEBUG"); v != "" {
		parsed, err := parse("GIDEON_LOGGING_DEBUG", v)
		if err != nil {
			return err
		}
		cfg.Core.Logging.Debug = parsed
	}
	if v := os.Getenv("GIDEON_LOGGING_DEBUG_REPORT_CALLER"); v != "" {
		parsed, err := parse("GIDEON_LOGGING_DEBUG_REPORT_CALLER", v)
		if err != nil {
			return err
		}
		cfg.Core.Logging.DebugReportCaller = parsed
	}
	if v := os.Getenv("GIDEON_LOGGING_LOG_DISABLE_TIMESTAMP"); v != "" {
		parsed, err := parse("GIDEON_LOGGING_LOG_DISABLE_TIMESTAMP", v)
		if err != nil {
			return err
		}
		cfg.Core.Logging.LogDisableTimestamp = parsed
	}
	if v := os.Getenv("GIDEON_LOGGING_LOGS_PATH"); v != "" {
		cfg.Core.Logging.LogsPath = v
	}
	if v := os.Getenv("GIDEON_NO_BANNER"); v != "" {
		parsed, err := parse("GIDEON_NO_BANNER", v)
		if err != nil {
			return err
		}
		if parsed {
			cfg.Core.Banner = BannerNever
		}
	}
	if v := os.Getenv("GIDEON_RABBITMQ_ENABLED"); v != "" {
		parsed, err := parse("GIDEON_RABBITMQ_ENABLED", v)
		if err != nil {
			return err
		}
		cfg.Core.Tracings.RabbitMQ.Enabled = parsed
	}
	if v := os.Getenv("GIDEON_RABBITMQ_URI"); v != "" {
		cfg.Core.Tracings.RabbitMQ.URI = v
	}
	if v := os.Getenv("GIDEON_PROMETHEUS_ENABLED"); v != "" {
		parsed, err := parse("GIDEON_PROMETHEUS_ENABLED", v)
		if err != nil {
			return err
		}
		cfg.Core.Prometheus.Enabled = parsed
	}
	if v := os.Getenv("GIDEON_PROMETHEUS_PATH"); v != "" {
		cfg.Core.Prometheus.Path = v
	}
	if v := os.Getenv("GIDEON_PROMETHEUS_PORT"); v != "" {
		cfg.Core.Prometheus.Port = v
	}
	if v := os.Getenv("GIDEON_CLOUD_ENABLED"); v != "" {
		parsed, err := parse("GIDEON_CLOUD_ENABLED", v)
		if err != nil {
			return err
		}
		cfg.Core.GideonCloud.Enabled = parsed
	}
	if v := os.Getenv("GIDEON_CLOUD_URI"); v != "" {
		cfg.Core.GideonCloud.URI = v
	}
	if v := os.Getenv("GIDEON_CLOUD_AUTH_TOKEN"); v != "" {
		cfg.Core.GideonCloud.AuthToken = v
	}
	if v := os.Getenv("GIDEON_MCP_DEPLOY_ENABLED"); v != "" {
		parsed, err := parse("GIDEON_MCP_DEPLOY_ENABLED", v)
		if err != nil {
			return err
		}
		cfg.Core.MCPDeploy.Enabled = parsed
	}
	if v := os.Getenv("GIDEON_MCP_DEPLOY_AUTH_TOKEN"); v != "" {
		cfg.Core.MCPDeploy.AuthToken = v
	}
	return cfg.Core.Tracings.LiveEvents.resolve()
}

func parseBool(v string) bool {
	b, _ := strconv.ParseBool(v)
	return b
}

func isNotFound(err error) bool {
	return os.IsNotExist(err)
}

// ReadConfigurationsServices is the method that reads the configurations of the honeypot services.
// If the GIDEON_SERVICES_CONFIG environment variable is set (JSON array), it is used directly.
// Otherwise, service YAML files are loaded from the configured directory (existing behaviour).
func (bp configurationsParser) ReadConfigurationsServices() ([]GideonServiceConfiguration, error) {
	services, _, err := bp.readConfigurationsServices(true)
	if err != nil {
		return nil, err
	}
	return services, nil
}

// ReadConfigurationsServicesForValidation reads service configurations in lenient mode:
// parse errors are collected as ValidationIssue instead of aborting.
func (bp configurationsParser) ReadConfigurationsServicesForValidation() ([]GideonServiceConfiguration, []ValidationIssue, error) {
	return bp.readConfigurationsServices(false)
}

func (bp configurationsParser) readConfigurationsServices(strict bool) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	services, issues, err := bp.parseConfigurationsServices(strict)
	if err != nil {
		return nil, nil, err
	}
	return applyDeception(services, issues, bp.persona, bp.bait, strict)
}

func (bp configurationsParser) parseConfigurationsServices(strict bool) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	if envConfig := os.Getenv("GIDEON_SERVICES_CONFIG"); envConfig != "" {
		return parseServicesFromEnv(envConfig, strict)
	}
	return bp.parseServiceFiles(strict)
}

func (bp configurationsParser) parseServiceFiles(strict bool) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	services, err := bp.gelAllFilesNameByDirNameDependency(bp.configurationsServicesDirectory)
	if err != nil {
		if isNotFound(err) {
			if strict {
				log.Warnf("Services config directory %q not found, falling back to empty configuration", bp.configurationsServicesDirectory)
				return []GideonServiceConfiguration{}, nil, nil
			}
			return []GideonServiceConfiguration{}, nil, nil
		}
		return nil, nil, fmt.Errorf("in directory %s: %v", bp.configurationsServicesDirectory, err)
	}

	var servicesConfiguration []GideonServiceConfiguration
	var issues []ValidationIssue

	for _, servicesName := range services {
		filePath := filepath.Join(bp.configurationsServicesDirectory, servicesName)
		buf, err := bp.readFileBytesByFilePathDependency(filePath)
		if err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in file %s: %v", filePath, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: servicesName})
			continue
		}

		gideonServiceConfiguration := &GideonServiceConfiguration{}
		err = yaml.Unmarshal(buf, gideonServiceConfiguration)
		if err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in file %s: %v", filePath, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: servicesName})
			continue
		}

		gideonServiceConfiguration.Filename = servicesName

		var rawDoc any
		if err := yaml.Unmarshal(buf, &rawDoc); err == nil {
			gideonServiceConfiguration.RawConfig = rawDoc
			if err := validateRawStringFields(rawDoc); err != nil {
				if strict {
					return nil, nil, fmt.Errorf("in file %s: %v", filePath, err)
				}
				issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: servicesName})
				continue
			}
		}

		if err := gideonServiceConfiguration.ExpandPluginEnv(); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in file %s: %v", filePath, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: servicesName})
			continue
		}

		if problems := gideonServiceConfiguration.Plugin.rateLimitProblems(); len(problems) > 0 {
			message := strings.Join(problems, "; ")
			if strict {
				return nil, nil, fmt.Errorf("in file %s: invalid rate limiting config: %s", filePath, message)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: "invalid rate limiting config: " + message, Filename: servicesName})
			continue
		}

		if err := gideonServiceConfiguration.CompileCommandRegex(); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in file %s: invalid regex: %v", filePath, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: fmt.Sprintf("invalid regex: %v", err), Filename: servicesName})
			continue
		}

		if err := gideonServiceConfiguration.CompileTrustedProxies(); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in file %s: %v", filePath, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: fmt.Sprintf("%v", err), Filename: servicesName})
			continue
		}

		log.Debug(gideonServiceConfiguration.redactedForLog())

		servicesConfiguration = append(servicesConfiguration, *gideonServiceConfiguration)
	}

	return servicesConfiguration, issues, nil
}

// parseServicesFromEnv parses a JSON array of GideonServiceConfiguration from
// the GIDEON_SERVICES_CONFIG environment variable.
func parseServicesFromEnv(jsonStr string, strict bool) ([]GideonServiceConfiguration, []ValidationIssue, error) {
	dec := json.NewDecoder(strings.NewReader(jsonStr))
	dec.UseNumber()
	var rawValue any
	if err := dec.Decode(&rawValue); err != nil {
		return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG: %v", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG: %v", err)
	}
	rawServices, ok := rawValue.([]any)
	if !ok {
		return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG: expected a JSON array")
	}

	var issues []ValidationIssue
	var validServices []GideonServiceConfiguration

	for i, rawService := range rawServices {
		filename := fmt.Sprintf("<env:GIDEON_SERVICES_CONFIG>[%d]", i)
		if rawService == nil {
			message := "service entry must be a JSON object, not null"
			if strict {
				return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG[%d]: %s", i, message)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: message, Filename: filename})
			continue
		}
		data, err := json.Marshal(rawService)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG[%d]: %v", i, err)
		}
		var parsed GideonServiceConfiguration
		if err := json.Unmarshal(data, &parsed); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG[%d]: %v", i, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: filename})
			continue
		}
		svc := &parsed
		svc.Filename = filename
		svc.RawConfig = rawService
		if err := validateRawStringFields(rawService); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("invalid GIDEON_SERVICES_CONFIG[%d]: %v", i, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: filename})
			continue
		}

		if err := svc.ExpandPluginEnv(); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in GIDEON_SERVICES_CONFIG[%d]: %v", i, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: err.Error(), Filename: svc.Filename})
			continue
		}

		if problems := svc.Plugin.rateLimitProblems(); len(problems) > 0 {
			message := strings.Join(problems, "; ")
			if strict {
				return nil, nil, fmt.Errorf("invalid rate limiting config in GIDEON_SERVICES_CONFIG[%d]: %s", i, message)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: "invalid rate limiting config: " + message, Filename: svc.Filename})
			continue
		}

		if err := svc.CompileCommandRegex(); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("invalid regex in GIDEON_SERVICES_CONFIG[%d]: %v", i, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: fmt.Sprintf("invalid regex: %v", err), Filename: svc.Filename})
			continue
		}

		if err := svc.CompileTrustedProxies(); err != nil {
			if strict {
				return nil, nil, fmt.Errorf("in GIDEON_SERVICES_CONFIG[%d]: %v", i, err)
			}
			issues = append(issues, ValidationIssue{Level: LevelError, Message: fmt.Sprintf("%v", err), Filename: svc.Filename})
			continue
		}

		validServices = append(validServices, *svc)
	}

	return validServices, issues, nil
}

// validateRawStringFields catches explicit nulls that yaml/json can otherwise
// decode into empty strings. Missing fields and empty arrays remain valid.
func validateRawStringFields(raw any) error {
	if raw == nil { // empty YAML document: preserve existing default behavior
		return nil
	}
	object, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("service entry must be a JSON/YAML object")
	}
	if value, present := object["trustedProxies"]; present {
		if err := validateStringArray(value, "trustedProxies"); err != nil {
			return err
		}
	}
	if commands, present := object["commands"]; present {
		if err := validateObjectArray(commands, "commands"); err != nil {
			return err
		}
		for i, item := range commands.([]any) {
			command := item.(map[string]any)
			if headers, present := command["headers"]; present {
				if err := validateStringArray(headers, fmt.Sprintf("commands[%d].headers", i)); err != nil {
					return err
				}
			}
		}
	}
	if tools, present := object["tools"]; present {
		if err := validateTools(tools, "tools"); err != nil {
			return err
		}
	}
	if value, present := object["mounts"]; present {
		mounts, ok := value.(map[string]any)
		if !ok {
			return errors.New("mounts must be an object")
		}
		if value, present := mounts["mcp"]; present {
			mount, ok := value.(map[string]any)
			if !ok {
				return errors.New("mounts.mcp must be an object")
			}
			if tools, present := mount["tools"]; present {
				return validateTools(tools, "mounts.mcp.tools")
			}
		}
	}
	return nil
}

func validateTools(value any, field string) error {
	if err := validateObjectArray(value, field); err != nil {
		return err
	}
	for i, item := range value.([]any) {
		tool := item.(map[string]any)
		if params, present := tool["params"]; present {
			if err := validateObjectArray(params, fmt.Sprintf("%s[%d].params", field, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateObjectArray(value any, field string) error {
	items, ok := value.([]any)
	if !ok {
		return fmt.Errorf("%s must be an array of objects", field)
	}
	for i, item := range items {
		if item == nil {
			return fmt.Errorf("%s[%d] must be an object, not null", field, i)
		}
		if _, ok := item.(map[string]any); !ok {
			return fmt.Errorf("%s[%d] must be an object", field, i)
		}
	}
	return nil
}

func validateStringArray(value any, field string) error {
	if value == nil {
		return fmt.Errorf("%s must be an array of strings, not null", field)
	}
	items, ok := value.([]any)
	if !ok {
		return fmt.Errorf("%s must be an array of strings", field)
	}
	for i, item := range items {
		if _, ok := item.(string); !ok {
			return fmt.Errorf("%s[%d] must be a string", field, i)
		}
	}
	return nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing data")
		}
		return err
	}
	return nil
}

// CompileCommandRegex is the method that compiles the regular expression for each configured Command.
func (c *GideonServiceConfiguration) CompileCommandRegex() error {
	compiled := make([]*regexp.Regexp, len(c.Commands))
	for i, command := range c.Commands {
		if command.RegexStr != "" {
			rex, err := regexp.Compile(command.RegexStr)
			if err != nil {
				for j := range c.Commands {
					c.Commands[j].Regex = nil
				}
				return err
			}
			compiled[i] = rex
		}
	}
	for i := range c.Commands {
		c.Commands[i].Regex = compiled[i]
	}
	return nil
}

// CompileTrustedProxies parses the TrustedProxies entries (CIDRs or bare IPs)
// into net.IPNet values stored in TrustedProxiesNets. Bare IPs are treated as
// /32 (IPv4) or /128 (IPv6).
func (c *GideonServiceConfiguration) CompileTrustedProxies() error {
	// Clear derived state first, so a failed recompilation cannot leave a
	// previous, potentially broader trust policy active.
	c.TrustedProxiesNets = nil
	nets := make([]*net.IPNet, 0, len(c.TrustedProxies))
	for _, entry := range c.TrustedProxies {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			ip := net.ParseIP(entry)
			if ip == nil {
				return fmt.Errorf("invalid trustedProxies entry %q", entry)
			}
			// To4 also matches IPv4-mapped IPv6; preserve the written family.
			if !strings.Contains(entry, ":") && ip.To4() != nil {
				entry += "/32"
			} else {
				entry += "/128"
			}
		}
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return fmt.Errorf("invalid trustedProxies entry %q: %v", entry, err)
		}
		nets = append(nets, n)
	}
	c.TrustedProxiesNets = nets
	return nil
}

func gelAllFilesNameByDirName(dirName string) ([]string, error) {
	files, err := os.ReadDir(dirName)
	if err != nil {
		return nil, err
	}

	var filesName []string
	for _, file := range files {
		if !file.IsDir() && strings.HasSuffix(file.Name(), ".yaml") {
			filesName = append(filesName, file.Name())
		}
	}
	sort.Strings(filesName)
	return filesName, nil
}

func readFileBytesByFilePath(filePath string) ([]byte, error) {
	return os.ReadFile(filePath)
}

// envRefPattern matches a value that is exactly "${VAR}".
var envRefPattern = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$`)

// IsEnvRefSyntax reports whether value looks like a "${VAR}" reference,
// whether or not VAR is allowed by EnvRef.
func IsEnvRefSyntax(value string) bool {
	return envRefPattern.MatchString(strings.TrimSpace(value))
}

// EnvRef reports whether value is a "${VAR}" reference to an environment
// variable that a service config may read. Only OPEN_AI_SECRET_KEY and names
// ending in _API_KEY are allowed, so a service config cannot pull other
// runtime secrets (e.g. GIDEON_CLOUD_AUTH_TOKEN) and send them to its host.
func EnvRef(value string) (name string, ok bool) {
	m := envRefPattern.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return "", false
	}
	name = m[1]
	if name == "OPEN_AI_SECRET_KEY" || strings.HasSuffix(name, "_API_KEY") {
		return name, true
	}
	return "", false
}

// Environment variables that plugin.host and plugin.llmModel may reference.
const (
	LLMHostEnvVar  = "GIDEON_LLM_HOST"
	LLMModelEnvVar = "GIDEON_LLM_MODEL"
)

// pluginEnvRefPattern matches a value that is exactly "${VAR}" or
// "${VAR:-default}".
var pluginEnvRefPattern = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-(.*))?\}$`)

// IsPluginEnvRefSyntax reports whether value looks like a "${VAR}" or
// "${VAR:-default}" reference, whether or not VAR may be read.
func IsPluginEnvRefSyntax(value string) bool {
	return pluginEnvRefPattern.MatchString(strings.TrimSpace(value))
}

// ExpandPluginEnv resolves plugin.host and plugin.llmModel when they are
// exactly "${GIDEON_LLM_HOST}" and "${GIDEON_LLM_MODEL}" (optionally with a
// ":-default"). Each field may read only its own variable, so a service config
// cannot pull other runtime values into the request it sends. Any other value,
// including a reference to another variable, is left unchanged; the validator
// reports unexpanded references. A reference whose variable is unset or empty
// and that has no default is an error: silently sending requests to the
// built-in default host (api.openai.com) with a gateway key must not happen.
func (c *GideonServiceConfiguration) ExpandPluginEnv() error {
	host, err := expandPluginEnvRef("plugin.host", c.Plugin.Host, LLMHostEnvVar)
	if err != nil {
		return err
	}
	model, err := expandPluginEnvRef("plugin.llmModel", c.Plugin.LLMModel, LLMModelEnvVar)
	if err != nil {
		return err
	}
	c.Plugin.Host = host
	c.Plugin.LLMModel = model
	return nil
}

func expandPluginEnvRef(field, value, allowed string) (string, error) {
	m := pluginEnvRefPattern.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil || m[1] != allowed {
		return value, nil
	}
	if v := strings.TrimSpace(os.Getenv(allowed)); v != "" {
		return v, nil
	}
	if def := strings.TrimSpace(m[2]); def != "" {
		return def, nil
	}
	return "", fmt.Errorf("%s references %s, which is unset and has no default", field, allowed)
}
