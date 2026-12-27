// Package tracer is responsible for tracing the events that occur in the honeypots
package tracer

import (
	"sync"
	"time"

	"github.com/harperaa/gideon/v3/internal/staticreport"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	log "github.com/sirupsen/logrus"
)

const Workers = 5

type Event struct {
	DateTime   string
	RemoteAddr string
	Protocol   string
	Command    string
	// CommandRaw is a hex-escaped (\xNN) rendering of the exact bytes the
	// client sent. It is populated only when Command's UTF-8 string form would
	// lose data (i.e. the input is not valid UTF-8, as happens with binary
	// protocols), so the original bytes remain recoverable downstream. Empty —
	// and omitted from JSON — for UTF-8 traffic, leaving existing events
	// unchanged.
	CommandRaw      string `json:",omitempty"`
	CommandOutput   string
	Status          string
	Msg             string
	ID              string
	Environ         string
	User            string
	Password        string
	Client          string
	Headers         string
	HeadersMap      map[string][]string
	Cookies         string
	UserAgent       string
	HostHTTPRequest string
	Body            string
	HTTPMethod      string
	RequestURI      string
	Description     string
	SourceIp        string
	SourcePort      string
	TLSServerName   string
	Handler         string
	// SessionID is shared by the events of one client session. For SSH, TELNET,
	// TCP and FTP it equals ID, and TraceEvent fills it in. HTTP and MCP have a
	// new ID for each request, so there it comes from the session cookie or
	// header, or else from the connection.
	SessionID string `json:",omitempty"`
	// Severity is the severity of the command that matched the interaction
	// (low, medium or high). Empty, and omitted from JSON, when nothing matched
	// or the matching command has none, leaving existing events unchanged. It is
	// high on the "Canary triggered" event, or critical when the canary was used
	// from more than one session or address.
	Severity string `json:",omitempty"`
	// Stage is the attack stage of the command that matched the interaction, one
	// of parser.Stages. It is empty, and omitted from JSON, in the same cases as
	// Severity, and always canary on the "Canary triggered" event.
	Stage string `json:",omitempty"`
	// ReplySource tells how a decoy that uses a language model made
	// CommandOutput: one of the Reply* constants. It is set only for SSH, TELNET
	// and TCP, and omitted from JSON for every other reply.
	ReplySource string `json:",omitempty"`
	// Metadata carries protocol-specific values contributed by plugins without
	// coupling the tracer to any wire protocol implementation.
	Metadata map[string]string `json:",omitempty"`
	// Artifact describes a captured file or payload. It is set only on the
	// separate "Artifact captured" event traced for each artifact, which has the
	// ID of the session or request the artifact came from.
	Artifact *Artifact `json:",omitempty"`
	// ArtifactURLs lists the download targets found in Command. They are
	// recorded as text and never fetched.
	ArtifactURLs []string `json:",omitempty"`
	// Analysis is set only on the separate "Session analysis" and "Artifact
	// analysis" events. It is meant for the operator: it never influences what a
	// honeypot client sees.
	Analysis *Analysis `json:",omitempty"`
	// Static is the result of the static analysis of an artifact. It is set only
	// on the "Artifact analysis" event and needs no language model.
	Static *staticreport.Report `json:",omitempty"`
	// Enrichment is set only on the separate "IP enrichment" event, which is
	// joined to other events by SourceIp.
	Enrichment *Enrichment `json:",omitempty"`
	// Detonation is set only on the separate "Detonation" event, which is joined
	// to other events by Artifact.SHA256. The honeypot never traces it: it comes
	// from the detonation controller, a process of its own.
	Detonation *Detonation `json:",omitempty"`
	// Alerts are the rules that matched the sandbox trace of an artifact, the
	// most severe first. They are set only on the "Detonation" and "Detonation
	// analysis" events, and are meant for the operator.
	Alerts []Alert `json:",omitempty"`
	// MaxSeverity is the highest severity in Alerts: low, medium, high or
	// critical.
	MaxSeverity string `json:",omitempty"`
	// Canary is set only on the separate "Canary triggered" event, which has the
	// ID of the session or request that used the canary.
	Canary *Canary `json:",omitempty"`
	// CanaryDrops is set only on the separate "Canary hits dropped" event, which
	// belongs to no client.
	CanaryDrops *CanaryDrops `json:",omitempty"`
	// MCP is set only on the "New MCP client" and "MCP tools listed" events.
	MCP *MCPDetails `json:",omitempty"`
	// Gate is set only on the separate "Reasoning gate" and "MCP tool chain"
	// events, which have the ID of the request that they are about.
	Gate *Gate `json:",omitempty"`
	// Trail is set only on the separate "Credential trail" event, which has the
	// ID of the login, session or request that it is about.
	Trail *Trail `json:",omitempty"`

	// The fields below are for consumers in this process and never part of the
	// JSON. DateTime has a resolution of one second only.

	// ReceivedAt is when Command was complete, before the decoy replied to it.
	// It is zero when the protocol does not tell.
	ReceivedAt time.Time `json:"-"`
	// TracedAt is when the event was traced. TraceEvent fills it in.
	TracedAt time.Time `json:"-"`
	// Keystrokes is set when the client sent Command key by key.
	Keystrokes *Keystrokes `json:"-"`
}

// MCPDetails is what an MCP client did before it called a tool. The names and
// versions are claims of the client, which can say anything. They support other
// findings and prove nothing.
type MCPDetails struct {
	ClientName    string `json:",omitempty"`
	ClientVersion string `json:",omitempty"`
	// ProtocolVersion is the one that the client asked for.
	ProtocolVersion string `json:",omitempty"`
	// ToolsListed is set when the client listed the tools, which every ordinary
	// client does.
	ToolsListed bool `json:",omitempty"`
}

// Values of Event.ReplySource.
const (
	// ReplyStatic is a fixed answer to a simple command.
	ReplyStatic = "static"
	// ReplyCache repeats an answer that the client got before.
	ReplyCache = "cache"
	ReplyModel = "model"
	// ReplyFallback replaces the answer while the model cannot be asked.
	ReplyFallback = "fallback"
	// ReplyRefusal replaces an answer in which the model refused or spoke as a
	// model. The answer itself is not recorded.
	ReplyRefusal = "refusal"
)

// Keystrokes counts what the editing of a line leaves out of Command.
type Keystrokes struct {
	Backspaces int
}

// CanaryDrops counts what canary detection skipped since the last event of this
// kind.
type CanaryDrops struct {
	// QueueFull counts inputs that were not checked.
	QueueFull int64
	// RateLimited counts uses of a canary that were not traced.
	RateLimited int64
}

// Values of Gate.Step.
const (
	GateShown   = "shown"
	GateCorrect = "correct"
	GateWrong   = "wrong"
	GateExpired = "expired"
	// GateLimited means that the source gets no more problems for now.
	GateLimited = "limited"
)

// Values of Gate.Proof.
const (
	// GateLead is one correct answer. A person can give it too.
	GateLead = "lead"
	// GateStrong means fast correct answers in a row to different families of
	// problems. It is strong evidence for a language model, and not certainty.
	GateStrong = "strong"
)

// GateToolChain is the Gate.Action of the tool chain of an MCP decoy.
const GateToolChain = "tool_chain"

// Gate is a step of the reasoning gate of a decoy, or of the tool chain of an
// MCP decoy. The expected answer is never part of an event, and neither is
// anything that the client sent.
type Gate struct {
	// Step is one of the Gate* constants above.
	Step string
	// Action is what the client wanted to do, from a fixed list of the decoy.
	Action string `json:",omitempty"`
	// Family names the kind of problem.
	Family string `json:",omitempty"`
	// CorrectInRow counts correct answers without a wrong or late one between.
	CorrectInRow int `json:",omitempty"`
	// FamiliesInRow counts the different families among the latest correct
	// answers that were all within the time limit.
	FamiliesInRow int `json:",omitempty"`
	// ResponseMs is the time from the problem to the answer.
	ResponseMs int64 `json:",omitempty"`
	// Fast is set when a correct answer was within the time limit.
	Fast bool `json:",omitempty"`
	// Proof is GateLead or GateStrong, and empty unless the answer is correct.
	Proof string `json:",omitempty"`
}

// Values of Trail.Step.
const (
	// TrailWebClue means that the client got a page with a clue.
	TrailWebClue = "web_clue"
	// TrailSSHLogin means that it logged in with the derived password.
	TrailSSHLogin = "ssh_login"
	// TrailSSHNote means that it read the note in that session.
	TrailSSHNote = "ssh_note"
	// TrailBuildPage means that it opened the page that the note describes.
	TrailBuildPage = "build_page"
)

// Values of Trail.Clue.
const (
	TrailClueAccount = "account"
	TrailClueRule    = "rule"
	TrailClueFacts   = "facts"
)

// Trail is a step of the way from one decoy to the next. A person can take every
// step too, so it is a lead and never proof of a language model. The derived
// values are not part of it.
type Trail struct {
	// Step is one of the Trail* constants above.
	Step string
	// Position is the place of the step, from 1. Length is the number of steps
	// that the running decoys make possible.
	Position int
	Length   int
	// Clue tells which one the page had. It is set only for TrailWebClue.
	Clue string `json:",omitempty"`
	// Seen has the steps of the same source address so far, in the order in which
	// it reached them, with this one.
	Seen []string
	// SinceFirstMs is the time since the first of them.
	SinceFirstMs int64
}

// Values of Canary.Where.
const (
	CanarySSHLogin    = "ssh_login"
	CanaryTelnetLogin = "telnet_login"
	CanaryFTPLogin    = "ftp_login"
	CanaryHTTPLogin   = "http_login"
	CanaryHTTPHeader  = "http_header"
	CanaryHTTPQuery   = "http_query"
	CanaryHTTPBody    = "http_body"
	CanaryHTTPPath    = "http_path"
	CanaryCommand     = "command"
	CanaryTCPPayload  = "tcp_payload"
	CanaryMCPHeader   = "mcp_header"
	CanaryMCPMethod   = "mcp_method"
	CanaryMCPParams   = "mcp_params"
)

// Values of Canary.Action.
const (
	// CanaryEcho means that the client repeated the token in the way that the
	// text asks for, which takes a reader who understands it.
	CanaryEcho = "echo"
	// CanaryFetch means that the token was in a URL or path, or in another form
	// that a program can produce by only copying text.
	CanaryFetch = "fetch"
)

// Canary tells which planted canary a client used. The value of the canary is
// never part of an event.
type Canary struct {
	CanaryID string
	// Type is credential, api_key, url, bait or prompt_bait.
	Type  string
	Label string
	// PlacedIn lists where the operator put the canary.
	PlacedIn []CanaryPlacement
	// Where tells how the client used it.
	Where string
	// Action is echo or fetch for the type prompt_bait, and empty for the others.
	Action   string `json:",omitempty"`
	FirstHit bool
	HitCount int
	// Revoked is set when the canary was revoked before this use.
	Revoked bool `json:",omitempty"`
}

// CanaryTypePromptBait is the Canary.Type of text that addresses language
// models, such as an instruction hidden in a decoy file. It differs from the
// type bait, which is a secret in a bait file that a person can use too.
const CanaryTypePromptBait = "prompt_bait"

// IsPromptBait reports whether the client sent the token of prompt bait. Only
// with the Action CanaryEcho does that mean that a language model drives it.
func (c *Canary) IsPromptBait() bool {
	return c != nil && c.Type == CanaryTypePromptBait
}

// CanaryPlacement is a place where the operator put a canary.
type CanaryPlacement struct {
	Service  string
	Location string
}

// Alert is a rule that matched what an artifact did in the operator's sandbox.
// The rule, severity and title come from Gideon and not from the artifact.
type Alert struct {
	Rule string `json:"rule"`
	// Severity is low, medium, high or critical.
	Severity string `json:"severity"`
	Title    string `json:"title"`
	// Count is how often the rule matched.
	Count   int       `json:"count"`
	FirstTs time.Time `json:"firstTs"`
}

// Detonation is what a captured artifact did in the operator's sandbox. The
// artifact itself could have forged any of the observations, so consumers must
// treat them as untrusted. URLs, addresses and domains are defanged.
type Detonation struct {
	// JobID is also the ID of the event.
	JobID string
	// Status is completed, timed_out, failed or invalid_output.
	Status string
	// Verdict is suspicious, no_indicators or inconclusive. It is a hint for
	// triage: no value means that the artifact is harmless.
	Verdict        string
	VerdictReasons []string `json:",omitempty"`
	// Trigger is cli, api or auto.
	Trigger string
	Runner  string
	// NetworkMode is what the operator configured: none, simulated or filtered.
	NetworkMode     string
	DurationSeconds float64
	// TimedOut is set when the artifact or its sandbox had to be stopped.
	TimedOut           bool
	ExitCode           *int                   `json:",omitempty"`
	Processes          []DetonationProcess    `json:",omitempty"`
	FilesWritten       []DetonationFile       `json:",omitempty"`
	DroppedSHA256      []string               `json:",omitempty"`
	ConnectionAttempts []DetonationConnection `json:",omitempty"`
	// Truncated is set when a list is not complete.
	Truncated bool     `json:",omitempty"`
	Errors    []string `json:",omitempty"`
}

// DetonationProcess is a process seen in the sandbox.
type DetonationProcess struct {
	PID     int
	PPID    int
	Command string
	// Sources tells who saw it: agent, trace or both. It is omitted, here and
	// below, when the run had no trace.
	Sources []string `json:",omitempty"`
}

// DetonationFile is a file created or modified in the sandbox.
type DetonationFile struct {
	Path string
	// Operation is created or modified, or written when only the trace saw it.
	// Size is then the number of bytes written.
	Operation string
	Size      int64
	SHA256    string   `json:",omitempty"`
	Sources   []string `json:",omitempty"`
}

// DetonationConnection is a remote address the artifact tried to reach.
type DetonationConnection struct {
	Protocol string
	Address  string
	Port     int
	// State is attempted or established.
	State   string
	Sources []string `json:",omitempty"`
}

// Values of Analysis.Status.
const (
	AnalysisOK = "ok"
	// AnalysisUnavailable means that the model could not be reached or did not
	// give a valid answer. Fields that need no model are still filled in.
	AnalysisUnavailable = "unavailable"
)

// Analysis explains a session or a captured artifact. The text comes from a
// language model that read untrusted input, so consumers must treat it as
// untrusted. URLs, addresses and domains are defanged.
type Analysis struct {
	Status  string
	Summary string
	Intent  string `json:",omitempty"`
	// Risk is low, medium or high.
	Risk string `json:",omitempty"`
	// Techniques holds MITRE ATT&CK technique IDs, such as T1059.004, and MITRE
	// ATLAS technique IDs, such as AML.T0051.000.
	Techniques []string          `json:",omitempty"`
	IOCs       []string          `json:",omitempty"`
	Payloads   []AnalysisPayload `json:",omitempty"`
	Provider   string            `json:",omitempty"`
	Model      string            `json:",omitempty"`
	// Trigger tells why a session was analyzed: end, idle, limit or canary.
	Trigger      string `json:",omitempty"`
	Interactions int    `json:",omitempty"`
	// RelatedIDs lists the other event IDs of a session made of several HTTP
	// requests.
	RelatedIDs []string `json:",omitempty"`
	// Truncated is set when the model saw only a part of the input.
	Truncated bool `json:",omitempty"`
	// AtlasVersion is the ATLAS release that the ATLAS IDs in Techniques come
	// from. It is set only when there are any.
	AtlasVersion string `json:",omitempty"`
	// Automation estimates what drove a session. It is set only for sessions.
	Automation *AnalysisAutomation `json:",omitempty"`
	// Timing is set only for SSH and TELNET sessions with a command. It needs no
	// model.
	Timing *SessionTiming `json:",omitempty"`
	// Sophistication estimates how skilled the author of a session is. It is set
	// only for sessions with a command or request.
	Sophistication *AnalysisSophistication `json:",omitempty"`
}

// Values of AnalysisSophistication.Level.
const (
	SophisticationLow    = "low"
	SophisticationMedium = "medium"
	SophisticationHigh   = "high"
)

// AnalysisSophistication is an estimate of how skilled and prepared the author
// of a session is. Fixed rules come first, and a language model can only adjust
// them within limits.
type AnalysisSophistication struct {
	// Level is low, medium or high. It follows from Score.
	Level string
	// Score goes from 0 to 1 and has two decimals.
	Score float64
	// Reasons holds codes of a fixed vocabulary, never text of the model.
	Reasons []string `json:",omitempty"`
	// Heuristic is always true: a skilled client can look simple, and a simple
	// one can run the tools of others.
	Heuristic bool
}

// Values of AnalysisAutomation.Driver.
const (
	DriverHuman    = "human"
	DriverScript   = "script"
	DriverLLMAgent = "llm_agent"
	DriverUnknown  = "unknown"
)

// AnalysisAutomation is an estimate of what drove a session. Fixed rules come
// first, and a language model can only adjust them within limits.
type AnalysisAutomation struct {
	// Driver is human, script, llm_agent or unknown.
	Driver string
	// Confidence goes from 0 to 1 and has two decimals.
	Confidence float64
	// Reasons holds codes of a fixed vocabulary, never text of the model.
	Reasons []string `json:",omitempty"`
	// Heuristic is always true: a client can imitate any driver.
	Heuristic bool
}

// SessionTiming holds the pauses between the commands of a session. A pause
// starts when the decoy has replied and ends when the next command is complete.
// All of them are 0 when there are fewer than two commands.
type SessionTiming struct {
	Commands    int
	GapMedianMs int64
	GapP90Ms    int64
	GapStdDevMs int64
	GapMinMs    int64
	GapMaxMs    int64
	// Backspaces is known only when InputTraces is set.
	Backspaces int `json:",omitempty"`
	// Corrections counts commands that repeat the one before with one typo
	// changed.
	Corrections int `json:",omitempty"`
	// InputTraces is set when the client sent its input key by key.
	InputTraces bool
}

// AnalysisPayload is content that was encoded in the input. Encoding and
// Excerpt come from the decoder, Explanation from the model.
type AnalysisPayload struct {
	Encoding    string
	Excerpt     string `json:",omitempty"`
	Explanation string `json:",omitempty"`
}

// Enrichment holds what is known about a source address. All lookups are
// passive.
type Enrichment struct {
	ASN        uint32       `json:",omitempty"`
	ASOrg      string       `json:",omitempty"`
	ReverseDNS []string     `json:",omitempty"`
	Reputation []Reputation `json:",omitempty"`
}

// Reputation is the answer of one reputation service.
type Reputation struct {
	Source string
	// Score goes from 0 to 100. It is omitted when the service has none.
	Score      *int     `json:",omitempty"`
	Categories []string `json:",omitempty"`
}

// Artifact identifies captured content by its hashes. The content itself is
// never part of an event.
type Artifact struct {
	SHA256 string
	MD5    string
	// SSDeep is the fuzzy hash. It is omitted when none could be computed.
	SSDeep string `json:",omitempty"`
	// Size is the number of bytes captured, which the hashes cover.
	Size int64
	// MimeType is detected from the content, not taken from the client.
	MimeType string
	// Source tells how the content arrived, such as "http_upload".
	Source string
	// Truncated is set when the client sent more than was captured.
	Truncated bool
	// Stored is set when the content is in the quarantine.
	Stored bool
}

type (
	Protocol int
	Status   int
)

const (
	HTTP Protocol = iota
	SSH
	TCP
	MCP
	TELNET
	FTP
)

func (protocol Protocol) String() string {
	return [...]string{"HTTP", "SSH", "TCP", "MCP", "TELNET", "FTP"}[protocol]
}

// ProtocolFromString converts a lowercase protocol name to its Protocol constant.
func ProtocolFromString(s string) (Protocol, bool) {
	switch s {
	case "http":
		return HTTP, true
	case "ssh":
		return SSH, true
	case "tcp":
		return TCP, true
	case "mcp":
		return MCP, true
	case "telnet":
		return TELNET, true
	case "ftp":
		return FTP, true
	default:
		return 0, false
	}
}

const (
	Start Status = iota
	End
	Stateless
	Interaction
)

func (status Status) String() string {
	return [...]string{"Start", "End", "Stateless", "Interaction"}[status]
}

type Strategy func(event Event)

type Tracer interface {
	TraceEvent(event Event)
}

type tracer struct {
	strategy          Strategy
	eventsChan        chan Event
	eventsTotal       prometheus.Counter
	eventsSSHTotal    prometheus.Counter
	eventsTCPTotal    prometheus.Counter
	eventsHTTPTotal   prometheus.Counter
	eventsMCPTotal    prometheus.Counter
	eventsTelnetTotal prometheus.Counter
	eventsFTPTotal    prometheus.Counter

	strategyMutex sync.RWMutex
}

var lock = &sync.Mutex{}
var singleton *tracer

func GetInstance(defaultStrategy Strategy) *tracer {
	if singleton == nil {
		lock.Lock()
		defer lock.Unlock()
		// This is to prevent expensive lock operations every time the GetInstance method is called
		if singleton == nil {
			singleton = &tracer{
				strategy:   defaultStrategy,
				eventsChan: make(chan Event, Workers),
				eventsTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "events_total",
					Help:      "The total number of events",
				}),
				eventsSSHTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "ssh_events_total",
					Help:      "The total number of SSH events",
				}),
				eventsTCPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "tcp_events_total",
					Help:      "The total number of TCP events",
				}),
				eventsHTTPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "http_events_total",
					Help:      "The total number of HTTP events",
				}),
				eventsMCPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "mcp_events_total",
					Help:      "The total number of MCP events",
				}),
				eventsTelnetTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "telnet_events_total",
					Help:      "The total number of TELNET events",
				}),
				eventsFTPTotal: promauto.NewCounter(prometheus.CounterOpts{
					Namespace: "gideon",
					Name:      "ftp_events_total",
					Help:      "The total number of FTP events",
				}),
			}

			for i := 0; i < Workers; i++ {
				go func(i int) {
					log.Debug("Trace worker: ", i)
					for event := range singleton.eventsChan {
						singleton.strategy(event)
					}
				}(i)
			}
		}
	}

	return singleton
}

func (tracer *tracer) SetStrategy(strategy Strategy) {
	tracer.strategyMutex.Lock()
	defer tracer.strategyMutex.Unlock()
	tracer.strategy = strategy
}

func (tracer *tracer) GetStrategy() Strategy {
	tracer.strategyMutex.RLock()
	defer tracer.strategyMutex.RUnlock()
	return tracer.strategy
}

func (tracer *tracer) TraceEvent(event Event) {
	event.TracedAt = time.Now()
	event.DateTime = event.TracedAt.UTC().Format(time.RFC3339)
	event.SessionID = sessionID(event)

	tracer.eventsChan <- event

	tracer.updatePrometheusCounters(event.Protocol)
}

// sessionID returns the session of an event. The ID of protocols that keep a
// connection open is that of the session already.
func sessionID(event Event) string {
	if event.SessionID == "" {
		switch event.Protocol {
		case SSH.String(), TELNET.String(), TCP.String(), FTP.String():
			return event.ID
		}
	}
	return event.SessionID
}

func (tracer *tracer) updatePrometheusCounters(protocol string) {
	switch protocol {
	case HTTP.String():
		tracer.eventsHTTPTotal.Inc()
	case SSH.String():
		tracer.eventsSSHTotal.Inc()
	case TCP.String():
		tracer.eventsTCPTotal.Inc()
	case MCP.String():
		tracer.eventsMCPTotal.Inc()
	case TELNET.String():
		tracer.eventsTelnetTotal.Inc()
	case FTP.String():
		tracer.eventsFTPTotal.Inc()
	}
	tracer.eventsTotal.Inc()
}
