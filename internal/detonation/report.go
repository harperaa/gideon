package detonation

import (
	"regexp"
	"slices"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// ReportSchemaVersion changes when a field changes its meaning or goes away.
const ReportSchemaVersion = 1

// EventMsg is the Msg of the event traced for every report.
const EventMsg = "Detonation"

// Values of Report.Status.
const (
	StatusCompleted     = "completed"
	StatusTimedOut      = "timed_out"
	StatusFailed        = "failed"
	StatusInvalidOutput = "invalid_output"
)

// Values of Report.Verdict. No value says that a sample is harmless.
const (
	VerdictSuspicious   = "suspicious"
	VerdictNoIndicators = "no_indicators"
	VerdictInconclusive = "inconclusive"
)

// Values of Report.VerdictReasons.
const (
	reasonNetwork     = "network_attempt"
	reasonExecutable  = "dropped_executable"
	reasonPersistence = "persistence_path"
)

// Values of Report.Trigger.
const (
	TriggerCLI  = "cli"
	TriggerAPI  = "api"
	TriggerAuto = "auto"
)

const (
	// maxTextFactor is how much longer text can get when it is defanged.
	maxTextFactor = 2
	// maxEventEntries limits each list of an event. The report has the rest.
	maxEventEntries  = 50
	maxReportErrors  = 40
	maxLogTextBytes  = 2 << 10
	maxOwnErrorBytes = 300
)

// Report is the result of one detonation. All text in it is cleaned and
// defanged, but remains untrusted: the sample may have forged any of it.
type Report struct {
	SchemaVersion   int       `json:"schemaVersion"`
	JobID           string    `json:"jobId"`
	SHA256          string    `json:"sha256"`
	MimeType        string    `json:"mimeType"`
	SampleTruncated bool      `json:"sampleTruncated,omitempty"`
	Trigger         string    `json:"trigger"`
	Status          string    `json:"status"`
	Verdict         string    `json:"verdict"`
	VerdictReasons  []string  `json:"verdictReasons,omitempty"`
	Runner          string    `json:"runner"`
	NetworkMode     string    `json:"networkMode"`
	StartedAt       time.Time `json:"startedAt"`
	DurationSeconds float64   `json:"durationSeconds"`
	TimeoutSeconds  int       `json:"timeoutSeconds"`
	TimedOut        bool      `json:"timedOut"`

	Execution string `json:"execution,omitempty"`
	Method    string `json:"method,omitempty"`
	ExitCode  *int   `json:"exitCode,omitempty"`
	Signal    int    `json:"signal,omitempty"`

	Processes          []agentreport.Process `json:"processes,omitempty"`
	FilesWritten       []agentreport.File    `json:"filesWritten,omitempty"`
	DroppedFiles       []DroppedFile         `json:"droppedFiles,omitempty"`
	ConnectionAttempts []Connection          `json:"connectionAttempts,omitempty"`
	// Truncated is set when the agent reached one of its limits.
	Truncated bool     `json:"truncated,omitempty"`
	Errors    []string `json:"errors,omitempty"`
	// RunnerLog is the end of what the runner printed.
	RunnerLog string `json:"runnerLog,omitempty"`
}

// DroppedFile is a file taken from the sandbox. The controller computed its
// hash.
type DroppedFile struct {
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	MimeType string `json:"mimeType,omitempty"`
	// Stored is set when it is in the quarantine.
	Stored bool `json:"stored"`
}

// Connection is a remote address the sample contacted, or tried to.
type Connection struct {
	Protocol string `json:"protocol"`
	// Address is defanged.
	Address string `json:"address"`
	Port    int    `json:"port"`
	State   string `json:"state"`
	PID     int    `json:"pid,omitempty"`
}

func safeText(text string, maxBytes int) string {
	// Cut before the patterns run, so that their input is bounded.
	return agentreport.Clean(textscan.Defang(agentreport.Clean(text, maxBytes)), maxTextFactor*maxBytes)
}

func (r *Report) addError(message string) {
	if len(r.Errors) < maxReportErrors {
		r.Errors = append(r.Errors, safeText(message, maxOwnErrorBytes))
	}
}

// addObservations copies a validated agent report.
func (r *Report) addObservations(observed *agentreport.Report) {
	r.Execution, r.Method = observed.Execution, observed.Method
	r.ExitCode, r.Signal = observed.ExitCode, observed.Signal
	r.TimedOut = r.TimedOut || observed.TimedOut
	r.Truncated = observed.Truncated
	for _, process := range observed.Processes {
		process.Command = safeText(process.Command, agentreport.MaxCommandBytes)
		r.Processes = append(r.Processes, process)
	}
	for _, file := range observed.Files {
		file.Path = safeText(file.Path, agentreport.MaxPathBytes)
		r.FilesWritten = append(r.FilesWritten, file)
	}
	for _, connection := range observed.Connections {
		r.ConnectionAttempts = append(r.ConnectionAttempts, Connection{
			Protocol: connection.Protocol,
			Address:  defangAddress(connection.Address),
			Port:     connection.Port,
			State:    connection.State,
			PID:      connection.PID,
		})
	}
	for _, message := range observed.Errors {
		r.addError("agent: " + message)
	}
}

var addressSeparator = regexp.MustCompile(`[.:]`)

// defangAddress takes an address that was parsed before. It also covers the
// address ranges that textscan leaves alone.
func defangAddress(address string) string {
	return addressSeparator.ReplaceAllString(address, "[$0]")
}

// persistencePath matches files that start something at boot, at login or on a
// schedule.
var persistencePath = regexp.MustCompile(`(^|/)(cron[^/]*|crontabs|systemd|init\.d|rc\.local|rc\.d|profile\.d|autostart)(/|$)|/\.(bashrc|bash_profile|profile|zshrc)$|/\.ssh/authorized_keys$|/ld\.so\.preload$`)

var executableTypes = []string{
	"application/x-elf", "application/vnd.microsoft.portable-executable", "application/x-mach-binary",
	"text/x-shellscript", "text/x-python", "text/x-perl", "text/x-php",
}

// decide derives the verdict from what was seen. It is a hint for triage.
func (r *Report) decide() {
	var reasons []string
	if len(r.ConnectionAttempts) > 0 {
		reasons = append(reasons, reasonNetwork)
	}
	if slices.ContainsFunc(r.DroppedFiles, func(file DroppedFile) bool {
		return slices.Contains(executableTypes, file.MimeType)
	}) {
		reasons = append(reasons, reasonExecutable)
	}
	if slices.ContainsFunc(r.FilesWritten, func(file agentreport.File) bool {
		return persistencePath.MatchString(file.Path)
	}) {
		reasons = append(reasons, reasonPersistence)
	}
	r.VerdictReasons = reasons
	switch {
	case len(reasons) > 0:
		r.Verdict = VerdictSuspicious
	case r.Status == StatusCompleted && r.Execution == agentreport.ExecutionStarted && !r.Truncated:
		r.Verdict = VerdictNoIndicators
	default:
		r.Verdict = VerdictInconclusive
	}
}

// event builds the event of a report. It is joined to the other events of the
// artifact by Artifact.SHA256.
func (r *Report) event(metadata artifacts.Metadata) tracer.Event {
	detonation := &tracer.Detonation{
		JobID:           r.JobID,
		Status:          r.Status,
		Verdict:         r.Verdict,
		VerdictReasons:  r.VerdictReasons,
		Trigger:         r.Trigger,
		Runner:          r.Runner,
		NetworkMode:     r.NetworkMode,
		DurationSeconds: r.DurationSeconds,
		TimedOut:        r.TimedOut,
		ExitCode:        r.ExitCode,
		Errors:          r.Errors,
		Truncated: r.Truncated || len(r.Processes) > maxEventEntries || len(r.FilesWritten) > maxEventEntries ||
			len(r.ConnectionAttempts) > maxEventEntries,
	}
	for _, process := range firstEntries(r.Processes) {
		detonation.Processes = append(detonation.Processes, tracer.DetonationProcess(process))
	}
	for _, file := range firstEntries(r.FilesWritten) {
		detonation.FilesWritten = append(detonation.FilesWritten, tracer.DetonationFile{
			Path: file.Path, Operation: file.Operation, Size: file.Size, SHA256: file.SHA256,
		})
	}
	for _, file := range r.DroppedFiles {
		detonation.DroppedSHA256 = append(detonation.DroppedSHA256, file.SHA256)
	}
	for _, connection := range firstEntries(r.ConnectionAttempts) {
		detonation.ConnectionAttempts = append(detonation.ConnectionAttempts, tracer.DetonationConnection{
			Protocol: connection.Protocol, Address: connection.Address, Port: connection.Port, State: connection.State,
		})
	}

	source := ""
	if len(metadata.Observations) > 0 {
		source = metadata.Observations[0].Source
	}
	return tracer.Event{
		Msg:    EventMsg,
		Status: tracer.Stateless.String(),
		ID:     r.JobID,
		Artifact: &tracer.Artifact{
			SHA256:    r.SHA256,
			MD5:       metadata.MD5,
			SSDeep:    metadata.SSDeep,
			Size:      metadata.Size,
			MimeType:  metadata.MimeType,
			Source:    source,
			Truncated: metadata.Truncated,
			Stored:    true,
		},
		Detonation: detonation,
	}
}

func firstEntries[T any](entries []T) []T {
	return entries[:min(len(entries), maxEventEntries)]
}
