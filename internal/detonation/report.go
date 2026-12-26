package detonation

import (
	"regexp"
	"slices"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/detonation/trace"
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
	reasonAlert       = "trace_alert"
)

// Values of Process.Sources, File.Sources and Connection.Sources.
const (
	SourceAgent = "agent"
	SourceTrace = "trace"
)

// OperationWritten is the File.Operation of a file that only the trace has. It
// is not known whether it existed before.
const OperationWritten = "written"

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

	Processes          []Process     `json:"processes,omitempty"`
	FilesWritten       []File        `json:"filesWritten,omitempty"`
	DroppedFiles       []DroppedFile `json:"droppedFiles,omitempty"`
	ConnectionAttempts []Connection  `json:"connectionAttempts,omitempty"`
	// Truncated is set when the agent reached one of its limits, or when what
	// the trace adds does not fit.
	Truncated bool     `json:"truncated,omitempty"`
	Errors    []string `json:"errors,omitempty"`
	// RunnerLog is the end of what the runner printed.
	RunnerLog string `json:"runnerLog,omitempty"`
	// Trace is nil when the run had no trace. It comes last because the analyst
	// may cut the end of a long report.
	Trace *trace.Summary `json:"trace,omitempty"`
}

// Process is a process of the sample. Sources is empty, here and below, when
// the run had no trace.
type Process struct {
	PID     int      `json:"pid"`
	PPID    int      `json:"ppid"`
	Command string   `json:"command"`
	Sources []string `json:"sources,omitempty"`
}

// File is a file that the sample changed. For one that only the trace has, Size
// is the number of bytes written.
type File struct {
	Path      string   `json:"path"`
	Operation string   `json:"operation"`
	Size      int64    `json:"size"`
	SHA256    string   `json:"sha256,omitempty"`
	Collected bool     `json:"collected,omitempty"`
	Sources   []string `json:"sources,omitempty"`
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
	Address string   `json:"address"`
	Port    int      `json:"port"`
	State   string   `json:"state"`
	PID     int      `json:"pid,omitempty"`
	Sources []string `json:"sources,omitempty"`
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
		r.Processes = append(r.Processes, Process{
			PID: process.PID, PPID: process.PPID, Command: safeText(process.Command, agentreport.MaxCommandBytes),
		})
	}
	for _, file := range observed.Files {
		r.FilesWritten = append(r.FilesWritten, File{
			Path: safeText(file.Path, agentreport.MaxPathBytes), Operation: file.Operation, Size: file.Size,
			SHA256: file.SHA256, Collected: file.Collected,
		})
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

// addTrace merges a trace with what the agent reported, and notes who saw what.
// Call it after addObservations with the same agent report: the lists of both
// then have the same order.
func (r *Report) addTrace(observed *agentreport.Report, traced *trace.Result) {
	r.Trace = &traced.Summary

	processes := make(map[trace.Process]int)
	for i, process := range observed.Processes {
		r.Processes[i].Sources = []string{SourceAgent}
		processes[trace.Process{PID: process.PID, Command: process.Command}] = i
	}
	for _, process := range traced.Processes {
		// The parent of a process can change, so it is not compared.
		if i, ok := processes[trace.Process{PID: process.PID, Command: process.Command}]; ok {
			r.Processes[i].Sources = bothSources()
		} else if r.hasRoom(len(r.Processes), agentreport.MaxProcesses) {
			r.Processes = append(r.Processes, Process{
				PID: process.PID, PPID: process.PPID, Command: safeText(process.Command, agentreport.MaxCommandBytes),
				Sources: []string{SourceTrace},
			})
		}
	}

	files := make(map[string]int)
	for i, file := range observed.Files {
		r.FilesWritten[i].Sources = []string{SourceAgent}
		files[file.Path] = i
	}
	for _, file := range traced.Files {
		if i, ok := files[file.Path]; ok {
			r.FilesWritten[i].Sources = bothSources()
		} else if r.hasRoom(len(r.FilesWritten), agentreport.MaxFiles) {
			r.FilesWritten = append(r.FilesWritten, File{
				Path: safeText(file.Path, agentreport.MaxPathBytes), Operation: OperationWritten, Size: file.Bytes,
				Sources: []string{SourceTrace},
			})
		}
	}

	for i := range observed.Connections {
		r.ConnectionAttempts[i].Sources = []string{SourceAgent}
	}
	for _, connection := range traced.Connections {
		i := slices.IndexFunc(observed.Connections, func(known agentreport.Connection) bool {
			return known.Address == connection.Address && known.Port == connection.Port &&
				(known.Protocol == connection.Protocol || connection.Protocol == trace.ProtocolUnknown)
		})
		state := agentreport.StateAttempted
		if connection.Established {
			state = agentreport.StateEstablished
		}
		if i >= 0 {
			known := &r.ConnectionAttempts[i]
			known.Sources = bothSources()
			if connection.Established {
				known.State = state
			}
			if known.PID == 0 {
				known.PID = connection.PID
			}
		} else if r.hasRoom(len(r.ConnectionAttempts), agentreport.MaxConnections) {
			r.ConnectionAttempts = append(r.ConnectionAttempts, Connection{
				Protocol: connection.Protocol, Address: defangAddress(connection.Address), Port: connection.Port,
				State: state, PID: connection.PID, Sources: []string{SourceTrace},
			})
		}
	}
}

func bothSources() []string {
	return []string{SourceAgent, SourceTrace}
}

func (r *Report) hasRoom(used, limit int) bool {
	if used < limit {
		return true
	}
	r.Truncated = true
	return false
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
	if slices.ContainsFunc(r.FilesWritten, func(file File) bool {
		return persistencePath.MatchString(file.Path)
	}) {
		reasons = append(reasons, reasonPersistence)
	}
	if r.Trace != nil && (r.Trace.MaxSeverity == trace.SeverityHigh || r.Trace.MaxSeverity == trace.SeverityCritical) {
		reasons = append(reasons, reasonAlert)
	}
	r.VerdictReasons = reasons
	switch {
	case len(reasons) > 0:
		r.Verdict = VerdictSuspicious
	case r.Status == StatusCompleted && r.Execution == agentreport.ExecutionStarted && !r.Truncated &&
		(r.Trace == nil || !r.Trace.Truncated):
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
			Path: file.Path, Operation: file.Operation, Size: file.Size, SHA256: file.SHA256, Sources: file.Sources,
		})
	}
	for _, file := range r.DroppedFiles {
		detonation.DroppedSHA256 = append(detonation.DroppedSHA256, file.SHA256)
	}
	for _, connection := range firstEntries(r.ConnectionAttempts) {
		detonation.ConnectionAttempts = append(detonation.ConnectionAttempts, tracer.DetonationConnection{
			Protocol: connection.Protocol, Address: connection.Address, Port: connection.Port, State: connection.State,
			Sources: connection.Sources,
		})
	}
	var alerts []tracer.Alert
	maxSeverity := ""
	if r.Trace != nil {
		maxSeverity = r.Trace.MaxSeverity
		for _, alert := range r.Trace.Alerts {
			alerts = append(alerts, tracer.Alert(alert))
		}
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
		Detonation:  detonation,
		Alerts:      alerts,
		MaxSeverity: maxSeverity,
	}
}

func firstEntries[T any](entries []T) []T {
	return entries[:min(len(entries), maxEventEntries)]
}
