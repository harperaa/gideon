// Package agentreport defines the file format in which the agent inside the
// sandbox reports what a sample did.
//
// The controller treats every report as hostile: the sample runs next to the
// agent and may have written the file itself. Decode therefore accepts only
// documents that stay within the limits below.
package agentreport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/harperaa/gideon/v3/internal/safefile"
)

// SchemaVersion is the only version that Decode accepts.
const SchemaVersion = 1

// Layout of the output directory. Nothing else may be in it.
const (
	// FileName is the report.
	FileName = "report.json"
	// FilesDir holds the collected files, each named by its SHA-256.
	FilesDir = "files"
)

// Limits of one report and of the collected files.
const (
	MaxReportBytes    = 4 << 20
	MaxProcesses      = 200
	MaxFiles          = 200
	MaxConnections    = 200
	MaxErrors         = 20
	MaxCommandBytes   = 1024
	MaxPathBytes      = 512
	MaxErrorBytes     = 300
	MaxDrops          = 32
	MaxDropBytes      = 8 << 20
	MaxDropTotalBytes = 32 << 20

	maxDurationMs = 24 * 60 * 60 * 1000
	maxSignal     = 64
)

// Values of Report.Execution.
const (
	// ExecutionStarted means that the sample ran.
	ExecutionStarted = "started"
	// ExecutionUnsupported means that nothing in the sandbox can run it.
	ExecutionUnsupported = "unsupported"
	// ExecutionFailed means that the system refused to start it.
	ExecutionFailed = "failed"
)

// Values of Report.Method.
const (
	MethodELF    = "elf"
	MethodShell  = "shell"
	MethodPython = "python"
	MethodPerl   = "perl"
)

// Values of File.Operation.
const (
	OperationCreated  = "created"
	OperationModified = "modified"
)

// Values of Connection.Protocol and Connection.State.
const (
	ProtocolTCP = "tcp"
	ProtocolUDP = "udp"

	StateAttempted   = "attempted"
	StateEstablished = "established"
)

// Report is what the agent observed.
type Report struct {
	SchemaVersion int `json:"schemaVersion"`
	// SHA256 identifies the sample the agent was given.
	SHA256     string `json:"sha256"`
	Execution  string `json:"execution"`
	Method     string `json:"method,omitempty"`
	DurationMs int64  `json:"durationMs"`
	// TimedOut is set when the sample still ran at the end of the observation.
	TimedOut bool `json:"timedOut"`
	// ExitCode and Signal tell how the sample ended by itself.
	ExitCode *int `json:"exitCode,omitempty"`
	Signal   int  `json:"signal,omitempty"`

	Processes   []Process    `json:"processes,omitempty"`
	Files       []File       `json:"files,omitempty"`
	Connections []Connection `json:"connections,omitempty"`
	// Truncated is set when a limit left something out.
	Truncated bool     `json:"truncated,omitempty"`
	Errors    []string `json:"errors,omitempty"`
}

// Process is a process of the sample. PIDs are those of the sandbox.
type Process struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	Command string `json:"command"`
}

// File is a file that the sample created or changed.
type File struct {
	Path      string `json:"path"`
	Operation string `json:"operation"`
	Size      int64  `json:"size"`
	// SHA256 is empty for files that were too large to hash.
	SHA256 string `json:"sha256,omitempty"`
	// Collected is set when the content is in FilesDir.
	Collected bool `json:"collected,omitempty"`
}

// Connection is a remote address the sample contacted, or tried to.
type Connection struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
	State    string `json:"state"`
	// PID is 0 when the process is not known.
	PID int `json:"pid,omitempty"`
}

// Decode parses and validates a report. Its errors never repeat the content.
func Decode(data []byte) (*Report, error) {
	if len(data) > MaxReportBytes {
		return nil, errors.New("report is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var report Report
	if err := decoder.Decode(&report); err != nil {
		return nil, errors.New("report is not a valid JSON document of this format")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("report has data after the JSON document")
	}
	if err := report.Validate(); err != nil {
		return nil, err
	}
	return &report, nil
}

// Validate checks the values and limits of a report.
func (r *Report) Validate() error {
	switch {
	case r.SchemaVersion != SchemaVersion:
		return errors.New("report has an unsupported schemaVersion")
	case !safefile.IsSHA256(r.SHA256):
		return errors.New("report has an invalid sha256")
	case !slices.Contains([]string{ExecutionStarted, ExecutionUnsupported, ExecutionFailed}, r.Execution):
		return errors.New("report has an invalid execution value")
	case !slices.Contains([]string{"", MethodELF, MethodShell, MethodPython, MethodPerl}, r.Method):
		return errors.New("report has an invalid method")
	case r.DurationMs < 0 || r.DurationMs > maxDurationMs:
		return errors.New("report has an invalid durationMs")
	case r.ExitCode != nil && (*r.ExitCode < 0 || *r.ExitCode > 255):
		return errors.New("report has an invalid exitCode")
	case r.Signal < 0 || r.Signal > maxSignal:
		return errors.New("report has an invalid signal")
	case len(r.Processes) > MaxProcesses || len(r.Files) > MaxFiles || len(r.Connections) > MaxConnections || len(r.Errors) > MaxErrors:
		return errors.New("report has too many entries")
	}
	for i, process := range r.Processes {
		if process.PID <= 0 || process.PPID < 0 || len(process.Command) > MaxCommandBytes {
			return fmt.Errorf("report has an invalid process %d", i)
		}
	}
	for i, file := range r.Files {
		if file.Path == "" || len(file.Path) > MaxPathBytes || file.Size < 0 ||
			(file.Operation != OperationCreated && file.Operation != OperationModified) ||
			(file.SHA256 != "" && !safefile.IsSHA256(file.SHA256)) ||
			(file.Collected && file.SHA256 == "") {
			return fmt.Errorf("report has an invalid file %d", i)
		}
	}
	for i, connection := range r.Connections {
		address, err := netip.ParseAddr(connection.Address)
		if err != nil || address.Zone() != "" || connection.Port < 1 || connection.Port > 65535 || connection.PID < 0 ||
			(connection.Protocol != ProtocolTCP && connection.Protocol != ProtocolUDP) ||
			(connection.State != StateAttempted && connection.State != StateEstablished) {
			return fmt.Errorf("report has an invalid connection %d", i)
		}
	}
	for i, message := range r.Errors {
		if len(message) > MaxErrorBytes {
			return fmt.Errorf("report has an invalid error %d", i)
		}
	}
	return nil
}

// Clean makes untrusted text safe to store and display on one line: control,
// formatting and invalid characters become U+FFFD, and the result is cut to at
// most maxBytes.
func Clean(text string, maxBytes int) string {
	var out strings.Builder
	for _, r := range text {
		if !unicode.IsPrint(r) {
			r = utf8.RuneError
		}
		if out.Len()+utf8.RuneLen(r) > maxBytes {
			break
		}
		out.WriteRune(r)
	}
	return out.String()
}
