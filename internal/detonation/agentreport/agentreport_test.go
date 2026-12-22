package agentreport

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validReport() *Report {
	code := 0
	sha := strings.Repeat("ab", 32)
	return &Report{
		SchemaVersion: SchemaVersion,
		SHA256:        sha,
		Execution:     ExecutionStarted,
		Method:        MethodShell,
		ExitCode:      &code,
		Processes:     []Process{{PID: 2, PPID: 1, Command: "sh sample"}},
		Files:         []File{{Path: "/tmp/a", Operation: OperationCreated, Size: 1, SHA256: sha, Collected: true}},
		Connections:   []Connection{{Protocol: ProtocolTCP, Address: "192.0.2.1", Port: 80, State: StateAttempted}},
		Errors:        []string{"synthetic"},
	}
}

func TestDecode_RoundTrip(t *testing.T) {
	want := validReport()
	data, err := json.Marshal(want)
	require.NoError(t, err)
	got, err := Decode(data)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestDecode_RefusesBadDocuments(t *testing.T) {
	valid, err := json.Marshal(validReport())
	require.NoError(t, err)
	for name, data := range map[string]string{
		"empty":         "",
		"not JSON":      "report",
		"null":          "null",
		"array":         "[]",
		"trailing":      string(valid) + "{}",
		"unknown field": `{"schemaVersion":1,"extra":true}`,
		"wrong type":    `{"schemaVersion":"1"}`,
		"too large":     strings.Repeat(" ", MaxReportBytes) + string(valid),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Decode([]byte(data))
			require.Error(t, err)
		})
	}
}

func TestValidate_RefusesBadValues(t *testing.T) {
	large := 256
	for name, change := range map[string]func(*Report){
		"version":               func(r *Report) { r.SchemaVersion = 2 },
		"sha256":                func(r *Report) { r.SHA256 = "../../etc/passwd" },
		"execution":             func(r *Report) { r.Execution = "other" },
		"method":                func(r *Report) { r.Method = "other" },
		"duration":              func(r *Report) { r.DurationMs = -1 },
		"exit code":             func(r *Report) { r.ExitCode = &large },
		"signal":                func(r *Report) { r.Signal = 1000 },
		"too many processes":    func(r *Report) { r.Processes = make([]Process, MaxProcesses+1) },
		"pid":                   func(r *Report) { r.Processes[0].PID = 0 },
		"long command":          func(r *Report) { r.Processes[0].Command = strings.Repeat("a", MaxCommandBytes+1) },
		"empty path":            func(r *Report) { r.Files[0].Path = "" },
		"operation":             func(r *Report) { r.Files[0].Operation = "other" },
		"negative size":         func(r *Report) { r.Files[0].Size = -1 },
		"file hash":             func(r *Report) { r.Files[0].SHA256 = "../x" },
		"collected, no hash":    func(r *Report) { r.Files[0].SHA256 = "" },
		"address is a name":     func(r *Report) { r.Connections[0].Address = "c2.example" },
		"address with a zone":   func(r *Report) { r.Connections[0].Address = "fe80::1%<b>" },
		"port":                  func(r *Report) { r.Connections[0].Port = 0 },
		"protocol":              func(r *Report) { r.Connections[0].Protocol = "icmp" },
		"connection state":      func(r *Report) { r.Connections[0].State = "other" },
		"long error":            func(r *Report) { r.Errors[0] = strings.Repeat("a", MaxErrorBytes+1) },
		"too many errors":       func(r *Report) { r.Errors = make([]string, MaxErrors+1) },
		"too many files":        func(r *Report) { r.Files = make([]File, MaxFiles+1) },
		"too many destinations": func(r *Report) { r.Connections = make([]Connection, MaxConnections+1) },
	} {
		t.Run(name, func(t *testing.T) {
			report := validReport()
			require.NoError(t, report.Validate())
			change(report)
			require.Error(t, report.Validate())
		})
	}
}

func TestClean(t *testing.T) {
	assert.Equal(t, "a b", Clean("a b", 10))
	assert.Equal(t, "\ufffd[2J\ufffdx\ufffd", Clean("\x1b[2J\nx\u202e", 100))
	assert.Equal(t, "ab", Clean("abc", 2))
	assert.Equal(t, "", Clean("é", 1), "a character is never cut in half")
}
