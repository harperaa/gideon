package analyst

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/harperaa/gideon/v3/internal/safefile"
	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
)

// DetonationEventMsg is the Msg of the explanation of a detonation report.
const DetonationEventMsg = "Detonation analysis"

const (
	detonationPrompt = "You are a malware analyst. You explain to the operator of a honeypot what one captured file did in a sandbox. You see only the report of the sandbox, not the file. The file could have detected the sandbox, or forged parts of the report, so never conclude that it is harmless.\n\n" + untrustedRule + "\n\n" + resultRule

	detonationSchemaVersion  = 1
	maxDetonationReportBytes = 16 << 20
	maxJobIDBytes            = 64
)

// detonationReport has the fields of a detonation report that are used here. The
// report is read as a file on purpose: this process must not contain the code
// that runs artifacts.
type detonationReport struct {
	SchemaVersion      int    `json:"schemaVersion"`
	JobID              string `json:"jobId"`
	SHA256             string `json:"sha256"`
	MimeType           string `json:"mimeType"`
	ConnectionAttempts []struct {
		Address string `json:"address"`
	} `json:"connectionAttempts"`

	raw []byte
}

// readDetonation returns an error that wraps fs.ErrNotExist when there is no
// report.
func (a *Analyst) readDetonation(sha256 string) (*detonationReport, error) {
	dir := a.config.DetonationReportsDirectory
	if err := safefile.CheckPrivateDir(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := safefile.ReadRegular(root, sha256+".json", maxDetonationReportBytes)
	if err != nil {
		return nil, err
	}
	report := detonationReport{raw: data}
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, errors.New("invalid JSON")
	}
	if report.SchemaVersion != detonationSchemaVersion || report.SHA256 != sha256 {
		return nil, errors.New("unexpected content")
	}
	return &report, nil
}

func detonationMaterial(report *detonationReport) (material, error) {
	var m material
	for _, connection := range report.ConnectionAttempts {
		address := safeText(connection.Address, maxEntryBytes)
		if len(m.iocs) < maxIOCs && address != "" && !slices.Contains(m.iocs, address) {
			m.iocs = append(m.iocs, address)
		}
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, report.raw); err != nil {
		return material{}, err
	}
	m.content = textscan.Defang("Detonation report:\n" + compact.String())
	return m, nil
}

func (a *Analyst) analyzeDetonation(sha256 string) (tracer.Event, error) {
	report, err := a.readDetonation(sha256)
	if err != nil {
		return tracer.Event{}, fmt.Errorf("reading detonation report %s: %w", sha256, err)
	}
	evidence, err := detonationMaterial(report)
	if err != nil {
		return tracer.Event{}, fmt.Errorf("preparing detonation report %s: %w", sha256, err)
	}
	result := a.newAnalysis()
	a.explain("detonation", detonationPrompt, evidence, result)
	a.results.Set(detonationKey(sha256), result)
	return tracer.Event{
		Msg:    DetonationEventMsg,
		Status: tracer.Stateless.String(),
		ID:     safeText(report.JobID, maxJobIDBytes),
		Artifact: &tracer.Artifact{
			SHA256:   report.SHA256,
			MimeType: safeText(report.MimeType, maxEntryBytes),
			Stored:   true,
		},
		Analysis: result,
	}, nil
}

// detonationKey keeps the explanation of a detonation apart from the one of the
// static analysis of the same artifact.
func detonationKey(sha256 string) string {
	return "detonation:" + sha256
}
