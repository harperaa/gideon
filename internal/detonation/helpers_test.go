package detonation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/require"
)

type recordingTracer struct {
	mu     sync.Mutex
	events []tracer.Event
}

func (r *recordingTracer) TraceEvent(event tracer.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recordingTracer) named(msg string) []tracer.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []tracer.Event
	for _, event := range r.events {
		if event.Msg == msg {
			found = append(found, event)
		}
	}
	return found
}

func hashOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func artifactsConfig(dir string) artifacts.Config {
	return artifacts.Config{
		Directory: dir, MinBodyBytes: 1, MaxArtifactBytes: 1 << 20, MaxTotalBytes: 16 << 20,
		RateLimitRequests: 1000, RateLimitWindowSeconds: 60, QueueSize: 100,
	}
}

// capture puts synthetic artifacts in the quarantine the way a decoy does.
func capture(t *testing.T, dir, source string, contents ...string) {
	t.Helper()
	capturer, err := artifacts.New(artifactsConfig(dir), &recordingTracer{})
	require.NoError(t, err)
	for _, content := range contents {
		require.True(t, capturer.Capture(artifacts.Sample{
			Origin: artifacts.Origin{Protocol: "HTTP", SourceIP: "192.0.2.10"},
			Source: source,
			Data:   []byte(content),
		}))
	}
	capturer.Close(10 * time.Second)
}

const script = "#!/bin/sh\necho synthetic\n"

func testConfig(t *testing.T, contents ...string) Config {
	t.Helper()
	dir := t.TempDir()
	config := Config{
		Artifacts:       artifactsConfig(filepath.Join(dir, "quarantine")),
		Reports:         filepath.Join(dir, "reports"),
		Output:          filepath.Join(dir, "output"),
		Timeout:         time.Second,
		MaxConcurrent:   1,
		MaxPerHour:      100,
		MaxOutputBytes:  1 << 20,
		MaxReportsBytes: 1 << 20,
		NetworkMode:     "none",
		grace:           20 * time.Second,
		autoInterval:    10 * time.Millisecond,
		outputPoll:      5 * time.Millisecond,
	}
	capture(t, config.Artifacts.Directory, artifacts.SourceHTTPUpload, append([]string{script}, contents...)...)
	return config
}

func startController(t *testing.T, config Config, runner Runner) (*Controller, *recordingTracer) {
	t.Helper()
	tr := &recordingTracer{}
	c, err := Start(config, runner, tr)
	require.NoError(t, err)
	t.Cleanup(c.Close)
	return c, tr
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func agentReport(sha256 string) *agentreport.Report {
	code := 0
	return &agentreport.Report{
		SchemaVersion: agentreport.SchemaVersion,
		SHA256:        sha256,
		Execution:     agentreport.ExecutionStarted,
		Method:        agentreport.MethodShell,
		ExitCode:      &code,
	}
}

func writeAgentReport(job Job, report *agentreport.Report) error {
	data, err := json.Marshal(report)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(job.OutputDir, agentreport.FileName), data, 0o600)
}

func writeDrop(job Job, name, content string) error {
	dir := filepath.Join(job.OutputDir, agentreport.FilesDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
}

// withDrop reports and writes one collected file.
func withDrop(job Job, path, content string) (*agentreport.Report, error) {
	report := agentReport(job.SHA256)
	report.Files = []agentreport.File{{
		Path: path, Operation: agentreport.OperationCreated, Size: int64(len(content)), SHA256: hashOf(content), Collected: true,
	}}
	return report, writeDrop(job, hashOf(content), content)
}
