package detonation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
)

// Job is one sample to run. Every field is chosen by the controller: nothing in
// it comes from an attacker, except that SHA256 is the hash of the sample.
type Job struct {
	ID     string
	SHA256 string
	// SamplePath is a read-only copy of the sample, never the quarantine file.
	SamplePath string
	// OutputDir is an empty directory for the results.
	OutputDir string
	// Timeout is how long the sample may be observed. The context of Run ends a
	// little later, to leave time for creating and destroying the sandbox.
	Timeout time.Duration
}

// Result tells where a runner left its output. Everything in it is untrusted.
type Result struct {
	// OutputDir is the OutputDir of the job.
	OutputDir string
	// Log is the end of what the runner printed.
	Log string
}

// Runner runs a sample in a disposable sandbox and returns once the sandbox is
// gone. Gideon contains no isolation of its own: that is what an implementation
// is responsible for. A runner for microVMs would be another implementation of
// this interface.
type Runner interface {
	// Name identifies the runner in reports and events.
	Name() string
	// Run must stop when ctx is done.
	Run(ctx context.Context, job Job) (Result, error)
}

// Names of the runners.
const (
	RunnerFake    = "fake"
	RunnerWrapper = "wrapper"
)

// FakeRunner executes nothing. It is meant for tests and for trying out an
// integration without a sandbox.
type FakeRunner struct {
	// Script replaces the default, which writes a report of a sample that did
	// nothing.
	Script func(ctx context.Context, job Job) error
}

// Name implements Runner.
func (FakeRunner) Name() string { return RunnerFake }

// Run implements Runner. It never opens the sample.
func (f FakeRunner) Run(ctx context.Context, job Job) (Result, error) {
	script := f.Script
	if script == nil {
		script = writeSyntheticReport
	}
	return Result{OutputDir: job.OutputDir}, script(ctx, job)
}

func writeSyntheticReport(_ context.Context, job Job) error {
	code := 0
	data, err := json.Marshal(agentreport.Report{
		SchemaVersion: agentreport.SchemaVersion,
		SHA256:        job.SHA256,
		Execution:     agentreport.ExecutionStarted,
		ExitCode:      &code,
		Errors:        []string{"synthetic report: the fake runner executes nothing"},
	})
	if err != nil {
		return errors.New("encoding synthetic report")
	}
	return os.WriteFile(filepath.Join(job.OutputDir, agentreport.FileName), data, 0o600)
}
