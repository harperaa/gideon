package analysis

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f fixture) worker(t *testing.T) *Worker {
	t.Helper()
	worker, err := NewWorker(f.config)
	require.NoError(t, err)
	t.Cleanup(func() { worker.Close() })
	return worker
}

func TestRequest_ReplacesTheReport(t *testing.T) {
	f := newFixture(t)
	name := f.addValid(t, "synthetic")
	worker := f.worker(t)
	_, err := worker.RunOnce(t.Context())
	require.NoError(t, err)
	reports := f.reports(t)
	before, err := reports.Read(name)
	require.NoError(t, err)

	require.NoError(t, reports.Request(name))
	assert.True(t, reports.Pending(name))
	assert.ErrorIs(t, reports.Request(name), ErrPending)
	assert.ErrorIs(t, reports.addRequest(name), ErrPending)
	requested, err := reports.Requested()
	require.NoError(t, err)
	assert.Equal(t, []string{name}, requested)

	worker.now = func() time.Time { return before.AnalyzedAt.Add(time.Hour) }
	written, err := worker.RunOnce(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, written)
	assert.False(t, reports.Pending(name))
	after, err := reports.Read(name)
	require.NoError(t, err)
	assert.Equal(t, before.AnalyzedAt.Add(time.Hour), after.AnalyzedAt)
	assert.Equal(t, before.Static.RiskScore, after.Static.RiskScore)

	files, err := os.ReadDir(f.config.Reports)
	require.NoError(t, err)
	assert.Len(t, files, 1, "no marks are left")
}

func TestRequest_Refuses(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, os.Mkdir(f.config.Reports, 0o700))
	reports := f.reports(t)
	assert.Error(t, reports.Request("../secret"))
	for i := range maxRequests {
		require.NoError(t, reports.Request(hashOf(fmt.Sprint(i))))
	}
	assert.ErrorIs(t, reports.Request(hashOf("one more")), ErrQueueFull)

	require.NoError(t, os.WriteFile(filepath.Join(f.config.Reports, requestPrefix+"unrelated"), nil, 0o600))
	requested, err := reports.Requested()
	require.NoError(t, err)
	assert.Len(t, requested, maxRequests, "other names are ignored")
}

// A request for a file that cannot be analyzed ends, and does not repeat.
func TestRequest_UnreadableArtifact(t *testing.T) {
	f := newFixture(t)
	worker := f.worker(t)
	reports := f.reports(t)
	name := hashOf("not in the quarantine")
	require.NoError(t, reports.Request(name))
	written, err := worker.RunOnce(t.Context())
	require.NoError(t, err)
	assert.Zero(t, written)
	assert.False(t, reports.Pending(name))
	assert.False(t, reports.has(name))
}

func TestRequest_SurvivesAShutdown(t *testing.T) {
	f := newFixture(t)
	name := f.addValid(t, "synthetic")
	worker := f.worker(t)
	reports := f.reports(t)
	require.NoError(t, reports.Request(name))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := worker.process(ctx, name, true)
	assert.ErrorIs(t, err, context.Canceled)
	assert.True(t, reports.Pending(name), "the next start takes it")
	assert.False(t, reports.has(name))
	assert.Equal(t, 1, f.run(t))
	assert.False(t, reports.Pending(name))
}

// An artifact that ended the process while it was analyzed again keeps its
// earlier report and is not tried again.
func TestRequest_InterruptedAnalysisIsNotRepeated(t *testing.T) {
	f := newFixture(t)
	name := f.addValid(t, "synthetic")
	assert.Equal(t, 1, f.run(t))
	reports := f.reports(t)
	require.NoError(t, reports.begin(name))
	assert.True(t, reports.Pending(name))
	assert.Zero(t, f.run(t))
	assert.False(t, reports.Pending(name))
	report, err := reports.Read(name)
	require.NoError(t, err)
	assert.Equal(t, StatusComplete, report.Status)
}

func TestWorkerRunning(t *testing.T) {
	f := newFixture(t)
	worker := f.worker(t)
	reports := f.reports(t)
	assert.False(t, reports.WorkerRunning())

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	assert.Eventually(t, reports.WorkerRunning, 10*time.Second, time.Millisecond)
	cancel()
	require.NoError(t, <-done)
	assert.False(t, reports.WorkerRunning(), "a stopped worker says so")

	require.NoError(t, reports.beat())
	assert.True(t, reports.WorkerRunning())
	old := time.Now().Add(-2 * aliveTimeout)
	require.NoError(t, os.Chtimes(filepath.Join(f.config.Reports, aliveName), old, old))
	assert.False(t, reports.WorkerRunning(), "a worker that was killed is noticed")
}
