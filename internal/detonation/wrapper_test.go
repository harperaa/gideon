//go:build linux || darwin

package detonation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wrapper writes a harmless stand-in for an operator's wrapper.
func wrapper(t *testing.T, body string) *WrapperRunner {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wrapper")
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700))
	runner, err := NewWrapperRunner(path)
	require.NoError(t, err)
	runner.killGrace = 200 * time.Millisecond
	return runner
}

func wrapperJob(t *testing.T) Job {
	t.Helper()
	dir := t.TempDir()
	return Job{
		ID: "7f1c2a52-0d1e-4f0b-9a55-3f1f5d0f7a11", SHA256: hashOf(script),
		SamplePath: filepath.Join(dir, "sample"), OutputDir: dir, Timeout: 90 * time.Second,
	}
}

func TestWrapper_ArgumentsAndEnvironment(t *testing.T) {
	t.Setenv("GIDEON_DETONATION_TOKEN", "must-not-leak")
	runner := wrapper(t, "printf '%s\\n' \"$#\" \"$@\" > \"$3/args\"\nenv > \"$3/env\"\necho done; echo problem >&2\n")
	job := wrapperJob(t)
	result, err := runner.Run(testContext(t), job)
	require.NoError(t, err)
	assert.Equal(t, job.OutputDir, result.OutputDir)
	assert.Contains(t, result.Log, "done")
	assert.Contains(t, result.Log, "problem")

	args, err := os.ReadFile(filepath.Join(job.OutputDir, "args"))
	require.NoError(t, err)
	assert.Equal(t, strings.Join([]string{"4", job.ID, job.SamplePath, job.OutputDir, "90", ""}, "\n"), string(args))
	env, err := os.ReadFile(filepath.Join(job.OutputDir, "env"))
	require.NoError(t, err)
	assert.NotContains(t, string(env), "must-not-leak")
	assert.NotContains(t, string(env), "HOME=")
}

func TestWrapper_EndToEnd(t *testing.T) {
	config := testConfig(t)
	runner := wrapper(t, `sha=$(basename "$2")
printf '{"schemaVersion":1,"sha256":"%s","execution":"started","durationMs":1,"timedOut":true}' "$sha" > "$3/report.json"
`)
	c, _ := startController(t, config, runner)
	report, err := c.RunOne(testContext(t), hashOf(script), false)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, report.Status, "%v", report.Errors)
	assert.Equal(t, "wrapper", report.Runner)
	assert.True(t, report.TimedOut)
}

func TestWrapper_Failures(t *testing.T) {
	_, err := wrapper(t, "exit 5\n").Run(testContext(t), wrapperJob(t))
	require.ErrorContains(t, err, "code 5")
	_, err = wrapper(t, "kill -KILL $$\n").Run(testContext(t), wrapperJob(t))
	require.ErrorContains(t, err, "signal")
	_, err = wrapper(t, "sleep 60 &\n").Run(testContext(t), wrapperJob(t))
	require.ErrorContains(t, err, "left processes behind")

	runner := wrapper(t, "exit 0\n")
	require.NoError(t, os.Chmod(runner.path, 0o777))
	_, err = runner.Run(testContext(t), wrapperJob(t))
	require.ErrorContains(t, err, "remove write access")
	_, err = NewWrapperRunner(runner.path)
	require.Error(t, err)
	_, err = NewWrapperRunner("wrapper")
	require.ErrorContains(t, err, "absolute")

	job := wrapperJob(t)
	job.ID = "--help"
	_, err = wrapper(t, "exit 0\n").Run(testContext(t), job)
	require.ErrorContains(t, err, "invalid job")
}

func TestWrapper_StopsTheWholeGroup(t *testing.T) {
	for name, trap := range map[string]string{
		"on SIGTERM":              "trap 'echo cleaned > \"$3/cleaned\"; exit 1' TERM\n",
		"when SIGTERM is ignored": "trap '' TERM\n",
	} {
		t.Run(name, func(t *testing.T) {
			job := wrapperJob(t)
			// The background loop is in the group of the wrapper.
			runner := wrapper(t, trap+"(while :; do echo x >> \"$3/alive\"; sleep 0.02; done) &\necho ready > \"$3/ready\"\nwhile :; do sleep 0.02; done\n")
			ctx, cancel := context.WithCancel(testContext(t))
			done := make(chan error, 1)
			go func() {
				_, err := runner.Run(ctx, job)
				done <- err
			}()
			require.Eventually(t, func() bool {
				_, err := os.Stat(filepath.Join(job.OutputDir, "ready"))
				return err == nil
			}, 30*time.Second, 5*time.Millisecond)
			cancel()
			select {
			case err := <-done:
				require.ErrorContains(t, err, "stopped")
			case <-time.After(30 * time.Second):
				t.Fatal("the wrapper was not stopped")
			}
			if strings.Contains(trap, "cleaned") {
				assert.FileExists(t, filepath.Join(job.OutputDir, "cleaned"))
			}
			time.Sleep(100 * time.Millisecond)
			before, _ := os.ReadFile(filepath.Join(job.OutputDir, "alive"))
			time.Sleep(200 * time.Millisecond)
			after, _ := os.ReadFile(filepath.Join(job.OutputDir, "alive"))
			assert.Len(t, after, len(before), "the background process still runs")
		})
	}
}

func TestTailBuffer(t *testing.T) {
	buffer := &tailBuffer{limit: 4}
	for _, part := range []string{"ab", "cd", "e", "123456789"} {
		n, err := buffer.Write([]byte(part))
		require.NoError(t, err)
		assert.Equal(t, len(part), n)
	}
	assert.Equal(t, "6789", buffer.String())
}
