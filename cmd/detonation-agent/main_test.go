//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRun_NeedsTheSandboxFlag(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker")
	input := filepath.Join(t.TempDir(), "sample")
	require.NoError(t, os.WriteFile(input, []byte("#!/bin/sh\necho x > "+marker+"\n"), 0o400))
	output := t.TempDir()
	args := []string{"--input", input, "--output", output, "--scratch", t.TempDir(), "--timeout", "30", "--watch", ""}

	var stderr bytes.Buffer
	assert.Equal(t, exitUsage, run(context.Background(), args, &stderr))
	assert.Contains(t, stderr.String(), "refusing to execute")
	assert.NoFileExists(t, marker)

	assert.Equal(t, exitReported, run(context.Background(), append(args, "--sandboxed"), &stderr))
	assert.FileExists(t, marker)
	assert.FileExists(t, filepath.Join(output, "report.json"))
}

func TestRun_ExitCodes(t *testing.T) {
	var stderr bytes.Buffer
	assert.Equal(t, exitReported, run(context.Background(), []string{"--help"}, &stderr))
	assert.Contains(t, stderr.String(), "EXECUTE")
	for _, args := range [][]string{{"--other"}, {"--sandboxed", "extra"}, {"--sandboxed", "--timeout", "0"}} {
		assert.Equal(t, exitUsage, run(context.Background(), args, &stderr), args)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	assert.Equal(t, exitFailed, run(context.Background(), []string{"--sandboxed", "--input", missing, "--output", missing}, &stderr))
}
