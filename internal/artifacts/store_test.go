package artifacts

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func operatorSample(data string) Sample {
	return Sample{
		Origin: Origin{Service: "operator upload", SessionID: "upload-1"},
		Source: SourceOperatorUpload,
		Data:   []byte(data),
		Name:   "../../sample\x1b.sh",
	}
}

func storeContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestStore_ReturnsTheOutcome(t *testing.T) {
	config := testConfig(t)
	tr := &recordingTracer{}
	c, err := New(config, tr)
	require.NoError(t, err)
	defer c.Close(10 * time.Second)

	sample := operatorSample("#!/bin/sh\necho synthetic\n")
	d := computeDigest(sample.Data)
	want := Result{SHA256: d.SHA256, MD5: d.MD5, SSDeep: d.SSDeep, Size: 25, MimeType: "text/x-shellscript", Stored: true}
	got, err := c.Store(storeContext(t), sample)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	want.Duplicate = true
	got, err = c.Store(storeContext(t), sample)
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// The quarantine treats it like any other artifact.
	info, err := os.Stat(filepath.Join(config.Directory, d.SHA256))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o400), info.Mode())
	metadata := readMetadata(t, config.Directory, d.SHA256)
	assert.Equal(t, int64(2), metadata.TimesSeen)
	assert.Equal(t, SourceOperatorUpload, metadata.Observations[0].Source)
	assert.Equal(t, "../../sample\uFFFD.sh", metadata.Observations[0].UntrustedName)

	events := tr.all()
	require.Len(t, events, 2)
	assert.Equal(t, "Artifact captured", events[0].Msg)
	assert.Equal(t, SourceOperatorUpload, events[0].Artifact.Source)
	assert.True(t, events[0].Artifact.Stored)
	assert.Empty(t, events[0].SourceIp)
}

func TestStore_FullQuarantine(t *testing.T) {
	config := testConfig(t)
	config.MaxTotalBytes = 2 * blockSize
	tr := &recordingTracer{}
	c, err := New(config, tr)
	require.NoError(t, err)
	defer c.Close(10 * time.Second)

	first, err := c.Store(storeContext(t), operatorSample("first"))
	require.NoError(t, err)
	assert.True(t, first.Stored)
	second, err := c.Store(storeContext(t), operatorSample("second"))
	require.NoError(t, err)
	assert.False(t, second.Stored)
	assert.False(t, second.Duplicate)
	assert.Equal(t, computeDigest([]byte("second")).SHA256, second.SHA256)
	require.Len(t, tr.all(), 2)
	assert.False(t, tr.all()[1].Artifact.Stored)
}

func TestStore_KeepsTheLimits(t *testing.T) {
	config := testConfig(t)
	config.RateLimitRequests = 2
	config.RateLimitWindowSeconds = 3600
	c, err := newCapturer(config, &recordingTracer{}) // no worker: samples stay queued
	require.NoError(t, err)
	defer c.quarantine.close()

	_, err = c.Store(storeContext(t), Sample{})
	require.ErrorIs(t, err, ErrEmpty)
	_, err = c.Store(storeContext(t), operatorSample(strings.Repeat("a", int(config.MaxArtifactBytes)+1)))
	require.ErrorIs(t, err, ErrTooLarge, "it is not truncated")

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.Store(ended, operatorSample("queued"))
	require.ErrorIs(t, err, context.Canceled)
	assert.Len(t, c.queue, 1, "it is still processed")

	c.maxPending = 10
	_, err = c.Store(storeContext(t), operatorSample("12345678"))
	require.ErrorIs(t, err, ErrQueueFull)
	_, err = c.Store(storeContext(t), operatorSample("1"))
	require.ErrorIs(t, err, ErrRateLimited)
}

func TestStore_AfterClose(t *testing.T) {
	var none *Capturer
	_, err := none.Store(storeContext(t), operatorSample("x"))
	require.ErrorIs(t, err, ErrClosed)

	c, err := New(testConfig(t), &recordingTracer{})
	require.NoError(t, err)
	c.Close(10 * time.Second)
	_, err = c.Store(storeContext(t), operatorSample("x"))
	require.ErrorIs(t, err, ErrClosed)
}

func TestStore_AnswersWhenTheQueueIsDropped(t *testing.T) {
	c, err := newCapturer(testConfig(t), &recordingTracer{})
	require.NoError(t, err)
	c.aborted.Store(true)
	failed := make(chan error, 1)
	go func() {
		_, err := c.Store(storeContext(t), operatorSample("x"))
		failed <- err
	}()
	require.Eventually(t, func() bool { return len(c.queue) == 1 }, 10*time.Second, time.Millisecond)
	go c.work()
	require.ErrorIs(t, <-failed, ErrClosed)
	c.Close(10 * time.Second)
}

func TestStore_ReportsStorageErrors(t *testing.T) {
	config := testConfig(t)
	c, err := New(config, &recordingTracer{})
	require.NoError(t, err)
	defer c.Close(10 * time.Second)

	sample := operatorSample("synthetic")
	name := computeDigest(sample.Data).SHA256
	require.NoError(t, os.Symlink("elsewhere", filepath.Join(config.Directory, name)))
	result, err := c.Store(storeContext(t), sample)
	require.ErrorIs(t, err, errUnsafeEntry)
	assert.False(t, result.Stored)
}

func TestStore_Concurrent(t *testing.T) {
	config := testConfig(t)
	config.QueueSize = 1000
	c, err := New(config, &recordingTracer{})
	require.NoError(t, err)
	defer c.Close(10 * time.Second)

	var wg sync.WaitGroup
	for n := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := fmt.Sprintf("payload %d", n%5)
			result, err := c.Store(storeContext(t), operatorSample(data))
			assert.NoError(t, err)
			assert.True(t, result.Stored)
			assert.Equal(t, computeDigest([]byte(data)).SHA256, result.SHA256, "each caller gets its own result")
		}()
	}
	wg.Wait()
}
