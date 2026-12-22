//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain lets the test binary act as a harmless ELF sample: the agent always
// gives its copy the name "sample".
func TestMain(m *testing.M) {
	if path, err := os.Executable(); err == nil && filepath.Base(path) == sampleName {
		if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), "written"), []byte("synthetic"), 0o600); err != nil {
			os.Exit(1)
		}
		os.Exit(7)
	}
	os.Exit(m.Run())
}

func testConfig(t *testing.T, sample []byte) Config {
	t.Helper()
	dir := t.TempDir()
	config := Config{
		Input:   filepath.Join(dir, "input"),
		Output:  filepath.Join(dir, "output"),
		Scratch: filepath.Join(dir, "scratch"),
		Timeout: 30 * time.Second,
		poll:    5 * time.Millisecond,
	}
	require.NoError(t, os.WriteFile(config.Input, sample, 0o400))
	require.NoError(t, os.Mkdir(config.Output, 0o700))
	require.NoError(t, os.Mkdir(config.Scratch, 0o700))
	return config
}

func runAgent(t *testing.T, config Config) *agentreport.Report {
	t.Helper()
	require.NoError(t, Run(context.Background(), config))
	data, err := os.ReadFile(filepath.Join(config.Output, agentreport.FileName))
	require.NoError(t, err)
	report, err := agentreport.Decode(data)
	require.NoError(t, err)
	left, err := os.ReadDir(config.Scratch)
	require.NoError(t, err)
	assert.Empty(t, left, "the copy of the sample is removed")
	return report
}

func findFile(report *agentreport.Report, name string) *agentreport.File {
	i := slices.IndexFunc(report.Files, func(file agentreport.File) bool { return filepath.Base(file.Path) == name })
	if i < 0 {
		return nil
	}
	return &report.Files[i]
}

func TestRun_ELF(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	binary, err := os.ReadFile(self)
	require.NoError(t, err)

	config := testConfig(t, binary)
	report := runAgent(t, config)
	assert.Equal(t, agentreport.ExecutionStarted, report.Execution)
	assert.Equal(t, agentreport.MethodELF, report.Method)
	assert.False(t, report.TimedOut)
	require.NotNil(t, report.ExitCode)
	assert.Equal(t, 7, *report.ExitCode)
	require.NotEmpty(t, report.Processes)

	written := findFile(report, "written")
	require.NotNil(t, written)
	assert.Equal(t, agentreport.OperationCreated, written.Operation)
	assert.Equal(t, int64(9), written.Size)
	assert.True(t, written.Collected)
	data, err := os.ReadFile(filepath.Join(config.Output, agentreport.FilesDir, written.SHA256))
	require.NoError(t, err)
	assert.Equal(t, "synthetic", string(data))
}

func TestRun_ScriptWithBackgroundProcess(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("not collected"), 0o600))
	config := testConfig(t, []byte("#!/bin/sh\necho one > first\necho one > copy\n: > empty\nln -s "+outside+" link\nsleep 60 &\nexit 3\n"))
	config.Timeout = time.Second
	started := time.Now()
	report := runAgent(t, config)

	assert.Less(t, time.Since(started), 20*time.Second)
	assert.Equal(t, agentreport.MethodShell, report.Method)
	assert.True(t, report.TimedOut, "a process of the sample was still running")
	require.NotNil(t, report.ExitCode)
	assert.Equal(t, 3, *report.ExitCode)
	assert.True(t, slices.ContainsFunc(report.Processes, func(p agentreport.Process) bool {
		return p.Command == "sleep 60"
	}), "%v", report.Processes)

	first, second := findFile(report, "first"), findFile(report, "copy")
	require.NotNil(t, first)
	require.NotNil(t, second)
	assert.True(t, first.Collected && second.Collected)
	assert.Equal(t, first.SHA256, second.SHA256)
	require.NotNil(t, findFile(report, "empty"))
	assert.False(t, findFile(report, "empty").Collected)
	assert.Nil(t, findFile(report, "link"), "links are never followed")
	entries, err := os.ReadDir(filepath.Join(config.Output, agentreport.FilesDir))
	require.NoError(t, err)
	assert.Len(t, entries, 1)
}

func TestRun_EndsBySignal(t *testing.T) {
	report := runAgent(t, testConfig(t, []byte("#!/bin/sh\nkill -TERM $$\nsleep 5\n")))
	assert.Nil(t, report.ExitCode)
	assert.Equal(t, 15, report.Signal)
}

func TestRun_ReportsChangedFilesInWatchedDirectories(t *testing.T) {
	watched := t.TempDir()
	existing := filepath.Join(watched, "existing")
	require.NoError(t, os.WriteFile(existing, []byte("before"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(watched, "untouched"), []byte("same"), 0o600))
	config := testConfig(t, []byte("echo after >> "+existing+"\n"))
	config.Watch = []string{watched}
	report := runAgent(t, config)
	assert.Equal(t, agentreport.MethodShell, report.Method, "text without an interpreter line")
	changed := findFile(report, "existing")
	require.NotNil(t, changed)
	assert.Equal(t, agentreport.OperationModified, changed.Operation)
	assert.Nil(t, findFile(report, "untouched"))
}

func TestRun_ClearsWhatTheSamplePutInTheOutput(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	require.NoError(t, os.WriteFile(outside, []byte("untouched"), 0o600))
	config := testConfig(t, nil)
	require.NoError(t, os.Chmod(config.Input, 0o600))
	require.NoError(t, os.WriteFile(config.Input, []byte("#!/bin/sh\ncd "+config.Output+"\nln -s "+outside+" report.json\nln -s / files\necho x > extra\necho y > \"$HOME/file\"\n"), 0o600))
	report := runAgent(t, config)
	require.NotNil(t, findFile(report, "file"))

	data, err := os.ReadFile(outside)
	require.NoError(t, err)
	assert.Equal(t, "untouched", string(data))
	entries, err := os.ReadDir(config.Output)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.True(t, entries[0].IsDir())
	assert.True(t, entries[1].Type().IsRegular())
}

func TestRun_LimitsCollectedFiles(t *testing.T) {
	config := testConfig(t, []byte("#!/bin/sh\ni=0\nwhile [ $i -lt 250 ]; do echo $i > f$i; i=$((i+1)); done\n"))
	report := runAgent(t, config)
	assert.Len(t, report.Files, agentreport.MaxFiles)
	assert.True(t, report.Truncated)
	entries, err := os.ReadDir(filepath.Join(config.Output, agentreport.FilesDir))
	require.NoError(t, err)
	assert.Len(t, entries, agentreport.MaxDrops)
}

func TestRun_Unsupported(t *testing.T) {
	for name, sample := range map[string]string{
		"image":       "\x89PNG\r\n\x1a\n\x00",
		"markup":      "<html></html>",
		"interpreter": "#!/usr/bin/other\n",
	} {
		t.Run(name, func(t *testing.T) {
			report := runAgent(t, testConfig(t, []byte(sample)))
			assert.Equal(t, agentreport.ExecutionUnsupported, report.Execution)
			assert.Empty(t, report.Processes)
		})
	}
}

func TestRun_BrokenBinary(t *testing.T) {
	report := runAgent(t, testConfig(t, []byte("\x7fELF but not really")))
	assert.Equal(t, agentreport.ExecutionFailed, report.Execution)
	assert.NotEmpty(t, report.Errors)
}

func TestRun_InvalidConfig(t *testing.T) {
	config := testConfig(t, []byte("true\n"))
	for name, change := range map[string]func(*Config){
		"relative input":  func(c *Config) { c.Input = "sample" },
		"no timeout":      func(c *Config) { c.Timeout = 0 },
		"missing input":   func(c *Config) { c.Input += "-missing" },
		"missing output":  func(c *Config) { c.Output += "-missing" },
		"missing scratch": func(c *Config) { c.Scratch += "-missing" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := config
			change(&changed)
			require.Error(t, Run(context.Background(), changed))
		})
	}
	link := config
	link.Input += "-link"
	require.NoError(t, os.Symlink(config.Input, link.Input))
	require.Error(t, Run(context.Background(), link))
}

func TestScriptMethod(t *testing.T) {
	for head, want := range map[string]string{
		"#!/bin/sh\n":                         agentreport.MethodShell,
		"#! /usr/bin/env -S A=b bash -e\n":    agentreport.MethodShell,
		"#!/usr/bin/env python3\nimport os\n": agentreport.MethodPython,
		"#!/usr/bin/perl -w\n":                agentreport.MethodPerl,
		"#!/usr/bin/env\n":                    "",
		"#!\n":                                "",
		"cd /tmp; ls\n":                       agentreport.MethodShell,
		"{\"a\": 1}":                          "",
		"":                                    "",
		"MZ\x00\x01":                          "",
	} {
		assert.Equal(t, want, scriptMethod([]byte(head)), "%q", head)
	}
}

func TestParseStat(t *testing.T) {
	stat, ok := parseStat([]byte("42 (a) (b c) S 7 8 9 0 -1\n"))
	require.True(t, ok)
	assert.Equal(t, procStat{name: "a) (b c", state: 'S', parent: 7, group: 8, session: 9}, stat)
	for _, data := range []string{"", "42", "42 (a", "42 (a) S 1", "42 (a) S x 1 1"} {
		_, ok := parseStat([]byte(data))
		assert.False(t, ok, data)
	}
}

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func tcpLine(remote, state, inode string) string {
	return "   0: 0200000A:C350 " + remote + " " + state + " 00000000:00000000 00:00000000 00000000  1000        0 " + inode + " 1\n"
}

func writeProc(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// The table shows addresses in the byte order of the machine; the values are
// those of little-endian machines, which is what CI runs on.
func TestTracker_Connections(t *testing.T) {
	proc := t.TempDir()
	writeProc(t, proc, "self/net/tcp", tcpHeader+tcpLine("0100007F:1F90", "01", "1"))
	tracker := newTracker(proc, false)
	tracker.begin(100, "sample")

	writeProc(t, proc, "100/stat", "100 (sample) S 1 100 100\n")
	writeProc(t, proc, "100/cmdline", "sample\x00--flag\x00")
	writeProc(t, proc, "101/stat", "101 (child) S 100 101 101\n")
	writeProc(t, proc, "200/stat", "200 (unrelated) S 1 200 200\n")
	require.NoError(t, os.Mkdir(filepath.Join(proc, "101", "fd"), 0o700))
	require.NoError(t, os.Symlink("socket:[2]", filepath.Join(proc, "101", "fd", "3")))
	writeProc(t, proc, "self/net/tcp", tcpHeader+
		tcpLine("0100007F:1F90", "01", "1")+ // there before
		tcpLine("010200C0:0050", "02", "2")+ // 192.0.2.1:80
		tcpLine("00000000:0000", "0A", "3")+ // a listener
		tcpLine("020200C0:0050", "01", "4")) // of another program
	assert.Equal(t, 2, tracker.poll())
	want := agentreport.Connection{Protocol: "tcp", Address: "192.0.2.1", Port: 80, State: agentreport.StateAttempted, PID: 101}
	assert.Equal(t, []agentreport.Connection{want}, tracker.found)

	writeProc(t, proc, "self/net/tcp", tcpHeader+tcpLine("010200C0:0050", "01", "2"))
	writeProc(t, proc, "101/stat", "101 (child) Z 100 101 101\n")
	assert.Equal(t, 1, tracker.poll(), "a zombie is not alive")

	var report agentreport.Report
	tracker.fill(&report)
	require.Len(t, report.Processes, 2)
	assert.Equal(t, "sample --flag", report.Processes[0].Command)
	assert.Equal(t, "[child]", report.Processes[1].Command)

	everything := newTracker(t.TempDir(), true)
	everything.proc = proc
	assert.Equal(t, 2, everything.poll(), "100 and 200, but not the zombie")
	require.Len(t, everything.found, 1)
	assert.Equal(t, agentreport.StateEstablished, everything.found[0].State)
}

func TestParseSockets_IPv6AndUDP(t *testing.T) {
	remote := "B80D0120000000000000000001000000:0035"
	sockets := parseSockets([]byte(tcpHeader+tcpLine(remote, "01", "5")), agentreport.ProtocolUDP)
	require.Len(t, sockets, 1)
	assert.Equal(t, agentreport.Connection{Protocol: "udp", Address: "2001:db8::1", Port: 53, State: agentreport.StateAttempted}, sockets[0].connection)

	mapped, ok := parseAddress("0000000000000000FFFF0000010200C0:0001")
	require.True(t, ok)
	assert.Equal(t, "192.0.2.1:1", mapped.String())
	for _, text := range []string{"", "0100007F", "01:01", "0100007F:XYZ", strings.Repeat("Z", 8) + ":01"} {
		_, ok := parseAddress(text)
		assert.False(t, ok, text)
	}
}
