//go:build linux

// Package agent runs one sample and records what it does. It is the entrypoint
// of a disposable sandbox and must never run anywhere else.
//
// The agent provides no isolation, and the sample runs with the same rights as
// the agent. The sample can therefore stop the agent or forge its report, which
// is why the controller outside treats the output as hostile.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/safefile"
)

const (
	sampleName     = "sample"
	maxSampleBytes = 64 << 20
	headBytes      = 512

	defaultPoll = 50 * time.Millisecond
	// startAttempts covers the short time in which a file that was just written
	// cannot be executed.
	startAttempts = 5
	killAttempts  = 50
	killInterval  = 20 * time.Millisecond
)

// DefaultWatch lists the directories in which file changes are looked for.
var DefaultWatch = []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/etc", "/usr/local", "/opt"}

// Config configures a run.
type Config struct {
	// Input is the sample. It is only read.
	Input string
	// Output gets the report and the collected files. Everything else in it is
	// removed.
	Output string
	// Scratch is where a private directory for the sample is made. It must allow
	// execution.
	Scratch string
	Timeout time.Duration
	Watch   []string
	// AllProcesses counts every process that appears during the run as part of
	// the sample. That is right in a sandbox where nothing else runs, and finds
	// processes that detached themselves.
	AllProcesses bool

	poll     time.Duration
	procRoot string
}

func (c Config) validate() error {
	for name, path := range map[string]string{"input": c.Input, "output": c.Output, "scratch": c.Scratch} {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("%s must be an absolute path", name)
		}
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be greater than zero")
	}
	return nil
}

// Run executes the sample and writes the report. An error means that there is
// no report.
func Run(ctx context.Context, config Config) error {
	if err := config.validate(); err != nil {
		return err
	}
	if config.poll <= 0 {
		config.poll = defaultPoll
	}
	if config.procRoot == "" {
		config.procRoot = "/proc"
	}
	config.Output = filepath.Clean(config.Output)
	output, err := os.OpenRoot(config.Output)
	if err != nil {
		return errors.New("opening the output directory failed")
	}
	defer output.Close()
	work, err := os.MkdirTemp(config.Scratch, "run-")
	if err != nil {
		return errors.New("creating the scratch directory failed")
	}
	defer os.RemoveAll(work)

	sample := filepath.Join(work, sampleName)
	hash, head, err := copySample(config.Input, sample)
	if err != nil {
		return err
	}
	report := &agentreport.Report{
		SchemaVersion: agentreport.SchemaVersion,
		SHA256:        hash,
		Execution:     agentreport.ExecutionFailed,
	}
	if os.Geteuid() == 0 {
		addError(report, "the agent runs as root: use an unprivileged user")
	}

	watch := append([]string{work}, config.Watch...)
	before := takeSnapshot(watch, config.Output)
	execute(ctx, config, work, sample, head, report)

	// The sample is gone now, so that nothing changes the output any more.
	if err := clearOutput(output); err != nil {
		return err
	}
	if report.Execution == agentreport.ExecutionStarted {
		collect(output, before, takeSnapshot(watch, config.Output), report)
	}
	return writeReport(output, report)
}

// copySample makes a private, executable copy and returns its hash and first
// bytes.
func copySample(input, target string) (string, []byte, error) {
	root, err := os.OpenRoot(filepath.Dir(input))
	if err != nil {
		return "", nil, errors.New("opening the sample failed")
	}
	defer root.Close()
	source, info, err := safefile.OpenRegular(root, filepath.Base(input))
	if err != nil {
		return "", nil, errors.New("opening the sample failed")
	}
	defer source.Close()
	if info.Size() > maxSampleBytes {
		return "", nil, errors.New("the sample is too large")
	}
	copied, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o500)
	if err != nil {
		return "", nil, errors.New("copying the sample failed")
	}
	sum := sha256.New()
	head := &headWriter{}
	_, err = io.Copy(io.MultiWriter(copied, sum, head), io.LimitReader(source, maxSampleBytes))
	if err := errors.Join(err, copied.Close()); err != nil {
		return "", nil, errors.New("copying the sample failed")
	}
	return hex.EncodeToString(sum.Sum(nil)), head.data, nil
}

type headWriter struct {
	data []byte
}

func (h *headWriter) Write(p []byte) (int, error) {
	h.data = append(h.data, p[:min(len(p), headBytes-len(h.data))]...)
	return len(p), nil
}

// execute runs the sample until all its processes ended or the time is up, and
// then kills what is left.
func execute(ctx context.Context, config Config, work, sample string, head []byte, report *agentreport.Report) {
	args, method := commandFor(sample, head)
	report.Method = method
	if len(args) == 0 {
		report.Execution = agentreport.ExecutionUnsupported
		return
	}
	tracker := newTracker(config.procRoot, config.AllProcesses)
	started := time.Now()
	cmd, err := startSample(args, work)
	if err != nil {
		addError(report, "the system did not start the sample: "+errnoText(err))
		return
	}
	report.Execution = agentreport.ExecutionStarted
	tracker.begin(cmd.Process.Pid, strings.Join(args, " "))

	ended := make(chan struct{})
	go func() {
		// The state is read from cmd afterwards.
		_ = cmd.Wait()
		close(ended)
	}()
	deadline := time.NewTimer(config.Timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(config.poll)
	defer ticker.Stop()

	// waiting is ended until the sample itself has ended.
	waiting := (<-chan struct{})(ended)
	for {
		alive := tracker.poll()
		if waiting == nil && alive == 0 {
			break
		}
		select {
		case <-waiting:
			waiting = nil
			recordExit(cmd.ProcessState, report)
			continue
		case <-deadline.C:
			report.TimedOut = true
		case <-ctx.Done():
			report.TimedOut = true
		case <-ticker.C:
			continue
		}
		break
	}
	report.DurationMs = time.Since(started).Milliseconds()

	for range killAttempts {
		// The group exists as long as one of its processes does.
		_ = syscall.Kill(-tracker.root, syscall.SIGKILL)
		if tracker.kill() == 0 {
			break
		}
		time.Sleep(killInterval)
	}
	tracker.fill(report)
}

func startSample(args []string, work string) (*exec.Cmd, error) {
	for attempt := 1; ; attempt++ {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = work
		cmd.Env = []string{
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"HOME=" + work, "TMPDIR=" + work, "USER=user", "LANG=C",
		}
		// Input and output are /dev/null.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		err := cmd.Start()
		if err == nil || !errors.Is(err, syscall.ETXTBSY) || attempt == startAttempts {
			return cmd, err
		}
		time.Sleep(time.Duration(attempt) * 10 * time.Millisecond)
	}
}

func recordExit(state *os.ProcessState, report *agentreport.Report) {
	if state == nil {
		return
	}
	status, ok := state.Sys().(syscall.WaitStatus)
	switch {
	case !ok:
	case status.Exited():
		code := status.ExitStatus()
		report.ExitCode = &code
	case status.Signaled():
		report.Signal = int(status.Signal())
	}
}

func errnoText(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return "unknown error"
}

func addError(report *agentreport.Report, message string) {
	if len(report.Errors) < agentreport.MaxErrors {
		report.Errors = append(report.Errors, agentreport.Clean(message, agentreport.MaxErrorBytes))
	}
}

// clearOutput removes what the sample may have put in the output directory.
func clearOutput(output *os.Root) error {
	entries, err := fs.ReadDir(output.FS(), ".")
	if err != nil {
		return errors.New("reading the output directory failed")
	}
	for _, entry := range entries {
		if err := output.RemoveAll(entry.Name()); err != nil {
			return errors.New("clearing the output directory failed")
		}
	}
	return nil
}

func writeReport(output *os.Root, report *agentreport.Report) error {
	if err := report.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(report)
	if err != nil || len(data) > agentreport.MaxReportBytes {
		return errors.New("encoding the report failed")
	}
	// Readable for others, because the output may be read under another user ID.
	if err := safefile.WriteAtomic(output, agentreport.FileName, data, 0o644); err != nil {
		return errors.New("writing the report failed")
	}
	return nil
}
