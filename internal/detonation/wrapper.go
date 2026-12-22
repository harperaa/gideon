package detonation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/harperaa/gideon/v3/internal/safefile"
	"github.com/google/uuid"
)

const (
	// wrapperKillGrace is how long a wrapper may take to destroy its sandbox
	// after SIGTERM, before its process group gets SIGKILL.
	wrapperKillGrace = 10 * time.Second
	maxWrapperLog    = 4 << 10
)

// wrapperEnv is the whole environment of the wrapper. Nothing is inherited, so
// no token, key or gateway address of Gideon can reach it.
var wrapperEnv = []string{
	"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"LANG=C",
}

// WrapperRunner runs a program installed by the operator, which creates the
// sandbox, runs the agent in it and destroys it:
//
//	<wrapper> <job ID> <sample path> <output directory> <timeout seconds>
type WrapperRunner struct {
	path      string
	killGrace time.Duration
}

// NewWrapperRunner refuses a wrapper that somebody else could have replaced.
func NewWrapperRunner(path string) (*WrapperRunner, error) {
	if err := safefile.CheckExecutable(path); err != nil {
		return nil, fmt.Errorf("detonation wrapper %w", err)
	}
	return &WrapperRunner{path: path, killGrace: wrapperKillGrace}, nil
}

// Name implements Runner.
func (w *WrapperRunner) Name() string { return RunnerWrapper }

// Run implements Runner.
func (w *WrapperRunner) Run(ctx context.Context, job Job) (Result, error) {
	args, err := wrapperArgs(job)
	if err != nil {
		return Result{}, err
	}
	// It can have changed since the start.
	if err := safefile.CheckExecutable(w.path); err != nil {
		return Result{}, fmt.Errorf("wrapper %w", err)
	}

	output := &tailBuffer{limit: maxWrapperLog}
	cmd := exec.CommandContext(ctx, w.path, args...)
	cmd.Env = wrapperEnv
	cmd.Dir = "/"
	cmd.Stdout, cmd.Stderr = output, output
	setProcessGroup(cmd)
	cmd.Cancel = func() error {
		err := signalGroup(cmd.Process.Pid, syscall.SIGTERM)
		if err != nil {
			return os.ErrProcessDone
		}
		return nil
	}
	cmd.WaitDelay = w.killGrace

	if err := cmd.Start(); err != nil {
		return Result{}, errors.New("wrapper could not be started")
	}
	err = cmd.Wait()
	// Whatever the wrapper left running in its group ends here.
	_ = signalGroup(cmd.Process.Pid, syscall.SIGKILL)

	result := Result{OutputDir: job.OutputDir, Log: output.String()}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return result, nil
	case ctx.Err() != nil:
		return result, errors.New("wrapper was stopped")
	case errors.As(err, &exit) && exit.Exited():
		return result, fmt.Errorf("wrapper exited with code %d", exit.ExitCode())
	case errors.As(err, &exit):
		return result, errors.New("wrapper was ended by a signal")
	case errors.Is(err, exec.ErrWaitDelay):
		return result, errors.New("wrapper left processes behind")
	default:
		return result, errors.New("wrapper failed")
	}
}

// wrapperArgs builds the fixed argument list. The checks can only fail through
// a bug, and exist so that such a bug never reaches the command line.
func wrapperArgs(job Job) ([]string, error) {
	seconds := int(job.Timeout / time.Second)
	if _, err := uuid.Parse(job.ID); err != nil || seconds < 1 || !safefile.IsSHA256(job.SHA256) ||
		!filepath.IsAbs(job.SamplePath) || !filepath.IsAbs(job.OutputDir) {
		return nil, errors.New("invalid job")
	}
	return []string{job.ID, job.SamplePath, job.OutputDir, strconv.Itoa(seconds)}, nil
}

// tailBuffer keeps the last limit bytes written to it.
type tailBuffer struct {
	limit int
	data  []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p[max(0, len(p)-b.limit):]...)
	if extra := len(b.data) - b.limit; extra > 0 {
		b.data = append(b.data[:0], b.data[extra:]...)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	return string(b.data)
}
