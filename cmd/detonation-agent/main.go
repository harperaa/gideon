//go:build linux

// Command detonation-agent is the entrypoint of a disposable detonation
// sandbox. It EXECUTES the file it is given. It provides no isolation and must
// never run outside such a sandbox.
//
// Build it as a static binary and put it in the sandbox image only:
//
//	CGO_ENABLED=0 go build -trimpath -o detonation-agent ./cmd/detonation-agent
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/harperaa/gideon/v3/internal/detonation/agent"
)

// Exit codes.
const (
	exitReported = 0
	exitFailed   = 1
	exitUsage    = 2
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stderr io.Writer) int {
	config, err := parseFlags(args, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return exitReported
	}
	if err != nil {
		fmt.Fprintln(stderr, "detonation-agent:", err)
		return exitUsage
	}
	if err := agent.Run(ctx, config); err != nil {
		fmt.Fprintln(stderr, "detonation-agent:", err)
		return exitFailed
	}
	return exitReported
}

func parseFlags(args []string, stderr io.Writer) (agent.Config, error) {
	flags := flag.NewFlagSet("detonation-agent", flag.ContinueOnError)
	flags.SetOutput(stderr)
	var config agent.Config
	flags.StringVar(&config.Input, "input", "/input/sample", "Sample to EXECUTE; only read")
	flags.StringVar(&config.Output, "output", "/output", "Directory for the report and the collected files")
	flags.StringVar(&config.Scratch, "scratch", "/tmp", "Directory for a private, executable copy of the sample")
	seconds := flags.Int("timeout", 90, "Seconds to observe the sample")
	watch := flags.String("watch", strings.Join(agent.DefaultWatch, ","), "Directories to look for changed files in, separated by commas")
	// As the first process of a sandbox, everything that appears belongs to the
	// sample.
	flags.BoolVar(&config.AllProcesses, "all-processes", os.Getpid() == 1, "Count every new process as part of the sample")
	sandboxed := flags.Bool("sandboxed", false, "Required: confirms that this is a disposable sandbox")
	if err := flags.Parse(args); err != nil {
		return config, err
	}
	switch {
	case flags.NArg() > 0:
		return config, errors.New("unexpected argument")
	case !*sandboxed:
		return config, errors.New("refusing to execute the sample: pass --sandboxed inside a disposable sandbox, and nowhere else")
	case *seconds < 1:
		return config, errors.New("--timeout must be greater than zero")
	}
	config.Timeout = time.Duration(*seconds) * time.Second
	for dir := range strings.SplitSeq(*watch, ",") {
		if dir != "" {
			config.Watch = append(config.Watch, dir)
		}
	}
	return config, nil
}
