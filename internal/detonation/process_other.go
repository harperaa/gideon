//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package detonation

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

var errUnsupported = errors.New("detonation is not supported on this system")

func setProcessGroup(*exec.Cmd) {}

func signalGroup(int, syscall.Signal) error { return errUnsupported }

// lockFile fails, so the controller does not start.
func lockFile(*os.File) error { return errUnsupported }
