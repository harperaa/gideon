//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package detonation

import (
	"os"
	"os/exec"
	"syscall"
)

// setProcessGroup starts cmd in a process group of its own.
func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func signalGroup(leader int, signal syscall.Signal) error {
	return syscall.Kill(-leader, signal)
}

// lockFile takes an exclusive lock that ends with the process.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
