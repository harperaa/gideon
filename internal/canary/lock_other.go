//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package canary

import (
	"errors"
	"os"
)

// lockFile fails, so canaries do not start.
func lockFile(*os.File) error {
	return errors.New("canaries are not supported on this system")
}
