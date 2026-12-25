//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package identity

import "os"

// locksSupported is false, so Reseed refuses: it could not tell whether gideon
// runs.
const locksSupported = false

func flock(*os.File, bool) error { return nil }
