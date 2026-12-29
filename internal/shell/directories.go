package shell

import (
	"io/fs"
	"path"
	"slices"
	"strings"
)

// What is said here about directories decides the answers of cd, ls, touch,
// mkdir, "[ -w x ]" and every program that writes a file, so that they agree.

// directories exist on every Linux host.
var directories = setOf("/", "/bin", "/boot", "/dev", "/dev/shm", "/etc", "/home", "/lib", "/media", "/mnt", "/opt", "/proc",
	"/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/lib", "/usr/local", "/usr/local/bin", "/usr/sbin",
	"/usr/share", "/var", "/var/cache", "/var/lib", "/var/log", "/var/run", "/var/spool", "/var/tmp")

// optionalDirectories are at the top of some hosts only.
var optionalDirectories = setOf("/lib32", "/lib64", "/libx32", "/snap", "/lost+found")

// openDirectories exist on every Linux host, and everybody may write there.
var openDirectories = setOf("/tmp", "/var/tmp", "/dev/shm")

// mountWork is what the mount table costs, see budget.
const mountWork = 100

// systemPaths hold what comes with the system. The client did not put it there,
// so nobody here knows which files exist.
var systemPaths = []string{"/bin/", "/boot/", "/etc/", "/lib/", "/lib64/", "/proc/", "/sbin/", "/sys/", "/usr/", "/var/lib/", "/var/log/"}

func isSystemPath(full string) bool {
	return slices.ContainsFunc(systemPaths, func(prefix string) bool { return strings.HasPrefix(full+"/", prefix) })
}

// full returns the absolute path of name.
func (s *Session) full(name string) string {
	if strings.HasPrefix(name, "/") {
		return path.Clean(name)
	}
	return path.Join(s.directory, name)
}

// isDirectory reports whether a directory exists. sure is false when only the
// model can say so.
func (s *Session) isDirectory(full string) (exists, sure bool) {
	if f, found := s.lookup(full); found {
		return !f.gone && f.mode.IsDir(), true
	}
	if directories[full] || full == s.home || full == "/root" || !s.lost && full == s.directory {
		return true, true
	}
	parent := path.Dir(full)
	if s.work.spend(mountWork); s.level >= LevelHost {
		if slices.ContainsFunc(s.host.Mounts(), func(m [4]string) bool { return m[1] == full }) {
			return true, true
		}
		if parent == "/" {
			return false, !optionalDirectories[full]
		}
	}
	if above, found := s.lookup(parent); found {
		// The client made the directory above, or its content is known.
		return false, above.gone || above.whole || !above.mode.IsDir()
	}
	return false, false
}

// mayWrite reports whether the user may write to a directory that exists.
func (s *Session) mayWrite(directory string) bool {
	if s.user == "root" || openDirectories[directory] || directory == s.home || strings.HasPrefix(directory, s.home+"/") {
		return true
	}
	f, found := s.lookup(directory)
	return found && f.mode.IsDir()
}

// mayEnter reports whether the user may change to a directory that exists.
func (s *Session) mayEnter(directory string) bool { return s.user == "root" || directory != "/root" }

// refuses returns why the user cannot write to a file, or an empty reason. sure
// is false when only the model can say so.
func (s *Session) refuses(full string) (reason string, sure bool) {
	if f, found := s.lookup(full); found && !f.gone && !f.mode.IsDir() {
		if !s.may(f, 0o200) {
			return "Permission denied", true
		}
		return "", true
	}
	if exists, _ := s.isDirectory(full); exists {
		return "Is a directory", true
	}
	directory := path.Dir(full)
	exists, sure := s.isDirectory(directory)
	switch {
	case !sure:
		return "", false
	case !exists, strings.HasPrefix(directory+"/", "/proc/"):
		return "No such file or directory", true
	case !s.mayWrite(directory), strings.HasPrefix(directory+"/", "/sys/"):
		return "Permission denied", true
	}
	return "", true
}

// noexec reports whether no program can be started from the file system that
// full is on.
func (s *Session) noexec(full string) bool {
	s.work.spend(mountWork)
	longest, options := "", ""
	for _, m := range s.host.Mounts() {
		if m[1] == "/" || full == m[1] || strings.HasPrefix(full, m[1]+"/") {
			if len(m[1]) >= len(longest) {
				longest, options = m[1], m[3]
			}
		}
	}
	return slices.Contains(strings.Split(options, ","), "noexec")
}

// modeOf returns the mode that a file has after somebody wrote to it.
func (s *Session) modeOf(full string) fs.FileMode {
	if f, found := s.lookup(full); found && !f.gone {
		return f.mode
	}
	return 0o666 &^ s.mask
}

// mountTables are the names of the list of mounted file systems.
var mountTables = setOf("/proc/mounts", "/proc/self/mounts", "/etc/mtab")
