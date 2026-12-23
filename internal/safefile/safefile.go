// Package safefile holds the file checks shared by the code that reads files
// written by something it does not trust. It depends only on the standard
// library, so that the small sandbox agent can use it too.
package safefile

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var (
	// ErrNotRegular is returned for links, directories, devices, pipes and
	// sockets.
	ErrNotRegular = errors.New("not a regular file")
	// ErrTooLarge is returned instead of a shortened content.
	ErrTooLarge = errors.New("file is too large")
)

// IsSHA256 reports whether name is a lowercase hex SHA-256.
func IsSHA256(name string) bool {
	if len(name) != 64 {
		return false
	}
	for _, c := range []byte(name) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// OpenRegular opens name in root for reading when it is a regular file. The
// file is checked before and after it is opened, so that a link or pipe put in
// its place in between is refused too, and opening never waits for a writer.
func OpenRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, ErrNotRegular
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	after, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		file.Close()
		return nil, nil, ErrNotRegular
	}
	return file, after, nil
}

// ReadRegular returns the content of a regular file of at most maxBytes.
func ReadRegular(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	file, info, err := OpenRegular(root, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info.Size() > maxBytes {
		return nil, ErrTooLarge
	}
	// The file may still grow.
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

// TempPrefix starts the name of files that WriteAtomic has not finished.
const TempPrefix = ".tmp-"

// WriteAtomic writes a file under a temporary name in the same directory and
// renames it. An existing file or link with that name is replaced, not followed.
func WriteAtomic(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	temp := filepath.Join(filepath.Dir(name), TempPrefix+rand.Text())
	file, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err == nil {
		err = root.Rename(temp, name)
	}
	if err != nil {
		return errors.Join(err, root.Remove(temp))
	}
	return nil
}

// CheckPrivateDir refuses anything but a real directory that only its owner can
// access.
func CheckPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s must be a directory, not a link or file", dir)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o: remove group and other access (0700)", dir, mode)
	}
	return nil
}

// CheckExecutable refuses a program that somebody other than its owner could
// have replaced: it must be an absolute path of a regular executable file that
// group and others cannot write, in directories that not everybody can write.
func CheckExecutable(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("must be an absolute path")
	}
	if filepath.Clean(path) != path {
		return errors.New("must be a clean path, without . or .. elements")
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("does not exist")
		}
		return errors.New("cannot be checked")
	}
	if !info.Mode().IsRegular() {
		return errors.New("must be a regular file, not a link or directory")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("has mode %04o: remove write access of group and others", info.Mode().Perm())
	}
	if info.Mode().Perm()&0o111 == 0 {
		return errors.New("is not executable")
	}
	// A link in the path is followed here, to the directory that is used.
	resolved, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return errors.New("cannot be checked")
	}
	for dir := resolved; ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil {
			return errors.New("cannot be checked")
		}
		if info.Mode().Perm()&0o002 != 0 && info.Mode()&fs.ModeSticky == 0 {
			return fmt.Errorf("is in %s, which everybody can write", dir)
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// Overlap reports whether one of two directories contains the other, also
// through links. Neither has to exist.
func Overlap(a, b string) (bool, error) {
	first, err := resolve(a)
	if err != nil {
		return false, err
	}
	second, err := resolve(b)
	if err != nil {
		return false, err
	}
	return contains(first, second) || contains(second, first), nil
}

// Inside reports whether path is dir or in it, also through links. Neither has
// to exist.
func Inside(dir, path string) (bool, error) {
	parent, err := resolve(dir)
	if err != nil {
		return false, err
	}
	child, err := resolve(path)
	if err != nil {
		return false, err
	}
	return contains(parent, child), nil
}

// resolve makes path absolute and follows the links in the part of it that
// exists.
func resolve(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	missing := ""
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			return filepath.Join(resolved, missing), nil
		}
		parent := filepath.Dir(path)
		if !errors.Is(err, fs.ErrNotExist) || parent == path {
			return "", err
		}
		missing = filepath.Join(filepath.Base(path), missing)
		path = parent
	}
}

func contains(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
