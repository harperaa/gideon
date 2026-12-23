package infra

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/internal/safefile"
)

// errRollback marks a failure after which replaced files could not be put back.
var errRollback = errors.New("restoring the previous files")

// Write puts files into dir, creating dir when needed: all of them, or none.
// Without force it changes nothing when any of them exists. With force it
// replaces regular files and symbolic links themselves, never the target of a
// link. No file is ever written outside dir.
func Write(dir string, files []File, force bool) (err error) {
	if strings.TrimSpace(dir) == "" {
		return errors.New("output directory is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating output directory: %w", err)
	}
	// os.Root confines every operation below to dir.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("opening output directory: %w", err)
	}
	defer root.Close()
	if err := checkExisting(root, dir, files, force); err != nil {
		return err
	}

	// The stage is in dir, so that a rename never crosses a file system.
	stage := safefile.TempPrefix + rand.Text()
	if err := root.Mkdir(stage, 0o700); err != nil {
		return fmt.Errorf("creating a temporary directory: %w", err)
	}
	defer func() {
		if errors.Is(err, errRollback) {
			err = fmt.Errorf("%w (the previous files are in %s)", err, path.Join(dir, stage))
			return
		}
		err = errors.Join(err, root.RemoveAll(stage))
	}()
	for i, file := range files {
		if err := writeNew(root, staged(stage, i), file.Data); err != nil {
			return fmt.Errorf("writing %s: %w", file.Name, err)
		}
	}
	return commit(root, stage, files, force)
}

func staged(stage string, i int) string { return path.Join(stage, "new-"+strconv.Itoa(i)) }

// commit moves the staged files to their place, and undoes everything when one
// of them fails.
func commit(root *os.Root, stage string, files []File, force bool) (err error) {
	var undo []func() error
	defer func() {
		if err == nil {
			return
		}
		for _, step := range slices.Backward(undo) {
			if undoErr := step(); undoErr != nil {
				err = errors.Join(err, fmt.Errorf("%w: %w", errRollback, undoErr))
			}
		}
	}()
	for i, file := range files {
		if parent := path.Dir(file.Name); parent != "." {
			switch mkErr := root.Mkdir(parent, 0o755); {
			case mkErr == nil:
				undo = append(undo, func() error { return root.Remove(parent) })
			case !errors.Is(mkErr, fs.ErrExist):
				return fmt.Errorf("creating %s: %w", parent, mkErr)
			}
		}
		if force {
			previous := path.Join(stage, "old-"+strconv.Itoa(i))
			switch moveErr := root.Rename(file.Name, previous); {
			case moveErr == nil:
				undo = append(undo, func() error { return root.Rename(previous, file.Name) })
			case !errors.Is(moveErr, fs.ErrNotExist):
				return fmt.Errorf("replacing %s: %w", file.Name, moveErr)
			}
		}
		if err := place(root, staged(stage, i), file.Name); err != nil {
			return fmt.Errorf("writing %s: %w", file.Name, err)
		}
		undo = append(undo, func() error { return root.Remove(file.Name) })
	}
	return nil
}

// place gives a staged file its final name. A link, unlike a rename, fails when
// a file with that name has appeared since the check.
func place(root *os.Root, from, to string) error {
	err := root.Link(from, to)
	if err == nil || errors.Is(err, fs.ErrExist) {
		return err
	}
	// Not every file system has hard links.
	if _, statErr := root.Lstat(to); !errors.Is(statErr, fs.ErrNotExist) {
		return errors.Join(err, statErr)
	}
	return root.Rename(from, to)
}

// writeNew creates name exclusively.
func writeNew(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// Check reports the error that Write would return because of files that exist
// in dir. It changes nothing.
func Check(dir string, files []File, force bool) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("output directory is empty")
	}
	root, err := os.OpenRoot(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening output directory: %w", err)
	}
	defer root.Close()
	return checkExisting(root, dir, files, force)
}

// checkExisting refuses names that exist. Anything other than a regular file or
// a symbolic link is an error, with or without force.
func checkExisting(root *os.Root, dir string, files []File, force bool) error {
	var existing []string
	for _, file := range files {
		// os.Root would refuse them too, but only once their parents exist.
		if !fs.ValidPath(file.Name) {
			return fmt.Errorf("%q is not a path inside the output directory", file.Name)
		}
		info, err := root.Lstat(file.Name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("checking %s: %w", file.Name, err)
		}
		if mode := info.Mode(); !mode.IsRegular() && mode&fs.ModeSymlink == 0 {
			return fmt.Errorf("%s exists and is not a regular file", file.Name)
		}
		existing = append(existing, file.Name)
	}
	if len(existing) > 0 && !force {
		return fmt.Errorf("refusing to overwrite existing file(s) in %s: %s (use --force to replace them)", dir, strings.Join(existing, ", "))
	}
	return nil
}

// Others returns the service files and bait templates in dir that are not in
// files. Gideon would load them as well, for example after a module was removed
// from the spec.
func Others(dir string, files []File) []string {
	known := map[string]bool{}
	for _, file := range files {
		known[file.Name] = true
	}
	var others []string
	for folder, suffix := range map[string]string{ServicesDir: ".yaml", BaitDir: ".tmpl"} {
		entries, err := os.ReadDir(path.Join(dir, folder))
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if name := folder + "/" + entry.Name(); !entry.IsDir() && strings.HasSuffix(name, suffix) && !known[name] {
				others = append(others, name)
			}
		}
	}
	slices.Sort(others)
	return others
}
