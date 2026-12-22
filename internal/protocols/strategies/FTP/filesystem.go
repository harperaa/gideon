package FTP

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
)

const (
	// defaultFileAge is how long ago entries without a date were modified.
	defaultFileAge = 45 * 24 * time.Hour
	// recentFileAge is the age up to which listings show the time of day.
	recentFileAge = 180 * 24 * time.Hour
	// maxViewChanges bounds what one session can add to or hide from its view
	// of the tree. Later changes still look successful to the client.
	maxViewChanges = 256
	// maxListedEntries bounds the entries taken from one generated listing.
	maxListedEntries = 100
	// maxListedSize bounds the size a generated listing can claim for a file.
	maxListedSize = 1 << 40

	directorySize = 4096
)

// node is one entry of the fake tree. Nodes are never modified once they are
// reachable from a filesystem or view.
type node struct {
	path     string
	dir      bool
	size     int64
	modified time.Time
	content  string
	// unreadable marks entries whose content does not exist: uploads, which are
	// never served back, and files that appear only in a generated listing.
	unreadable bool
	// bait is the rendered template that content comes from, or nil.
	bait *bait.File
}

func (n *node) name() string { return path.Base(n.path) }

// current returns the node with the newest content of its template, which
// changes when a canary is minted or revoked. It returns nil for a nil node.
func (n *node) current() *node {
	if n == nil || n.bait.Current() == n.bait {
		return n
	}
	fresh := *n
	fresh.bait = n.bait.Current()
	fresh.content = fresh.bait.Content
	fresh.size = int64(len(fresh.content))
	return &fresh
}

// filesystem is the static tree of a service. It only exists in memory: no path
// in it refers to a file on the host.
type filesystem struct {
	nodes    map[string]*node
	children map[string][]*node
}

func newFilesystem(files []parser.FTPFile, now time.Time) (*filesystem, error) {
	fallback := now.Add(-defaultFileAge).UTC().Truncate(time.Minute)
	fs := &filesystem{nodes: make(map[string]*node), children: make(map[string][]*node)}
	implied := map[string]*node{}

	for i, file := range files {
		if !strings.HasPrefix(file.Path, "/") || path.Clean(file.Path) != file.Path {
			return nil, fmt.Errorf("ftp.files[%d]: path %q must be absolute, without \".\", \"..\" or a trailing slash", i, file.Path)
		}
		if printable(file.Path) != file.Path {
			return nil, fmt.Errorf("ftp.files[%d]: path %q contains control characters", i, file.Path)
		}
		if _, exists := fs.nodes[file.Path]; exists {
			return nil, fmt.Errorf("ftp.files[%d]: path %q is declared more than once", i, file.Path)
		}
		if file.Path == "/" && !file.Directory {
			return nil, fmt.Errorf("ftp.files[%d]: \"/\" must be a directory", i)
		}
		if file.Directory && (file.Content != "" || file.Size != 0) {
			return nil, fmt.Errorf("ftp.files[%d]: directory %q cannot have content or a size", i, file.Path)
		}
		if file.Size < 0 {
			return nil, fmt.Errorf("ftp.files[%d]: size must not be negative", i)
		}
		modified, err := file.ModTime()
		if err != nil {
			return nil, fmt.Errorf("ftp.files[%d]: %w", i, err)
		}
		if modified.IsZero() {
			modified = fallback
		}
		n := &node{path: file.Path, dir: file.Directory, modified: modified, content: file.Content}
		switch {
		case n.dir:
			n.size = directorySize
		case file.Bait != "":
			if file.BaitFile == nil {
				return nil, fmt.Errorf("ftp.files[%d]: bait template %q was not rendered", i, file.Bait)
			}
			n.bait, n.content = file.BaitFile, file.BaitFile.Content
			n.size = int64(len(n.content))
		default:
			n.size = max(file.Size, int64(len(file.Content)))
		}
		fs.nodes[file.Path] = n
	}

	// Add the parents that were not declared, dated like their newest entry.
	for _, file := range files {
		n := fs.nodes[file.Path]
		for parent := n.path; parent != "/"; {
			parent = path.Dir(parent)
			existing, declared := fs.nodes[parent]
			switch {
			case !declared:
				existing = &node{path: parent, dir: true, size: directorySize, modified: n.modified}
				fs.nodes[parent] = existing
				implied[parent] = existing
			case !existing.dir:
				return nil, fmt.Errorf("ftp.files: %q is a file, but %q is inside it", parent, n.path)
			case implied[parent] != nil && existing.modified.Before(n.modified):
				existing.modified = n.modified
			}
		}
	}
	if fs.nodes["/"] == nil {
		fs.nodes["/"] = &node{path: "/", dir: true, size: directorySize, modified: fallback}
	}

	for _, n := range fs.nodes {
		if n.path != "/" {
			parent := path.Dir(n.path)
			fs.children[parent] = append(fs.children[parent], n)
		}
	}
	for _, entries := range fs.children {
		sortNodes(entries)
	}
	return fs, nil
}

func sortNodes(nodes []*node) {
	slices.SortFunc(nodes, func(a, b *node) int { return strings.Compare(a.path, b.path) })
}

// view is what one session sees: the static tree plus the changes the client
// believes it made. Nothing in it outlives the session or reaches the disk.
type view struct {
	base *filesystem
	// changes maps a path to its new node, or to nil when it was removed.
	changes map[string]*node
}

func newView(base *filesystem) *view {
	return &view{base: base, changes: make(map[string]*node)}
}

func (v *view) lookup(name string) *node {
	if n, changed := v.changes[name]; changed {
		return n.current()
	}
	return v.base.nodes[name].current()
}

func (v *view) isDir(name string) bool {
	n := v.lookup(name)
	return n != nil && n.dir
}

func (v *view) list(dir string) []*node {
	var entries []*node
	for _, n := range v.base.children[dir] {
		if _, changed := v.changes[n.path]; !changed {
			entries = append(entries, n.current())
		}
	}
	for name, n := range v.changes {
		if n != nil && name != "/" && path.Dir(name) == dir {
			entries = append(entries, n.current())
		}
	}
	sortNodes(entries)
	return entries
}

func (v *view) set(name string, n *node) {
	if _, changed := v.changes[name]; !changed && len(v.changes) >= maxViewChanges {
		return
	}
	v.changes[name] = n
}

func (v *view) put(n *node) { v.set(n.path, n) }

func (v *view) remove(name string) {
	if v.base.nodes[name] == nil {
		delete(v.changes, name)
		return
	}
	v.set(name, nil)
}

// match returns the entries that a path with wildcards in its last element
// refers to.
func (v *view) match(pattern string) []*node {
	dir, last := path.Split(pattern)
	if !strings.ContainsAny(last, "*?[") {
		return nil
	}
	var found []*node
	for _, n := range v.list(path.Clean(dir)) {
		if ok, err := path.Match(last, n.name()); err == nil && ok {
			found = append(found, n)
		}
	}
	return found
}

// resolve turns a client path into an absolute path of the fake tree. It cannot
// leave the root, and the result is never used on the host's file system.
func resolve(cwd, name string) string {
	if !strings.HasPrefix(name, "/") {
		name = cwd + "/" + name
	}
	return path.Clean("/" + name)
}

// longLine formats an entry the way "ls -l" does.
func longLine(n *node, name string, now time.Time) string {
	mode, links := "-rw-r--r--", 1
	if n.dir {
		mode, links = "drwxr-xr-x", 2
	} else if n.unreadable {
		mode = "-rw-------"
	}
	layout := "Jan 02  2006"
	if age := now.Sub(n.modified); age >= 0 && age < recentFileAge {
		layout = "Jan 02 15:04"
	}
	return fmt.Sprintf("%s %4d %-8d %-8d %12d %s %s", mode, links, 1000, 1000, n.size, n.modified.Format(layout), name)
}

// factLine formats an entry for MLSD and MLST.
func factLine(n *node, name string) string {
	modified := n.modified.Format("20060102150405")
	if n.dir {
		return fmt.Sprintf("type=dir;modify=%s; %s", modified, name)
	}
	return fmt.Sprintf("type=file;size=%d;modify=%s; %s", n.size, modified, name)
}

// listingLine matches one line of "ls -l" output.
var listingLine = regexp.MustCompile(`^([d-])[rwxsStT-]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+(\d+)\s+([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{4}|\d{1,2}:\d{2})\s+(\S.*)$`)

// parseListing reads the entries of a generated "ls -l" listing. Everything
// that is not a valid entry is ignored, so text around the listing, such as a
// refusal from a model, never reaches the client.
func parseListing(listing, dir string, now time.Time) []*node {
	var entries []*node
	for line := range strings.Lines(listing) {
		if len(entries) == maxListedEntries {
			break
		}
		fields := listingLine.FindStringSubmatch(strings.TrimSpace(line))
		if fields == nil {
			continue
		}
		name := fields[6]
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size > maxListedSize || name == "." || name == ".." ||
			len(name) > 255 || strings.Contains(name, "/") || printable(name) != name {
			continue
		}
		n := &node{
			path:       path.Join(dir, name),
			dir:        fields[1] == "d",
			size:       size,
			modified:   parseListingTime(fields[3], fields[4], fields[5], now),
			unreadable: fields[1] != "d",
		}
		if n.dir {
			n.size = directorySize
		}
		entries = append(entries, n)
	}
	return entries
}

func parseListingTime(month, day, yearOrTime string, now time.Time) time.Time {
	if !strings.Contains(yearOrTime, ":") {
		if modified, err := time.Parse("Jan 2 2006", month+" "+day+" "+yearOrTime); err == nil {
			return modified
		}
	} else if modified, err := time.Parse("Jan 2 15:04 2006", fmt.Sprintf("%s %s %s %d", month, day, yearOrTime, now.UTC().Year())); err == nil {
		if modified.After(now) {
			modified = modified.AddDate(-1, 0, 0)
		}
		return modified
	}
	return now.Add(-defaultFileAge).UTC().Truncate(time.Minute)
}

// magicBytes starts the generated content of common binary formats, so that a
// downloaded file is recognized as what its name says.
var magicBytes = map[string]string{
	".gz":  "\x1f\x8b\x08\x00",
	".tgz": "\x1f\x8b\x08\x00",
	".zip": "PK\x03\x04\x14\x00",
	".bz2": "BZh91AY&SY",
	".xz":  "\xfd7zXZ\x00",
	".7z":  "7z\xbc\xaf\x27\x1c",
	".rar": "Rar!\x1a\x07\x00",
	".pdf": "%PDF-1.4\n",
	".jpg": "\xff\xd8\xff\xe0",
	".png": "\x89PNG\r\n\x1a\n",
}

const fillerBlock = 4096

// contentReader produces the bytes of a file from offset on. Bytes beyond the
// configured content are generated from the path, so that they are the same on
// every download and need no memory: text content repeats, and a file without
// content is pseudo-random after the magic bytes of its format.
type contentReader struct {
	node   *node
	offset int64
	block  [fillerBlock]byte
	loaded int64
}

func newContentReader(n *node, offset int64) *contentReader {
	return &contentReader{node: n, offset: offset, loaded: -1}
}

func (r *contentReader) Read(p []byte) (int, error) {
	remaining := r.node.size - r.offset
	if remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > remaining {
		p = p[:remaining]
	}
	var n int
	if content := r.node.content; content != "" {
		n = copy(p, content[r.offset%int64(len(content)):])
	} else {
		if index := r.offset / fillerBlock; index != r.loaded {
			r.load(index)
		}
		n = copy(p, r.block[r.offset%fillerBlock:])
	}
	r.offset += int64(n)
	return n, nil
}

func (r *contentReader) load(index int64) {
	seed := sha256.Sum256(binary.BigEndian.AppendUint64([]byte(r.node.path), uint64(index)))
	// Never fails, by the documentation of ChaCha8.
	_, _ = rand.NewChaCha8(seed).Read(r.block[:])
	if index == 0 {
		copy(r.block[:], magicBytes[strings.ToLower(path.Ext(r.node.path))])
	}
	r.loaded = index
}
