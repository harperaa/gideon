package FTP

import (
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testNow = time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

func TestNewFilesystem(t *testing.T) {
	fs, err := newFilesystem([]parser.FTPFile{
		{Path: "/a/b/old.txt", Content: "x", Modified: "2020-01-01"},
		{Path: "/a/new.txt", Content: "xy", Modified: "2021-01-01"},
		{Path: "/undated.txt"},
	}, nil, testNow)
	require.NoError(t, err)
	assert.True(t, fs.nodes["/a/b"].dir)
	assert.Equal(t, 2021, fs.nodes["/a"].modified.Year(), "implied directories are as new as their newest entry")
	assert.Equal(t, testNow.Add(-defaultFileAge), fs.nodes["/undated.txt"].modified)

	empty, err := newFilesystem(nil, nil, testNow)
	require.NoError(t, err)
	assert.True(t, empty.nodes["/"].dir)
}

// installLive returns the live variables of an installation.
func installLive(t *testing.T, install string) *persona.Live {
	t.Helper()
	p, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	p.Install = install
	return p.Live()
}

func TestNewFilesystem_PerInstallation(t *testing.T) {
	configured := []parser.FTPFile{
		{Path: "/dumps/a_{{.Clock.Nightly1.Date}}.gz", Size: 1000000, SizeMax: 90000000, Modified: "{{.Clock.Nightly1.End}}"},
		{Path: "/dumps/a_{{.Clock.Nightly.Date}}.gz", Size: 1000000, SizeMax: 90000000, Modified: "{{.Clock.Nightly.End}}"},
		{Path: "/undated.txt", Content: "at {{.Clock.Nightly.Date}}"},
	}
	build := func(install string, now time.Time) *filesystem {
		t.Helper()
		fs, err := newFilesystem(configured, installLive(t, install), now)
		require.NoError(t, err)
		return fs
	}
	first := build("a", testNow)
	dumps := first.children["/dumps"]
	require.Len(t, dumps, 2)
	for _, dump := range dumps {
		assert.GreaterOrEqual(t, dump.size, int64(1000000))
		assert.LessOrEqual(t, dump.size, int64(90000000))
		assert.True(t, dump.modified.Before(testNow))
		assert.Contains(t, dump.path, dump.modified.Format(time.DateOnly))
	}
	assert.InEpsilon(t, dumps[0].size, dumps[1].size, 0.02, "dumps of one database have almost the same size")
	undated := first.nodes["/undated.txt"]
	assert.Equal(t, "at "+dumps[1].modified.Format(time.DateOnly), undated.content)
	assert.True(t, undated.modified.Before(testNow.Add(-8*24*time.Hour)))
	assert.Contains(t, configured[0].Path, "{{", "the configuration is not modified")

	// A restart changes nothing, and the next days bring new dumps.
	again := build("a", testNow.Add(time.Second))
	for path, node := range first.nodes {
		require.Contains(t, again.nodes, path)
		assert.Equal(t, node.size, again.nodes[path].size, path)
		assert.Equal(t, node.modified, again.nodes[path].modified, path)
	}
	assert.NotContains(t, build("a", testNow.Add(72*time.Hour)).nodes, dumps[1].path)

	other := build("b", testNow)
	assert.NotEqual(t, dumps[0].size, other.children["/dumps"][0].size)
	assert.NotEqual(t, undated.modified, other.nodes["/undated.txt"].modified)
	read := func(n *node) string {
		data, err := io.ReadAll(io.LimitReader(newContentReader(n, 0), 256))
		require.NoError(t, err)
		return string(data)
	}
	assert.Equal(t, read(dumps[0]), read(again.children["/dumps"][0]))
	assert.NotEqual(t, read(dumps[0]), read(other.children["/dumps"][0]))
}

func TestNewFilesystem_Errors(t *testing.T) {
	for name, files := range map[string][]parser.FTPFile{
		"relative":          {{Path: "a"}},
		"trailing slash":    {{Path: "/a/"}},
		"dots":              {{Path: "/a/../b"}},
		"control character": {{Path: "/a\n"}},
		"duplicate":         {{Path: "/a"}, {Path: "/a"}},
		"root file":         {{Path: "/"}},
		"directory content": {{Path: "/a", Directory: true, Content: "x"}},
		"negative size":     {{Path: "/a", Size: -1}},
		"bad date":          {{Path: "/a", Modified: "x"}},
		"file as parent":    {{Path: "/a"}, {Path: "/a/b"}},
		"only sizeMax":      {{Path: "/a", SizeMax: 5}},
		"small sizeMax":     {{Path: "/a", Size: 6, SizeMax: 5}},
	} {
		_, err := newFilesystem(files, nil, testNow)
		assert.Error(t, err, name)
	}
}

func TestResolve(t *testing.T) {
	assert.Equal(t, "/", resolve("/", "../../.."))
	assert.Equal(t, "/etc/passwd", resolve("/a/b", "../../../../etc/passwd"))
	assert.Equal(t, "/a/c", resolve("/a", "c"))
	assert.Equal(t, "/c", resolve("/a", "/c/"))
	assert.Equal(t, "/a", resolve("/a", ""))
}

func TestViewIsBounded(t *testing.T) {
	fs, err := newFilesystem([]parser.FTPFile{{Path: "/a"}}, nil, testNow)
	require.NoError(t, err)
	v := newView(fs)
	for i := range maxViewChanges + 50 {
		v.put(&node{path: "/" + strconv.Itoa(i)})
	}
	assert.Len(t, v.changes, maxViewChanges)
	v.remove("/0")
	assert.Len(t, v.changes, maxViewChanges-1)
	assert.Nil(t, v.match("/plain"))
	assert.Len(t, v.match("/a*"), 1)
}

func TestContentReader(t *testing.T) {
	n := &node{path: "/a.zip", size: 3*fillerBlock + 10}
	all, err := io.ReadAll(newContentReader(n, 0))
	require.NoError(t, err)
	assert.Len(t, all, int(n.size))
	assert.Equal(t, "PK\x03\x04", string(all[:4]))
	tail, err := io.ReadAll(newContentReader(n, fillerBlock+7))
	require.NoError(t, err)
	assert.Equal(t, all[fillerBlock+7:], tail, "a restart continues the same content")

	text, err := io.ReadAll(newContentReader(&node{path: "/a.log", size: 7, content: "abc"}, 1))
	require.NoError(t, err)
	assert.Equal(t, "bcabca", string(text))
	none, err := io.ReadAll(newContentReader(n, n.size+5))
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestParseListing(t *testing.T) {
	entries := parseListing("total 8\r\n"+
		"drwxr-xr-x  2 root root 4096 Feb  3 10:00 logs\r\n"+
		"-rw-r--r--  1 root root 12 Dec 24 10:00 last year.txt\n"+
		"-rw-r--r--  1 root root 12 Zzz 24 10:00 odd-date\n"+
		"-rw-r--r--  1 root root 99999999999999999999 Dec 24 10:00 huge\n"+
		"-rw-r--r--  1 root root 1 Dec 24 10:00 ..\n"+
		"-rw-r--r--  1 root root 1 Dec 24 10:00 a/b\n"+
		"lrwxrwxrwx  1 root root 1 Dec 24 10:00 link -> /etc\n", "/x", testNow)
	require.Len(t, entries, 3)
	assert.Equal(t, "/x/logs", entries[0].path)
	assert.True(t, entries[0].dir)
	assert.Equal(t, time.Date(2026, 2, 3, 10, 0, 0, 0, time.UTC), entries[0].modified)
	assert.Equal(t, "last year.txt", entries[1].name())
	assert.Equal(t, 2025, entries[1].modified.Year())
	assert.True(t, entries[1].unreadable)
	assert.Equal(t, testNow.Add(-defaultFileAge), entries[2].modified)
}

func TestLongLine(t *testing.T) {
	recent := &node{path: "/a", size: 5, modified: testNow.Add(-time.Hour), unreadable: true}
	assert.Equal(t, "-rw-------    1 1000     1000                5 Apr 01 11:00 a", longLine(recent, "a", testNow))
}
