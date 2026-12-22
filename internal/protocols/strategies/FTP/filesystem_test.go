package FTP

import (
	"io"
	"strconv"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testNow = time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)

func TestNewFilesystem(t *testing.T) {
	fs, err := newFilesystem([]parser.FTPFile{
		{Path: "/a/b/old.txt", Content: "x", Modified: "2020-01-01"},
		{Path: "/a/new.txt", Content: "xy", Modified: "2021-01-01"},
		{Path: "/undated.txt"},
	}, testNow)
	require.NoError(t, err)
	assert.True(t, fs.nodes["/a/b"].dir)
	assert.Equal(t, 2021, fs.nodes["/a"].modified.Year(), "implied directories are as new as their newest entry")
	assert.Equal(t, testNow.Add(-defaultFileAge), fs.nodes["/undated.txt"].modified)

	empty, err := newFilesystem(nil, testNow)
	require.NoError(t, err)
	assert.True(t, empty.nodes["/"].dir)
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
	} {
		_, err := newFilesystem(files, testNow)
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
	fs, err := newFilesystem([]parser.FTPFile{{Path: "/a"}}, testNow)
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
