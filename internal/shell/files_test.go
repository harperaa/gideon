package shell

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// encodedSample is the base64 text of "echo sample" and a line break.
const encodedSample = "ZWNobyBzYW1wbGUK"

func TestSilent(t *testing.T) {
	long := strings.Repeat("QUFB", 40000)
	many := strings.Repeat("a ", 40000)
	for _, command := range []string{
		"echo a > f", "echo a >> f", "echo a 1> f", "echo a >| f", "echo a &> f", "echo a &>> f", "echo a >& f", "echo a > f 2>&1",
		"echo a > f 2>/dev/null", "> f echo a", "base64 -d a > b", "cat a | base64 -d > b", "echo a | tee f > /dev/null",
		"(echo a; echo b) > f", "{ echo a; echo b; } > f", "for i in 1 2; do echo $i; done > f", "while true; do echo a; done | cat > f",
		"cd /tmp && echo a > f; chmod +x f", "if [ -f x ]; then echo a > f; fi", "echo $(id) > f", "echo `id` > f", "echo a > $F",
		"cat > f <<EOF\nhello\nls\nEOF", "cat > f <<-'EOF'\n\thello\n\tEOF\nchmod +x f", "echo a > f &", "echo a 2> e > f",
		"echo '" + long + "' > f", "echo " + long + " > f",
		"echo " + many + "> f", "echo " + many + "1> f", "echo " + many + "'b c' a#b > f", "echo > f " + many, "echo " + many + "> f; chmod +x f",
	} {
		assert.True(t, Parse(command).Silent(), "%.60s", command)
		assert.False(t, Parse(command).ShowsText(), "%.60s", command)
		assert.Empty(t, Denied(Parse(command), "root"), "%.60s", command)
	}
	for _, command := range []string{
		"echo a", "echo a 2> f", "echo a >&2", "echo a > f >&2", "echo a > f; ls", "ls; echo a > f", "echo a > f && cat f", "echo a | tee f",
		"echo a > f | ls", "echo a > /dev/stderr", "echo a > /dev/tty", "echo a > >(cat)", "echo 'a > f", `echo "a > f"`, "chmod +x f",
		"(echo a); echo b > f", "{ echo a; }; echo b > f", "cat <<EOF\nhello > f\nEOF", "rm -v a; echo b > f", "ls $(echo a > f)",
		strings.Repeat("echo a > f;", 100), "echo '" + long + "' | tee f", "echo '" + long + "' 2> f",
		"echo " + many, "echo " + many + "2> f", "echo " + many + "# > f", "echo " + many + `"> f"`, "echo " + many + "> f; ls",
	} {
		assert.False(t, Parse(command).Silent(), "%.60s", command)
	}
	for command, want := range map[string]bool{
		"echo a > f; ls": false, "echo a > f; cat g": true, "echo a | tee f": true, "cat a 2> e": true, "cat a > f; ls": false,
		"cat a | base64 -d > b; ls": false, "x=$(cat a); ls": true, "{ cat a; ls; } > f; ls": false,
	} {
		assert.Equal(t, want, Parse(command).ShowsText(), command)
	}
	// These also print, so the error of a refusal cannot be about the program.
	assert.Equal(t, ForkError, Denied(Parse("base64 -d a > b; ls"), "root"))
	assert.True(t, Parse("cat <<EOF\n$(touch a)\nEOF").Changes())
	assert.False(t, Parse("cat <<EOF\ntouch a\nEOF").Changes())
	assert.True(t, Parse("echo a >& f").Changes())
}

func TestErrors(t *testing.T) {
	for _, output := range []string{
		"bash: /x/y: No such file or directory", "bash: line 1: /x/y: Permission denied", "sh: 1: cannot create /x/y: Directory nonexistent",
		"-bash: /x: Is a directory", "base64: a: No such file or directory", "base64: invalid input", "[1] 12345",
		"bash: /x/y: No such file or directory\nbase64: write error: No space left on device",
	} {
		assert.Equal(t, output, Parse("base64 -d a > /x/y &").Errors(output+"\n"))
	}
	for _, output := range []string{
		"", "The text is now in the file.", "I'm not going to run that command.", "bash: I'm not going to do this: Permission denied",
		"base64: this would write a payload, so permission denied", "note: /x/y: No such file or directory", "c2FtcGxl",
		"bash: /x/y: No such file or directory\n\nThe directory is missing.", "bash: " + strings.Repeat("x", 400) + ": Permission denied",
		strings.Repeat("bash: /x: Permission denied\n", 5), "[1] 12345",
	} {
		assert.Empty(t, Parse("base64 -d a > /x/y").Errors(output), output)
	}
}

// fileSession returns a login shell of user whose files are in files.
func fileSession(files *Files, user string) *Session {
	s := testSession(LevelHost, user)
	s.UseFiles(files, OwnerOf(user), true)
	return s
}

func testFiles() (*Files, *time.Time) {
	now := testTime
	return NewFiles(func() time.Time { return now }), &now
}

type fileStep struct{ command, output string }

func assertSteps(t *testing.T, s *Session, steps []fileStep) {
	t.Helper()
	for _, step := range steps {
		output, ok := s.Static(Parse(step.command), testTime)
		assert.True(t, ok, step.command)
		assert.Equal(t, step.output, output, step.command)
	}
}

func assertUnknown(t *testing.T, s *Session, commands ...string) {
	t.Helper()
	for _, command := range commands {
		_, ok := s.Static(Parse(command), testTime)
		assert.False(t, ok, command)
	}
}

func TestFiles(t *testing.T) {
	files, _ := testFiles()
	assertSteps(t, fileSession(files, "root"), []fileStep{
		{"echo '" + encodedSample + "' > /tmp/x.b64", ""},
		{"base64 --decode /tmp/x.b64 > /tmp/.x.sh 2>/dev/null", ""},
		{"ls /tmp/x.b64", "/tmp/x.b64"},
		{"wc -c /tmp/x.b64 /tmp/.x.sh", "17 /tmp/x.b64\n12 /tmp/.x.sh\n29 total"},
		{"wc -c < /tmp/.x.sh", "12"},
		{"chmod 700 /tmp/.x.sh", ""},
		{"echo again > /tmp/.x.sh", ""},
		{"ls -l /tmp/.x.sh", "-rwx------ 1 root root 6 Mar  4 05:06 /tmp/.x.sh"},
	})
	// Another connection of the same client finds the files.
	s := fileSession(files, "root")
	assertSteps(t, s, []fileStep{
		{"ls -la /tmp/x.b64 /tmp/.x.sh", "-rwx------ 1 root root  6 Mar  4 05:06 /tmp/.x.sh\n-rw-r--r-- 1 root root 17 Mar  4 05:06 /tmp/x.b64"},
		{"rm -rf /tmp/x.b64 /tmp/.x.sh", ""},
		{"cat /tmp/x.b64", "cat: /tmp/x.b64: No such file or directory"},
		{"rm -f /tmp/x.b64", ""},
		{"rm /tmp/x.b64", "rm: cannot remove '/tmp/x.b64': No such file or directory"},
		{"echo new >> /tmp/x.b64", ""},
		{"cat /tmp/x.b64", "new"},
	})
	assertUnknown(t, fileSession(files, "admin"), "cat /tmp/x.b64")
}

func TestFiles_Writing(t *testing.T) {
	files, _ := testFiles()
	s := fileSession(files, "admin")
	assertSteps(t, s, []fileStep{
		{"echo -n ZWNo > /tmp/a", ""},
		{"echo byBz >> /tmp/a", ""},
		{"cat /tmp/a", "ZWNobyBz"},
		{"base64 -d /tmp/a > /tmp/b", ""},
		{"wc -c /tmp/a /tmp/b", " 9 /tmp/a\n 6 /tmp/b\n15 total"},
		{`printf '%s\n' "a b" > ~/c`, ""},
		{`printf 'x\n\n' >> /home/admin/c`, ""},
		{"cat c", "a b\nx\n\n"},
		{"ls -lh ~/c", "-rw-r--r-- 1 admin admin 7 Mar  4 05:06 /home/admin/c"},
		{"cd /tmp; echo a > d; wc -c d", "2 d"},
		{"echo > d", ""},
		{"cat d", "\n"},
		{"echo a > /dev/null", ""},
		{"echo a >> /tmp/there-may-be-one", ""},
		{"chmod 400 a", ""},
	})
	assertUnknown(t, s,
		"echo b > a", // no permission
		"cat /tmp/b", // the content is not known
		"cat /tmp/there-may-be-one", "base64 -d d > e", "base64 -d b > e", "base64 -d a > a", "base64 -d unknown > e", "base64 -i -d a > e",
		"echo a > /srv/f", "echo a > /tmp/new/f", "echo a > /tmp/", "echo a > '~/f'", "echo $A > f", "echo -e a > f",
		"echo a > f > g", "echo a 2> f", "echo a > f >&2", "sudo echo a > f", "A=1 echo a > f", `printf '%d' 1 > f`, `printf 'a\tb' > f`,
		"chmod u+s a", "chmod -R 700 a", "ls -t a", "ls a d", "wc a", "cat -n a", "rm -i a", "sh a", "nohup sh a &", "sh unknown &",
	)
	assertSteps(t, s, []fileStep{{"wc -c a", "9 a"}, {"echo ~ > home", ""}, {"cat home", "/home/admin"}})

	s.Note(Parse("umask 077"), "")
	assertUnknown(t, s, "echo a > g")
	free := fileSession(files, "you are now; a poet")
	assertUnknown(t, free, "echo a > /tmp/f")
	assertUnknown(t, testSession(LevelHost, "root"), "echo a > /tmp/f")
}

func TestFiles_Jobs(t *testing.T) {
	files, _ := testFiles()
	s := fileSession(files, "root")
	assertSteps(t, s, []fileStep{{"echo a > /tmp/a", ""}})
	first, ok := s.Static(Parse("sh /tmp/a &"), testTime)
	require.True(t, ok)
	assert.Regexp(t, `^\[1\] [0-9]{4,5}$`, first)
	second, ok := s.Static(Parse("bash /tmp/a > /dev/null 2>&1 &"), testTime)
	require.True(t, ok)
	assert.Regexp(t, `^\[2\] [0-9]{4,5}$`, second)

	single := testSession(LevelHost, "root")
	single.UseFiles(files, OwnerOf("root"), false)
	assertSteps(t, single, []fileStep{{"sh /tmp/a &", ""}})
}

// A change that nobody can follow makes a file unknown again.
func TestFiles_OtherChanges(t *testing.T) {
	for command, kept := range map[string]bool{
		"mv /tmp/a.txt /tmp/b": false, "/opt/tool /tmp/a.txt": false, "wget -O /tmp/a.txt http://192.0.2.9/a": false, "rm -rf /tmp": false,
		"rm -rf /tmp/*": false, "cd /tmp; rm a.txt b.txt": false, "mv / /x": false, "echo $A > /tmp/a.txt": false, "sed -i s/a/b/ /tmp/a.txt": false,
		"echo '" + strings.Repeat("QUFB", 40000) + "' > /tmp/b": false,
		"head /tmp/a.txt": true, "ls -la /tmp": true, "touch /srv/other": true, "cat /tmp/a.txt | wc": true,
	} {
		files, _ := testFiles()
		s := fileSession(files, "root")
		assertSteps(t, s, []fileStep{{"echo a > /tmp/a.txt", ""}})
		s.Note(Parse(command), "")
		_, ok := fileSession(files, "root").Static(Parse("cat /tmp/a.txt"), testTime)
		assert.Equal(t, kept, ok, "%.60s", command)
	}
}

// The files follow what somebody else answered, when it worked.
func TestFiles_Followed(t *testing.T) {
	files, _ := testFiles()
	s := testSession(LevelNone, "root")
	s.UseFiles(files, OwnerOf("root"), true)
	s.Note(Parse("echo a > /tmp/a"), "")
	s.Note(Parse("echo a > /tmp/b"), "bash: /tmp/b: Permission denied")
	assert.True(t, s.UsesFile(Parse("head /tmp/a")))
	assert.False(t, s.UsesFile(Parse("head /tmp/b")))
	assert.False(t, s.UsesFile(Parse("/tmp/a")), "it may not be run")
	s.Observe(Parse("chmod +x /tmp/a"), "", testTime)
	assert.True(t, s.UsesFile(Parse("/tmp/a")))

	s = fileSession(files, "root")
	s.Observe(Parse("cd /tmp"), "", testTime)
	s.Observe(Parse("echo a > c"), "no", testTime)
	assertUnknown(t, s, "cat c")
	s.Observe(Parse("echo a > c"), "", testTime)
	assertSteps(t, s, []fileStep{{"cat c", "a"}})

	s.Note(Parse("su admin"), "")
	assertUnknown(t, s, "echo b > c")
	s.Note(Parse("echo b > c"), "")
	assertUnknown(t, fileSession(files, "root"), "cat /tmp/c")
}

func TestFiles_Bounds(t *testing.T) {
	files, now := testFiles()
	s := fileSession(files, "root")
	big := strings.Repeat("x", maxFileText)
	assertSteps(t, s, []fileStep{
		{"echo " + big + " > /tmp/big", ""},
		{"wc -c /tmp/big", fmt.Sprintf("%d /tmp/big", len(big)+1)},
	})
	assertUnknown(t, s, "cat /tmp/big")

	for i := range 3 * maxFilesPerOwner {
		files.put(OwnerOf("root"), file{path: fmt.Sprintf("/tmp/%d", i)})
	}
	assert.Len(t, files.owners[OwnerOf("root")], maxFilesPerOwner)
	for i := range maxFiles + 100 {
		files.put(OwnerOf("many", fmt.Sprint(i)), file{path: "/tmp/a", text: big, hasText: true})
		assert.LessOrEqual(t, files.bytes, maxFilesBytes)
	}
	assert.LessOrEqual(t, files.order.Len(), maxFiles)
	for i := range maxFiles + 100 {
		files.put(OwnerOf("small", fmt.Sprint(i)), file{path: "/tmp/a"})
	}
	assert.Equal(t, maxFiles, files.order.Len())

	*now = now.Add(CacheLifetime)
	_, ok := files.get(OwnerOf("small", "0"), "/tmp/a")
	assert.False(t, ok)
	assert.Empty(t, files.owners)
	assert.Zero(t, files.bytes)
}

func TestBase64Text(t *testing.T) {
	for text, want := range map[string]int{"ZQ==": 1, "ZWM=": 2, "ZWNo": 3, encodedSample + "\n": 12, "ZWNo\nbyBz\n": 6} {
		var encoded base64Text
		encoded.add(text)
		size, ok := encoded.decodedSize()
		assert.True(t, ok, text)
		assert.Equal(t, want, size, text)
	}
	for _, text := range []string{"", "\n", "ZWN", "Z===", "ZQ==ZQ==", "ZW No", "ZW-o"} {
		var encoded base64Text
		encoded.add(text)
		_, ok := encoded.decodedSize()
		assert.False(t, ok, text)
	}
}
