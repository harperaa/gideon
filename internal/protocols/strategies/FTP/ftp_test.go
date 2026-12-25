package FTP

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/persona"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSessionEvents(t *testing.T) {
	_, address, tr := start(t, testConfig(), nil)
	c := connect(t, address)
	c.cmd(530, "PWD")
	c.cmd(331, "USER admin")
	c.cmd(530, "PASS wrong")
	c.cmd(331, "USER admin")
	c.cmd(230, "PASS secret")
	c.cmd(257, "PWD")
	c.cmd(221, "QUIT")
	c.expectClosed()

	end := tr.find(t, func(e tracer.Event) bool { return e.Status == tracer.End.String() })
	events := tr.all()
	assert.Equal(t, "New FTP Session", events[0].Msg)
	assert.Equal(t, tracer.Start.String(), events[0].Status)
	assert.Equal(t, "admin", end.User)
	var passwords []string
	for _, event := range events {
		assert.Equal(t, "FTP", event.Protocol)
		assert.Equal(t, events[0].ID, event.ID)
		assert.Equal(t, "127.0.0.1", event.SourceIp)
		assert.Equal(t, "test ftp", event.Description)
		assert.NotContains(t, event.Command+event.CommandOutput, "secret")
		if event.Msg == "New FTP Login Attempt" {
			assert.Equal(t, tracer.Stateless.String(), event.Status)
			assert.Equal(t, "admin", event.User)
			passwords = append(passwords, event.Password)
		}
	}
	assert.Equal(t, []string{"wrong", "secret"}, passwords)
	assert.Equal(t, "221 Goodbye.", tr.command(t, "QUIT").CommandOutput)
}

func TestLogin(t *testing.T) {
	conf := testConfig()
	conf.FTP.UserRegex = "^admin$"
	conf.FTP.MaxLoginAttempts = 2
	_, address, _ := start(t, conf, nil)

	c := connect(t, address)
	c.cmd(503, "PASS secret")
	c.cmd(331, "USER other")
	c.cmd(530, "PASS secret")
	c.expectClosed()

	c = connect(t, address)
	c.cmd(331, "USER anonymous")
	c.cmd(230, "PASS guest@example.com")
	c.cmd(230, "PASS again")

	conf.FTP.Anonymous = false
	conf.PasswordRegex = ".*"
	_, address, _ = start(t, conf, nil)
	c = connect(t, address)
	c.cmd(331, "USER ftp")
	c.cmd(530, "PASS x")
}

func TestLogin_WithoutPasswordRegexOnlyAnonymous(t *testing.T) {
	conf := testConfig()
	conf.PasswordRegex = ""
	_, address, _ := start(t, conf, nil)
	c := connect(t, address)
	c.cmd(331, "USER admin")
	c.cmd(530, "PASS ")
}

func TestSimpleCommands(t *testing.T) {
	_, address, _ := start(t, testConfig(), nil)
	c := connect(t, address)
	assert.Contains(t, c.cmd(211, "FEAT"), "\r\n EPSV\r\n")
	c.cmd(214, "HELP")
	c.cmd(215, "SYST")
	c.cmd(502, "AUTH TLS")
	c.cmd(200, "OPTS UTF8 ON")
	c.cmd(200, "OPTS MLST type;")
	c.cmd(501, "OPTS X")
	c.cmd(200, "noop")
	c.cmd(500, "GET / HTTP/1.1")
	c.cmd(530, "LIST")
	c.cmd(331, "USER admin")
	c.cmd(230, "PASS secret")

	for _, step := range []struct {
		code int
		line string
	}{
		{200, "TYPE I"}, {200, "TYPE A"}, {500, "TYPE Z"},
		{200, "MODE S"}, {504, "MODE B"}, {200, "STRU F"}, {504, "STRU R"},
		{202, "ALLO 100"}, {211, "STAT"}, {225, "\xff\xf4\xff\xf2ABOR"},
		{502, "ACCT x"}, {502, "SMNT x"}, {502, "REIN"},
		{200, "SITE CHMOD 777 a"}, {200, "SITE UMASK 022"}, {214, "SITE HELP"}, {500, "SITE EXEC id"},
		{213, "SIZE readme.txt"}, {550, "SIZE backups"}, {550, "SIZE none"},
		{213, "MDTM readme.txt"}, {550, "MDTM none"},
		{250, "MLST readme.txt"}, {550, "MLST none"},
		{250, "CWD backups"}, {250, "CDUP"}, {250, "XCUP"}, {550, "CWD none"}, {550, "CWD readme.txt"}, {550, "CWD"},
		{501, "REST x"}, {350, "REST 5"},
		{425, "LIST"}, {425, "NLST"}, {425, "MLSD"}, {425, "RETR readme.txt"}, {425, "STOR a"},
		{501, "MLSD readme.txt"}, {550, "RETR none"}, {553, "STOR backups"},
	} {
		c.cmd(step.code, step.line)
	}
	c.cmd(250, "CWD ../../../../backups")
	assert.Contains(t, c.cmd(257, "PWD"), `"/backups"`)
}

func TestFakeChanges(t *testing.T) {
	_, address, _ := start(t, testConfig(), nil)
	c := login(t, address)
	c.cmd(257, "MKD /empty/new")
	c.cmd(550, "MKD /empty/new")
	c.cmd(550, "MKD /none/new")
	c.cmd(550, "RMD /empty")
	c.cmd(250, "CWD /empty/new")
	c.cmd(250, "RMD /empty/new")
	c.cmd(250, "RMD /empty")
	c.cmd(550, "RMD /empty")
	c.cmd(550, "RMD /")

	c.cmd(250, "DELE /readme.txt")
	c.cmd(550, "DELE /readme.txt")
	c.cmd(550, "DELE /backups")

	c.cmd(503, "RNTO x")
	c.cmd(550, "RNFR none")
	c.cmd(350, "RNFR /www/index.html")
	c.cmd(350, "RNFR /www/index.html")
	c.cmd(250, "RNTO /www/old.html")
	c.cmd(550, "SIZE /www/index.html")
	c.cmd(213, "SIZE /www/old.html")
	c.cmd(350, "RNFR /www/old.html")
	c.cmd(200, "NOOP")
	c.cmd(503, "RNTO /x")
	c.cmd(350, "RNFR /www/old.html")
	c.cmd(550, "RNTO /none/x")

	// Another session still sees the original tree.
	other := login(t, address)
	other.cmd(213, "SIZE /readme.txt")
	other.cmd(213, "SIZE /www/index.html")
}

func TestListings(t *testing.T) {
	_, address, tr := start(t, testConfig(), nil)
	c := login(t, address)
	listing := c.download(226, "LIST -la")
	lines := strings.Split(strings.TrimSpace(listing), "\r\n")
	require.Len(t, lines, 6)
	assert.Regexp(t, `^drwxr-xr-x\s+2 1000\s+1000\s+4096 .* \.$`, lines[0])
	assert.Regexp(t, `^drwxr-xr-x .*Mar 14  2020 backups$`, lines[2])
	assert.Regexp(t, `^-rw-r--r-- .*\s17 Jan 02  2020 readme\.txt$`, lines[4])

	assert.Equal(t, "backups\r\nempty\r\nreadme.txt\r\nwww\r\n", c.download(226, "NLST"))
	assert.Equal(t, "/www/index.html\r\n", c.download(226, "NLST /www"))
	assert.Equal(t, "readme.txt\r\n", c.download(226, "NLST *.txt"))
	assert.Contains(t, c.download(226, "LIST readme.txt"), "readme.txt")
	assert.Empty(t, c.download(226, "LIST none"))
	assert.Equal(t, "type=file;size=10000;modify=20200314021000; db.sql.gz\r\n", c.download(226, "MLSD /backups"))
	assert.Contains(t, tr.command(t, "MLSD").CommandOutput, "226 Directory send OK.")
}

func TestExtendedPassive(t *testing.T) {
	_, address, _ := start(t, testConfig(), nil)
	c := login(t, address)
	c.cmd(200, "EPSV ALL")
	c.cmd(522, "EPSV 2")
	c.cmd(522, "EPSV 9")
	reply := c.cmd(229, "EPSV")
	port := regexp.MustCompile(`\(\|\|\|(\d+)\|\)`).FindStringSubmatch(reply)
	require.NotNil(t, port)
	conn, err := net.Dial("tcp", "127.0.0.1:"+port[1])
	require.NoError(t, err)
	defer conn.Close()
	c.cmd(150, "RETR readme.txt")
	content, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.Equal(t, "synthetic readme\n", string(content))
	c.expect(226)
}

func TestPassiveAddressAndRange(t *testing.T) {
	conf := testConfig()
	conf.FTP.PassiveAddress = "192.0.2.10"
	conf.FTP.PassivePorts = "42100-42199"
	_, address, _ := start(t, conf, nil)
	c := login(t, address)
	advertised := netip.MustParseAddrPort(c.passive())
	assert.Equal(t, "192.0.2.10", advertised.Addr().String())
	assert.GreaterOrEqual(t, advertised.Port(), uint16(42100))
	assert.LessOrEqual(t, advertised.Port(), uint16(42199))
}

func TestDownload(t *testing.T) {
	conf := testConfig()
	conf.FTP.MaxDownloadBytes = 4096
	_, address, tr := start(t, conf, nil)
	c := login(t, address)
	assert.Equal(t, "synthetic readme\n", c.download(226, "RETR readme.txt"))
	event := tr.command(t, "RETR")
	assert.Equal(t, map[string]string{"ftp_path": "/readme.txt", "ftp_bytes": "17"}, event.Metadata)

	c.cmd(350, "REST 10")
	assert.Equal(t, "readme\n", c.download(226, "RETR readme.txt"))
	assert.Equal(t, "synthetic readme\n", c.download(226, "RETR readme.txt"), "REST applies once")

	content := c.download(426, "RETR backups/db.sql.gz")
	assert.Len(t, content, 4096, "downloads stop at the limit")
	assert.True(t, strings.HasPrefix(content, "\x1f\x8b"))
}

func TestUpload(t *testing.T) {
	capture := &fakeCapturer{limit: 16}
	_, address, tr := start(t, testConfig(), capture)
	c := login(t, address)
	c.upload(226, "STOR ../../shell.php", "<?php echo 1;")
	c.upload(226, "APPE /empty/big.bin", strings.Repeat("x", 100000))
	assert.Contains(t, c.upload(226, "STOU", "unique"), "FILE: ftp.0001")

	samples := capture.all()
	require.Len(t, samples, 3)
	first := samples[0]
	assert.Equal(t, artifacts.SourceFTPUpload, first.Source)
	assert.Equal(t, "../../shell.php", first.Name)
	assert.Equal(t, "<?php echo 1;", string(first.Data))
	assert.False(t, first.Truncated)
	assert.Equal(t, "FTP", first.Protocol)
	assert.Equal(t, "127.0.0.1", first.SourceIP)
	assert.Len(t, samples[1].Data, 16)
	assert.True(t, samples[1].Truncated)

	event := tr.command(t, "STOR")
	assert.Equal(t, first.SessionID, event.ID)
	assert.Equal(t, map[string]string{
		"ftp_path": "/shell.php", "ftp_upload_name": "../../shell.php", "ftp_bytes": "13", "ftp_upload_captured": "true",
	}, event.Metadata)
	assert.Equal(t, "100000", tr.command(t, "APPE").Metadata["ftp_bytes"])

	// The upload is listed, but never served back.
	assert.Contains(t, c.cmd(213, "SIZE shell.php"), "13")
	c.passive()
	c.cmd(550, "RETR shell.php")
	capture.mu.Lock()
	defer capture.mu.Unlock()
	assert.Equal(t, 3, capture.released)
}

func TestUpload_CaptureDisabled(t *testing.T) {
	strategy := &FTPStrategy{}
	strategy.SetArtifactCapture(nil)
	_, address, tr := start(t, testConfig(), strategy.capture)
	login(t, address).upload(226, "STOR a.bin", "payload")
	event := tr.command(t, "STOR")
	assert.Equal(t, "false", event.Metadata["ftp_upload_captured"])
	assert.Equal(t, "7", event.Metadata["ftp_bytes"])
	assert.Equal(t, "a.bin", event.Metadata["ftp_upload_name"])
}

func TestUpload_QuarantineHoldsNoClientNames(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "quarantine")
	tr := &recordingTracer{}
	capture, err := artifacts.New(artifacts.Config{
		Directory: dir, MinBodyBytes: 8, MaxArtifactBytes: 1000, MaxTotalBytes: 1 << 20,
		RateLimitRequests: 100, RateLimitWindowSeconds: 60, QueueSize: 16,
	}, tr)
	require.NoError(t, err)
	_, address, _ := start(t, testConfig(), capture)
	login(t, address).upload(226, "STOR ../evil.sh", "#!/bin/sh\n")
	capture.Close(testTimeout)

	event := tr.find(t, func(e tracer.Event) bool { return e.Artifact != nil })
	assert.Equal(t, "ftp_upload", event.Artifact.Source)
	assert.Equal(t, "FTP", event.Protocol)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, entry := range entries {
		assert.True(t, strings.HasPrefix(entry.Name(), event.Artifact.SHA256), entry.Name())
	}
	assert.NoFileExists(t, filepath.Join(filepath.Dir(dir), "evil.sh"))
}

func TestUpload_EndsAtHardLimit(t *testing.T) {
	previous := maxUploadBytes
	maxUploadBytes = 1000
	t.Cleanup(func() { maxUploadBytes = previous })
	strategy, address, _ := start(t, testConfig(), &fakeCapturer{limit: 10})
	login(t, address).upload(552, "STOR a", strings.Repeat("x", 1000))
	// End the sessions before the limit is restored.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, strategy.StopAll(ctx))
}

func TestActiveModeIsRefused(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer target.Close()
	port := target.Addr().(*net.TCPAddr).Port

	_, address, tr := start(t, testConfig(), nil)
	c := connect(t, address)
	portCommand := fmt.Sprintf("PORT 127,0,0,1,%d,%d", port>>8, port&0xff)
	c.cmd(530, portCommand)
	assert.Equal(t, target.Addr().String(), tr.command(t, "PORT").Metadata["ftp_requested_address"])
	c.cmd(331, "USER admin")
	c.cmd(230, "PASS secret")
	c.cmd(500, portCommand)
	c.cmd(425, "LIST")
	c.cmd(500, "EPRT |2|2001:db8::1|4444|")
	c.cmd(425, "RETR readme.txt")
	assert.Equal(t, "[2001:db8::1]:4444", tr.command(t, "EPRT").Metadata["ftp_requested_address"])

	require.NoError(t, target.(*net.TCPListener).SetDeadline(time.Now().Add(200*time.Millisecond)))
	_, err = target.Accept()
	assert.ErrorIs(t, err, os.ErrDeadlineExceeded, "nothing may connect to the requested address")
}

// The package must have no way to open a connection.
func TestPackageNeverDials(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.NotRegexp(t, `\bDial|net/http|os\.(Create|OpenFile|WriteFile|Mkdir)`, string(source), file)
	}
}

func TestRequestedAddress(t *testing.T) {
	assert.Equal(t, "192.0.2.5:4444", requestedAddress("PORT", "192,0,2,5,17,92"))
	assert.Equal(t, "192.0.2.5:80", requestedAddress("EPRT", "|1|192.0.2.5|80|"))
	for _, arg := range []string{"", "1,2,3", "1,2,3,4,5,999", "a,b,c,d,e,f"} {
		assert.Empty(t, requestedAddress("PORT", arg), arg)
	}
	for _, arg := range []string{"", "|1|", "|1|example.com|80|", "|1|192.0.2.5|99999|", "|2|fe80::1%eth0|80|"} {
		assert.Empty(t, requestedAddress("EPRT", arg), arg)
	}
}

func TestDataConnectionFromAnotherAddressIsRefused(t *testing.T) {
	srv, err := newServer(testConfig(), nil)
	require.NoError(t, err)
	srv.dataTimeout = 300 * time.Millisecond
	local := netip.MustParseAddr("127.0.0.1")
	data, err := srv.openData(context.Background(), local, netip.MustParseAddr("192.0.2.1"))
	require.NoError(t, err)
	defer data.close()
	conn, err := net.Dial("tcp", netip.AddrPortFrom(local, uint16(data.port)).String())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(testTimeout)))
	_, err = conn.Read(make([]byte, 1))
	assert.Error(t, err)
	assert.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	assert.Nil(t, data.wait())
}

func TestDataConnectionLimits(t *testing.T) {
	conf := testConfig()
	conf.FTP.MaxDataConnections = 1
	conf.FTP.MaxTransfersPerSession = 3
	strategy, address, _ := start(t, conf, nil)
	first, second := login(t, address), login(t, address)
	old := first.passive()
	first.passive() // replaces the first one
	_, err := net.DialTimeout("tcp", old, time.Second)
	assert.Error(t, err, "a session has one data connection at a time")
	second.cmd(425, "PASV")

	assert.NotEmpty(t, first.download(226, "LIST"))
	first.cmd(425, "PASV")
	assert.Empty(t, strategy.servers[conf.Address].dataSlots, "the slot is free again")
	assert.NotEmpty(t, second.download(226, "LIST"))
}

func TestDataConnectionTimeout(t *testing.T) {
	conf := testConfig()
	conf.FTP.DataTimeoutSeconds = 1
	_, address, _ := start(t, conf, nil)
	c := login(t, address)
	c.passive()
	c.cmd(425, "LIST")
}

func TestPassiveRangeExhausted(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer busy.Close()
	conf := testConfig()
	conf.FTP.PassivePorts = strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)
	strategy, address, _ := start(t, conf, nil)
	login(t, address).cmd(425, "PASV")
	assert.Empty(t, strategy.servers[conf.Address].dataSlots)
}

func TestSessionLimits(t *testing.T) {
	conf := testConfig()
	conf.FTP.MaxSessionsPerIP = 1
	strategy, address, _ := start(t, conf, nil)
	first := connect(t, address)
	refused := dial(t, address)
	refused.expect(421)
	refused.expectClosed()
	first.cmd(221, "QUIT")
	first.expectClosed()
	srv := strategy.servers[conf.Address]
	require.Eventually(t, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		return srv.active == 0 && len(srv.perIP) == 0
	}, testTimeout, 5*time.Millisecond)
	connect(t, address)

	conf.FTP.MaxSessionsPerIP = 5
	conf.FTP.MaxSessions = 1
	_, address, _ = start(t, conf, nil)
	connect(t, address)
	dial(t, address).expect(421)
}

func TestCommandLimits(t *testing.T) {
	conf := testConfig()
	conf.FTP.MaxCommandsPerSession = 2
	conf.FTP.MaxCommandLength = 32
	_, address, tr := start(t, conf, nil)
	c := connect(t, address)
	c.cmd(200, "NOOP")
	c.cmd(200, "NOOP")
	c.expect(421)
	c.expectClosed()

	c = connect(t, address)
	_, err := io.WriteString(c.conn, "PASS "+strings.Repeat("A", 27))
	require.NoError(t, err)
	c.expect(500)
	c.expectClosed()
	assert.Equal(t, strings.Repeat("A", 27), tr.command(t, "PASS").Password)
}

func TestTimeouts(t *testing.T) {
	conf := testConfig()
	conf.FTP.IdleTimeoutSeconds = 1
	_, address, _ := start(t, conf, nil)
	c := connect(t, address)
	c.expect(421)
	c.expectClosed()

	conf = testConfig()
	conf.DeadlineTimeoutSeconds = 1
	_, address, _ = start(t, conf, nil)
	c = connect(t, address)
	started := time.Now()
	c.expect(421)
	assert.Less(t, time.Since(started), 5*time.Second)
}

func TestBinaryCommandKeepsRawBytes(t *testing.T) {
	_, address, tr := start(t, testConfig(), nil)
	c := connect(t, address)
	c.cmd(500, "X\x80\x01")
	assert.Equal(t, `X\x80\x01`, tr.command(t, "X").CommandRaw)
}

func TestRulesClassifyEvents(t *testing.T) {
	conf := testConfig()
	compileRules(&conf,
		parser.Command{RegexStr: "^RETR /readme", Handler: "from the rule", Severity: "high", Stage: parser.StageDownload},
		parser.Command{RegexStr: "^LIST /www$", Handler: "-rw-r--r-- 1 0 0 5 Jan 02 2021 extra.txt", Name: "www"},
		parser.Command{RegexStr: "^LIST /empty$", Plugin: "no-such-plugin"},
	)
	_, address, tr := start(t, conf, nil)
	c := login(t, address)
	assert.Equal(t, "from the rule", c.download(226, "RETR readme.txt"))
	event := tr.command(t, "RETR")
	assert.Equal(t, "configured_regex", event.Handler)
	assert.Equal(t, "high", event.Severity)
	assert.Equal(t, parser.StageDownload, event.Stage)
	assert.Contains(t, event.CommandOutput, "from the rule")

	listing := c.download(226, "LIST www")
	assert.Contains(t, listing, "extra.txt")
	assert.Contains(t, listing, "index.html")
	assert.Equal(t, "www", tr.command(t, "LIST").Handler)
	assert.Empty(t, c.download(226, "LIST empty"))
}

// scriptedPlugin answers with fixed outputs, or with an error.
type scriptedPlugin struct {
	name    string
	outputs map[string]string
}

func (p *scriptedPlugin) Metadata() plugin.Metadata { return plugin.Metadata{Name: p.name} }

func (p *scriptedPlugin) Execute(_ context.Context, request plugin.CommandRequest) (string, error) {
	if output, ok := p.outputs[request.Command]; ok {
		return output, nil
	}
	return "System busy, please try again later", errors.New("rate limited")
}

func TestPluginContentAndFallback(t *testing.T) {
	plugin.Register(&scriptedPlugin{name: "ftp-test-plugin", outputs: map[string]string{
		"LIST /": "Sure, here it is:\n" +
			"drwxr-xr-x 2 1000 1000 4096 Mar 14 02:10 archive\n" +
			"-rw-r--r-- 1 1000 1000 120 Mar 14 2021 notes.txt\n" +
			"-rw-r--r-- 1 1000 1000 1 Mar 14 2021 readme.txt\n" +
			"-rw-r--r-- 1 1000 1000 120 Mar 14 2021 ../escape\n",
		"LIST /www":       "I cannot help with that.",
		"RETR /notes.txt": "generated notes",
	}})
	conf := testConfig()
	compileRules(&conf, parser.Command{RegexStr: "^(LIST|RETR) ", Plugin: "ftp-test-plugin"})
	_, address, _ := start(t, conf, nil)
	c := login(t, address)

	listing := c.download(226, "LIST")
	assert.Contains(t, listing, " archive\r\n")
	assert.Contains(t, listing, " notes.txt\r\n")
	assert.Contains(t, listing, " www\r\n", "static entries stay")
	assert.NotContains(t, listing, "Sure")
	assert.NotContains(t, listing, "escape")
	assert.Contains(t, c.cmd(213, "SIZE readme.txt"), "17", "static entries win")
	c.cmd(250, "CWD archive")
	c.cmd(250, "CDUP")
	assert.Equal(t, "generated notes", c.download(226, "RETR notes.txt"))

	// Failures and unusable output fall back to the static tree.
	assert.Equal(t, "synthetic readme\n", c.download(226, "RETR readme.txt"))
	www := c.download(226, "LIST www")
	assert.Contains(t, www, "index.html")
	assert.NotContains(t, www, "cannot")
}

func TestStopKeepsSessionsAndStopAllEndsThem(t *testing.T) {
	conf := testConfig()
	strategy, address, tr := start(t, conf, nil)
	c := login(t, address)
	c.passive()
	require.NoError(t, strategy.Stop(conf))
	require.NoError(t, strategy.Stop(conf), "stopping twice is fine")
	_, err := net.DialTimeout("tcp", address, time.Second)
	assert.Error(t, err)
	c.cmd(200, "NOOP")

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))
	c.expectClosed()
	tr.find(t, func(e tracer.Event) bool { return e.Status == tracer.End.String() })
	require.NoError(t, strategy.StopAll(context.Background()))

	require.NoError(t, strategy.Init(conf, tr), "the strategy can start again")
	require.NoError(t, strategy.Init(conf, tr), "and replace a running service")
}

func TestInitErrors(t *testing.T) {
	for name, change := range map[string]func(*parser.GideonServiceConfiguration){
		"address":        func(c *parser.GideonServiceConfiguration) { c.Address = "127.0.0.1:99999" },
		"passwordRegex":  func(c *parser.GideonServiceConfiguration) { c.PasswordRegex = "[" },
		"userRegex":      func(c *parser.GideonServiceConfiguration) { c.FTP.UserRegex = "[" },
		"passivePorts":   func(c *parser.GideonServiceConfiguration) { c.FTP.PassivePorts = "x" },
		"passiveAddress": func(c *parser.GideonServiceConfiguration) { c.FTP.PassiveAddress = "2001:db8::1" },
		"files":          func(c *parser.GideonServiceConfiguration) { c.FTP.Files = []parser.FTPFile{{Path: "a"}} },
	} {
		conf := testConfig()
		change(&conf)
		assert.Error(t, (&FTPStrategy{}).Init(conf, &recordingTracer{}), name)
	}
}

type blockingTracer struct{ release chan struct{} }

func (b *blockingTracer) TraceEvent(tracer.Event) { <-b.release }

func TestSlowTracerDoesNotBlockSessions(t *testing.T) {
	tr := &blockingTracer{release: make(chan struct{})}
	defer close(tr.release)
	conf := testConfig()
	conf.FTP.MaxCommandsPerSession = 5000
	strategy := &FTPStrategy{}
	require.NoError(t, strategy.Init(conf, tr))
	c := login(t, strategy.servers[conf.Address].listener.Addr().String())
	for range eventQueueSize + 10 {
		c.cmd(200, "NOOP")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	require.NoError(t, strategy.StopAll(ctx))
	assert.Less(t, time.Since(started), 5*time.Second)
}

type panickingTracer struct{}

func (panickingTracer) TraceEvent(tracer.Event) { panic("tracer panic") }

func TestEventQueueSurvivesPanics(t *testing.T) {
	queue := newEventQueue(4)
	tr := &recordingTracer{}
	queue.add(panickingTracer{}, tracer.Event{})
	queue.add(tr, tracer.Event{ID: "1"})
	queue.close(context.Background())
	queue.add(tr, tracer.Event{ID: "2"})
	require.Len(t, tr.all(), 1)
}

func TestShippedConfiguration(t *testing.T) {
	data, err := os.ReadFile("../../../../configurations/services/ftp-2121.yaml")
	require.NoError(t, err)
	t.Setenv("GIDEON_SERVICES_CONFIG", "")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ftp.yaml"), data, 0o600))
	filler, err := persona.ImplicitFor(nil)
	require.NoError(t, err)
	reader := parser.Init("", dir)
	reader.UsePersona(filler)
	services, issues, err := reader.ReadConfigurationsServicesForValidation()
	require.NoError(t, err)
	assert.Empty(t, issues)
	require.Len(t, services, 1)
	assert.Empty(t, parser.ValidateConfigSchema(services[0]))
	assert.Empty(t, (&FTPValidator{}).Validate(services[0]))

	conf := services[0]
	conf.Address = "127.0.0.1:0"
	conf.FTP.PassivePorts = ""
	_, address, tr := start(t, conf, nil)
	c := connect(t, address)
	c.cmd(331, "USER anonymous")
	c.cmd(230, "PASS x")
	// The directory names belong to the installation.
	var dumps, settings string
	for _, file := range conf.FTP.Files {
		if strings.Contains(file.Path, ".sql.gz") {
			dumps = path.Dir(file.Path)
		}
		if path.Base(file.Path) == "backup.conf" {
			settings = file.Path
		}
	}
	assert.Regexp(t, `db_[a-z]+_[0-9]{4}-[0-9]{2}-[0-9]{2}\.sql\.gz`, c.download(226, "LIST "+dumps))
	assert.Contains(t, c.download(226, "RETR "+settings), persona.MarkerPassword)
	assert.Equal(t, "high", tr.command(t, "RETR").Severity)

	// A new session sees the backups of the last night.
	srv, err := newServer(conf, tr)
	require.NoError(t, err)
	now := time.Now()
	files := srv.tree(now)
	assert.Same(t, files, srv.tree(now))
	later := srv.tree(now.Add(72 * time.Hour))
	assert.NotSame(t, files, later)
	assert.Len(t, later.nodes, len(files.nodes))
}
