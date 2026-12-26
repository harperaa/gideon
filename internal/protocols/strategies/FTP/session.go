package FTP

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
)

// Keys of the Metadata of FTP events.
const (
	metaPath             = "ftp_path"
	metaBytes            = "ftp_bytes"
	metaUploadName       = "ftp_upload_name"
	metaUploadCaptured   = "ftp_upload_captured"
	metaRequestedAddress = "ftp_requested_address"
)

// maxStoredOutput bounds the generated content copied into an event.
const maxStoredOutput = 4096

// minReaderSize is the smallest buffer bufio accepts.
const minReaderSize = 16

// session is one control connection. Only its own goroutine uses it.
type session struct {
	srv    *server
	conn   net.Conn
	reader *bufio.Reader
	ctx    context.Context
	end    time.Time
	local  netip.Addr
	peer   netip.Addr

	id         string
	remoteAddr string
	sourceIP   string
	sourcePort string

	user        string
	loggedIn    bool
	failures    int
	cwd         string
	renameFrom  string
	restart     int64
	files       *view
	data        *dataChannel
	transfers   int
	history     []plugin.Message
	generated   map[string]bool // directories a rule already listed
	uploadCount int
	closing     bool

	turn turn
}

// turn collects what the event of the current command reports.
type turn struct {
	replies  []string
	metadata map[string]string
	rule     *parser.Command
	// output is content that a rule or plugin generated.
	output string
}

func newSession(srv *server, conn net.Conn) *session {
	s := &session{
		srv:        srv,
		conn:       conn,
		reader:     bufio.NewReaderSize(conn, max(srv.limits.MaxCommandLength, minReaderSize)),
		end:        time.Now().Add(srv.sessionTime),
		local:      addrOf(conn.LocalAddr()),
		peer:       addrOf(conn.RemoteAddr()),
		id:         uuid.New().String(),
		remoteAddr: conn.RemoteAddr().String(),
		cwd:        "/",
		files:      newView(srv.tree(time.Now())),
		generated:  make(map[string]bool),
	}
	s.sourceIP, s.sourcePort, _ = net.SplitHostPort(s.remoteAddr)
	return s
}

func (s *session) serve() {
	defer s.conn.Close()
	stop := context.AfterFunc(s.srv.run.ctx, func() { _ = s.conn.Close() })
	defer stop()
	ctx, cancel := context.WithDeadline(s.srv.run.ctx, s.end)
	defer cancel()
	s.ctx = ctx
	defer s.closeData()

	s.trace("New FTP Session", tracer.Start, func(*tracer.Event) {})
	defer s.trace("End FTP Session", tracer.End, func(*tracer.Event) {})

	s.reply(220, s.srv.banner())
	for range s.srv.limits.MaxCommandsPerSession {
		if s.closing {
			return
		}
		line, err := s.readLine()
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			// The rest of the line is never read, so the session cannot go on.
			s.turn = turn{}
			s.reply(500, "Input line too long.")
			s.traceCommand("", line)
			return
		case errors.Is(err, os.ErrDeadlineExceeded):
			s.reply(421, "Timeout.")
			return
		case err != nil:
			return
		}
		if len(line) == 0 {
			continue
		}
		s.handle(line)
	}
	if !s.closing {
		s.reply(421, "Too many commands, closing control connection.")
	}
}

// readLine reads one command without its line end. The whole line has to arrive
// within the idle timeout. On bufio.ErrBufferFull it returns the part read.
func (s *session) readLine() ([]byte, error) {
	if err := s.conn.SetReadDeadline(earliest(time.Now().Add(s.srv.idleTimeout), s.end)); err != nil {
		return nil, err
	}
	raw, err := s.reader.ReadSlice('\n')
	if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
		return nil, err
	}
	return stripTelnet(raw), err
}

// stripTelnet copies a line without its end and without Telnet control
// sequences, which clients send before ABOR.
func stripTelnet(raw []byte) []byte {
	const iac, firstCommand = 0xff, 0xf0
	raw = []byte(strings.TrimRight(string(raw), "\r\n"))
	line := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == iac && i+1 < len(raw) && raw[i+1] >= firstCommand {
			i++
			continue
		}
		line = append(line, raw[i])
	}
	return line
}

// handle runs one command and traces it.
func (s *session) handle(line []byte) {
	s.turn = turn{}
	verb, arg, _ := strings.Cut(string(line), " ")
	verb = strings.ToUpper(strings.TrimSpace(verb))
	arg = strings.TrimSpace(arg)

	switch verb {
	case "USER":
		// Traced with the password, or with the end of the session.
		s.cmdUser(arg)
		return
	case "PASS":
		s.cmdPass(arg)
		return
	}
	s.turn.rule = s.findRule(verb, arg)
	s.dispatch(verb, arg)
	s.traceCommand(verb, line)
	s.srv.canaries.FTPCommand(s.origin(), string(line))
}

// commandHandlers holds the commands that need a login.
var commandHandlers = map[string]func(s *session, arg string){
	"PWD":  (*session).cmdPwd,
	"XPWD": (*session).cmdPwd,
	"CWD":  (*session).cmdCwd,
	"XCWD": (*session).cmdCwd,
	"CDUP": func(s *session, _ string) { s.cmdCwd("..") },
	"XCUP": func(s *session, _ string) { s.cmdCwd("..") },
	"TYPE": (*session).cmdType,
	"MODE": (*session).cmdMode,
	"STRU": (*session).cmdStru,
	"PASV": func(s *session, _ string) { s.cmdPasv() },
	"EPSV": (*session).cmdEpsv,
	"PORT": (*session).cmdActive,
	"EPRT": (*session).cmdActive,
	"LIST": (*session).cmdList,
	"NLST": (*session).cmdNlst,
	"MLSD": (*session).cmdMlsd,
	"MLST": (*session).cmdMlst,
	"SIZE": (*session).cmdSize,
	"MDTM": (*session).cmdMdtm,
	"REST": (*session).cmdRest,
	"RETR": (*session).cmdRetr,
	"STOR": func(s *session, arg string) { s.cmdStore(arg, false) },
	"APPE": func(s *session, arg string) { s.cmdStore(arg, true) },
	"STOU": func(s *session, _ string) { s.cmdStoreUnique() },
	"DELE": (*session).cmdDele,
	"MKD":  (*session).cmdMkd,
	"XMKD": (*session).cmdMkd,
	"RMD":  (*session).cmdRmd,
	"XRMD": (*session).cmdRmd,
	"RNFR": (*session).cmdRnfr,
	"RNTO": (*session).cmdRnto,
	"ALLO": func(s *session, _ string) { s.reply(202, "ALLO command ignored.") },
	"ABOR": func(s *session, _ string) {
		s.closeData()
		s.reply(225, "No transfer to ABOR.")
	},
	"STAT": func(s *session, _ string) { s.reply(211, "FTP server status:\n     Logged in as "+s.user+"\nEnd of status") },
	"SITE": (*session).cmdSite,
	"ACCT": func(s *session, _ string) { s.reply(502, "ACCT not implemented.") },
	"SMNT": func(s *session, _ string) { s.reply(502, "SMNT not implemented.") },
	"REIN": func(s *session, _ string) { s.reply(502, "REIN not implemented.") },
}

func (s *session) dispatch(verb, arg string) {
	if verb == "PORT" || verb == "EPRT" {
		// Recorded even before a login: it shows what the client is after.
		if address := requestedAddress(verb, arg); address != "" {
			s.note(metaRequestedAddress, address)
		}
	}
	if verb != "RNTO" {
		s.renameFrom = ""
	}

	switch verb {
	case "QUIT":
		s.reply(221, "Goodbye.")
		s.closing = true
	case "NOOP":
		s.reply(200, "NOOP ok.")
	case "SYST":
		s.reply(215, "UNIX Type: L8")
	case "FEAT":
		s.reply(211, "Features:\n EPSV\n MDTM\n MLST type*;size*;modify*;\n PASV\n REST STREAM\n SIZE\n UTF8\nEnd")
	case "HELP":
		s.reply(214, "The following commands are recognized.\n"+
			" ABOR ALLO APPE CDUP CWD  DELE EPSV FEAT HELP LIST MDTM MKD\n"+
			" MLSD MLST MODE NLST NOOP OPTS PASS PASV PWD  QUIT REST RETR\n"+
			" RMD  RNFR RNTO SITE SIZE STAT STOR STOU STRU SYST TYPE USER\n"+
			"Help OK.")
	case "OPTS":
		switch option := strings.ToUpper(arg); {
		case option == "UTF8" || option == "UTF8 ON":
			s.reply(200, "Always in UTF8 mode.")
		case strings.HasPrefix(option, "MLST"):
			s.reply(200, "MLST OPTS type;size;modify;")
		default:
			s.reply(501, "Option not understood.")
		}
	case "AUTH", "PBSZ", "PROT", "CCC", "ADAT":
		s.reply(502, "TLS is not available on this server.")
	default:
		handler, known := commandHandlers[verb]
		switch {
		case !known:
			s.reply(500, "Unknown command.")
		case !s.loggedIn:
			s.reply(530, "Please login with USER and PASS.")
		default:
			handler(s, arg)
		}
	}
}

func (s *session) cmdUser(user string) {
	s.loggedIn = false
	s.user = printable(user)
	s.reply(331, "Please specify the password.")
}

func (s *session) cmdPass(password string) {
	if s.loggedIn {
		s.reply(230, "Already logged in.")
		return
	}
	s.trace("New FTP Login Attempt", tracer.Stateless, func(event *tracer.Event) {
		event.Password = printable(password)
	})
	defer s.srv.canaries.Login(s.origin(), tracer.CanaryFTPLogin, s.user, password)
	if s.user == "" {
		s.reply(503, "Login with USER first.")
	} else if s.srv.login(s.user, password) {
		s.loggedIn = true
		s.reply(230, "Login successful.")
		return
	} else {
		s.reply(530, "Login incorrect.")
	}
	s.failures++
	s.closing = s.failures >= s.srv.limits.MaxLoginAttempts
}

func (s *session) cmdPwd(string) {
	s.reply(257, quoted(s.cwd)+" is the current directory")
}

func (s *session) cmdCwd(arg string) {
	target := s.resolve(arg)
	if arg == "" || !s.files.isDir(target) {
		s.reply(550, "Failed to change directory.")
		return
	}
	s.cwd = target
	s.reply(250, "Directory successfully changed.")
}

func (s *session) cmdType(arg string) {
	switch strings.ToUpper(arg) {
	case "I", "L", "L 8":
		s.reply(200, "Switching to Binary mode.")
	case "A", "A N":
		s.reply(200, "Switching to ASCII mode.")
	default:
		s.reply(500, "Unrecognised TYPE command.")
	}
}

func (s *session) cmdMode(arg string) {
	if strings.EqualFold(arg, "S") {
		s.reply(200, "Mode set to S.")
		return
	}
	s.reply(504, "Bad MODE command.")
}

func (s *session) cmdStru(arg string) {
	if strings.EqualFold(arg, "F") {
		s.reply(200, "Structure set to F.")
		return
	}
	s.reply(504, "Bad STRU command.")
}

func (s *session) cmdPasv() {
	address := s.local
	if s.srv.passiveIP.IsValid() {
		address = s.srv.passiveIP
	}
	if !s.local.Is4() {
		s.reply(425, "Use EPSV for IPv6 connections.")
		return
	}
	if !s.openData() {
		return
	}
	ip, port := address.As4(), s.data.port
	s.reply(227, fmt.Sprintf("Entering Passive Mode (%d,%d,%d,%d,%d,%d).", ip[0], ip[1], ip[2], ip[3], port>>8, port&0xff))
}

func (s *session) cmdEpsv(arg string) {
	switch strings.ToUpper(arg) {
	case "ALL":
		s.reply(200, "EPSV ALL ok.")
		return
	case "", "1", "2":
	default:
		s.reply(522, "Network protocol not supported, use (1,2)")
		return
	}
	if (arg == "1" && !s.local.Is4()) || (arg == "2" && s.local.Is4()) {
		s.reply(522, "Network protocol does not match this connection.")
		return
	}
	if s.openData() {
		s.reply(229, fmt.Sprintf("Entering Extended Passive Mode (|||%d|)", s.data.port))
	}
}

// openData replaces the session's data connection by a new one, and replies
// with the error when it cannot.
func (s *session) openData() bool {
	s.closeData()
	if s.transfers >= s.srv.limits.MaxTransfersPerSession {
		s.reply(425, "Too many data connections.")
		return false
	}
	data, err := s.srv.openData(s.srv.run.ctx, s.local, s.peer)
	if err != nil {
		s.reply(425, "Can't open passive connection.")
		return false
	}
	s.transfers++
	s.data = data
	return true
}

func (s *session) closeData() {
	if s.data != nil {
		s.data.close()
		s.data = nil
	}
}

// cmdActive refuses active mode. Gideon never connects to the address: it would
// let a client reach other hosts through the decoy.
func (s *session) cmdActive(string) {
	s.reply(500, "Active mode is disabled, use PASV or EPSV.")
}

// requestedAddress reads the address of a PORT or EPRT command, or returns ""
// when it is not valid. It is recorded and never used.
func requestedAddress(verb, arg string) string {
	if verb == "EPRT" {
		if arg == "" {
			return ""
		}
		fields := strings.Split(arg, arg[:1])
		if len(fields) != 5 {
			return ""
		}
		address, errAddress := netip.ParseAddr(fields[2])
		port, errPort := strconv.ParseUint(fields[3], 10, 16)
		if errAddress != nil || errPort != nil || address.Zone() != "" {
			return ""
		}
		return netip.AddrPortFrom(address, uint16(port)).String()
	}
	fields := strings.Split(arg, ",")
	if len(fields) != 6 {
		return ""
	}
	var values [6]byte
	for i, field := range fields {
		value, err := strconv.ParseUint(strings.TrimSpace(field), 10, 8)
		if err != nil {
			return ""
		}
		values[i] = byte(value)
	}
	address := netip.AddrFrom4([4]byte(values[:4]))
	return netip.AddrPortFrom(address, uint16(values[4])<<8|uint16(values[5])).String()
}

func (s *session) cmdSize(arg string) {
	n := s.files.lookup(s.resolve(arg))
	if n == nil || n.dir {
		s.reply(550, "Could not get file size.")
		return
	}
	s.reply(213, strconv.FormatInt(n.size, 10))
}

func (s *session) cmdMdtm(arg string) {
	n := s.files.lookup(s.resolve(arg))
	if n == nil || n.dir {
		s.reply(550, "Could not get file modification time.")
		return
	}
	s.reply(213, n.modified.Format("20060102150405"))
}

func (s *session) cmdMlst(arg string) {
	n := s.files.lookup(s.resolve(arg))
	if n == nil {
		s.reply(550, "No such file or directory.")
		return
	}
	s.reply(250, "Listing "+n.path+"\n "+factLine(n, n.path)+"\nEnd")
}

func (s *session) cmdRest(arg string) {
	offset, err := strconv.ParseInt(arg, 10, 64)
	if err != nil || offset < 0 {
		s.reply(501, "Bad restart position.")
		return
	}
	s.restart = offset
	s.reply(350, fmt.Sprintf("Restart position accepted (%d).", offset))
}

func (s *session) cmdDele(arg string) {
	target := s.resolve(arg)
	if n := s.files.lookup(target); n == nil || n.dir {
		s.reply(550, "Delete operation failed.")
		return
	}
	s.files.remove(target)
	s.reply(250, "Delete operation successful.")
}

func (s *session) cmdMkd(arg string) {
	target := s.resolve(arg)
	if arg == "" || s.files.lookup(target) != nil || !s.files.isDir(path.Dir(target)) {
		s.reply(550, "Create directory operation failed.")
		return
	}
	s.files.put(&node{path: target, dir: true, size: directorySize, modified: time.Now().UTC()})
	s.reply(257, quoted(target)+" created")
}

func (s *session) cmdRmd(arg string) {
	target := s.resolve(arg)
	if target == "/" || !s.files.isDir(target) || len(s.files.list(target)) > 0 {
		s.reply(550, "Remove directory operation failed.")
		return
	}
	s.files.remove(target)
	s.reply(250, "Remove directory operation successful.")
}

func (s *session) cmdRnfr(arg string) {
	target := s.resolve(arg)
	if target == "/" || s.files.lookup(target) == nil {
		s.reply(550, "RNFR command failed.")
		return
	}
	s.renameFrom = target
	s.reply(350, "Ready for RNTO.")
}

func (s *session) cmdRnto(arg string) {
	from := s.renameFrom
	s.renameFrom = ""
	if from == "" {
		s.reply(503, "RNFR required first.")
		return
	}
	target := s.resolve(arg)
	old := s.files.lookup(from)
	if arg == "" || old == nil || !s.files.isDir(path.Dir(target)) || s.files.isDir(target) {
		s.reply(550, "Rename failed.")
		return
	}
	// A directory with entries only looks renamed: moving them is not worth it.
	if target != from && (!old.dir || len(s.files.list(from)) == 0) {
		renamed := *old
		renamed.path = target
		s.files.remove(from)
		s.files.put(&renamed)
	}
	s.reply(250, "Rename successful.")
}

func (s *session) cmdSite(arg string) {
	verb, _, _ := strings.Cut(strings.ToUpper(arg), " ")
	switch verb {
	case "CHMOD":
		s.reply(200, "SITE CHMOD command ok.")
	case "UMASK":
		s.reply(200, "UMASK set to 0022")
	case "HELP":
		s.reply(214, "CHMOD UMASK HELP")
	default:
		s.reply(500, "Unknown SITE command.")
	}
}

func (s *session) resolve(name string) string { return resolve(s.cwd, printable(name)) }

// needData reports whether a passive connection was requested, and replies with
// the error when it was not.
func (s *session) needData() bool {
	if s.data == nil {
		s.reply(425, "Use PASV first.")
		return false
	}
	return true
}

// reply sends a reply, using the multi-line form when text has several lines.
// A failed write ends the session.
func (s *session) reply(code int, text string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out strings.Builder
	last := len(lines) - 1
	for i, line := range lines {
		line = printable(line)
		switch {
		case i == last:
			fmt.Fprintf(&out, "%d %s\r\n", code, line)
		case i == 0:
			fmt.Fprintf(&out, "%d-%s\r\n", code, line)
		default:
			// A leading space keeps the line from being read as the last one.
			fmt.Fprintf(&out, " %s\r\n", strings.TrimPrefix(line, " "))
		}
	}
	s.turn.replies = append(s.turn.replies, strings.TrimRight(out.String(), "\r\n"))

	// A timeout reply is sent after the session's own deadlines have passed.
	deadline := earliest(time.Now().Add(s.srv.idleTimeout), s.end)
	if soon := time.Now().Add(replyTimeout); deadline.Before(soon) {
		deadline = soon
	}
	_ = s.conn.SetWriteDeadline(deadline)
	if _, err := io.WriteString(s.conn, out.String()); err != nil {
		s.closing = true
	}
}

func (s *session) note(key, value string) {
	if s.turn.metadata == nil {
		s.turn.metadata = make(map[string]string)
	}
	s.turn.metadata[key] = value
}

// trace queues an event with the fields that all events of a session share.
func (s *session) trace(msg string, status tracer.Status, fill func(event *tracer.Event)) {
	event := tracer.Event{
		Msg:         msg,
		Protocol:    tracer.FTP.String(),
		Status:      status.String(),
		ID:          s.id,
		RemoteAddr:  s.remoteAddr,
		SourceIp:    s.sourceIP,
		SourcePort:  s.sourcePort,
		User:        s.user,
		Description: s.srv.conf.Description,
	}
	fill(&event)
	s.srv.run.events.add(s.srv.tracer, event)
}

func (s *session) traceCommand(verb string, line []byte) {
	s.trace("FTP Session Interaction", tracer.Interaction, func(event *tracer.Event) {
		event.Command = printable(string(line))
		if !utf8.Valid(line) {
			event.CommandRaw = hexEscape(line)
		}
		if verb == "" && hasVerb(line, "PASS") {
			// An overlong password is not a command: keep it where passwords go.
			event.Password = strings.TrimSpace(event.Command[len("PASS"):])
			event.Command, event.CommandRaw = "PASS", ""
		}
		event.CommandOutput = strings.ReplaceAll(strings.Join(s.turn.replies, "\n"), "\r\n", "\n")
		if s.turn.output != "" {
			event.CommandOutput += "\n" + s.turn.output
		}
		event.Metadata = s.turn.metadata
		if rule := s.turn.rule; rule != nil {
			event.Handler = rule.Name
			if event.Handler == "" {
				event.Handler = "configured_regex"
			}
			event.Severity = rule.Severity
			event.Stage = rule.Stage
		}
	})
}

func hasVerb(line []byte, verb string) bool {
	return len(line) >= len(verb) && strings.EqualFold(string(line[:len(verb)]), verb)
}

func (s *session) origin() artifacts.Origin {
	return artifacts.Origin{
		Protocol:       tracer.FTP.String(),
		Service:        s.srv.conf.Description,
		ServiceAddress: s.srv.conf.Address,
		SessionID:      s.id,
		RemoteAddr:     s.remoteAddr,
		SourceIP:       s.sourceIP,
		SourcePort:     s.sourcePort,
	}
}

// quoted formats a path for a 257 reply, where a quote is written twice.
func quoted(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// printable replaces control characters and invalid UTF-8, so that text from a
// client cannot add lines to a reply or an event.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(text, "\uFFFD"))
}

// hexEscape writes every byte outside printable ASCII, and the backslash, as
// \xNN. It is the format of Event.CommandRaw.
func hexEscape(raw []byte) string {
	var out strings.Builder
	for _, b := range raw {
		if b >= 0x20 && b <= 0x7e && b != '\\' {
			out.WriteByte(b)
		} else {
			fmt.Fprintf(&out, `\x%02x`, b)
		}
	}
	return out.String()
}
