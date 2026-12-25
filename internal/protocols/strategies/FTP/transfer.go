package FTP

import (
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/plugins"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	log "github.com/sirupsen/logrus"
)

const (
	// maxHistoryMessages and maxHistoryLength bound what a session keeps as
	// context for a plugin.
	maxHistoryMessages = 10
	maxHistoryLength   = 2048
)

// maxUploadBytes ends an upload. Bytes beyond the capture limit are read and
// discarded up to here, so that the client sees a normal upload.
var maxUploadBytes int64 = 1 << 30

var errUploadTooLarge = errors.New("upload too large")

// ruleInput is the text that command regexes match: the command, with the
// absolute path for the commands that read the tree. NLST and MLSD are matched
// as LIST, because they show the same listing.
func (s *session) ruleInput(verb, arg string) string {
	switch verb {
	case "LIST", "NLST", "MLSD":
		return "LIST " + s.resolve(withoutOptions(arg))
	case "RETR":
		return "RETR " + s.resolve(arg)
	}
	return strings.TrimSpace(verb + " " + arg)
}

func (s *session) findRule(verb, arg string) *parser.Command {
	input := printable(s.ruleInput(verb, arg))
	for i := range s.srv.conf.Commands {
		if rule := &s.srv.conf.Commands[i]; rule.Regex != nil && rule.Regex.MatchString(input) {
			return rule
		}
	}
	return nil
}

// generate returns the content that the matching rule provides for input. ok is
// false when there is none, including every plugin failure: the static tree is
// used then, and the client never sees an error from a plugin.
func (s *session) generate(input string) (content string, ok bool) {
	rule := s.turn.rule
	if rule == nil {
		return "", false
	}
	if rule.Plugin == "" {
		return s.srv.conf.Live.Render(rule.Handler, time.Now(), nil), rule.Handler != ""
	}
	command, found := plugin.GetCommand(rule.Plugin)
	if !found {
		log.Warnf("unknown plugin %q, skipping", rule.Plugin)
		return "", false
	}
	output, err := command.Execute(s.ctx, plugin.CommandRequest{
		Command:  input,
		ClientIP: s.sourceIP,
		Protocol: "ftp",
		History:  append([]plugin.Message(nil), s.history...),
		Config:   plugins.ConfigFromServiceConf(s.srv.conf),
	})
	if err != nil {
		log.Errorf("plugin %q execute error: %s", rule.Plugin, err.Error())
		return "", false
	}
	if strings.TrimSpace(output) == "" {
		return "", false
	}
	if int64(len(output)) > s.srv.limits.MaxDownloadBytes {
		output = output[:s.srv.limits.MaxDownloadBytes]
	}
	s.history = append(s.history,
		plugin.Message{Role: plugins.USER.String(), Content: input},
		plugin.Message{Role: plugins.ASSISTANT.String(), Content: shorten(output, maxHistoryLength)},
	)
	if extra := len(s.history) - maxHistoryMessages; extra > 0 {
		s.history = s.history[extra:]
	}
	return output, true
}

func shorten(text string, limit int) string {
	if len(text) > limit {
		text = text[:limit]
	}
	return strings.ToValidUTF8(text, "")
}

// extendListing adds the entries that a rule generates for a directory to the
// session's view, once per directory. Entries that exist already are kept, so
// listings, sizes and downloads stay consistent with each other.
func (s *session) extendListing(dir string) {
	if s.generated[dir] || len(s.generated) >= maxViewChanges || !s.files.isDir(dir) {
		return
	}
	listing, ok := s.generate("LIST " + dir)
	if !ok {
		return
	}
	entries := parseListing(listing, dir, time.Now())
	if len(entries) == 0 {
		log.Debug("FTP rule output for a listing has no valid entries, using the static files")
		return
	}
	s.generated[dir] = true
	s.turn.output = shorten(listing, maxStoredOutput)
	for _, n := range entries {
		if _, changed := s.files.changes[n.path]; !changed && s.files.base.nodes[n.path] == nil {
			s.files.put(n)
		}
	}
}

// withoutOptions drops the "ls" options that clients put before the path.
func withoutOptions(arg string) string {
	for strings.HasPrefix(arg, "-") {
		_, arg, _ = strings.Cut(arg, " ")
		arg = strings.TrimSpace(arg)
	}
	return arg
}

// entriesFor returns what a listing command shows, and whether arg names a
// single directory.
func (s *session) entriesFor(arg string) (entries []*node, dir string, isDir bool) {
	target := s.resolve(arg)
	n := s.files.lookup(target)
	switch {
	case n == nil:
		return s.files.match(target), target, false
	case !n.dir:
		return []*node{n}, target, false
	}
	s.extendListing(target)
	return s.files.list(target), target, true
}

func (s *session) cmdList(arg string) {
	if !s.needData() {
		return
	}
	target := withoutOptions(arg)
	options := strings.TrimSuffix(arg, target)
	entries, dir, isDir := s.entriesFor(target)
	now := time.Now()
	var lines []string
	if isDir && strings.Contains(options, "a") {
		self := s.files.lookup(dir)
		lines = append(lines, longLine(self, ".", now), longLine(self, "..", now))
	}
	for _, n := range entries {
		lines = append(lines, longLine(n, n.name(), now))
	}
	s.sendLines("Here comes the directory listing.", lines)
}

func (s *session) cmdNlst(arg string) {
	if !s.needData() {
		return
	}
	target := withoutOptions(arg)
	entries, _, isDir := s.entriesFor(target)
	var lines []string
	for _, n := range entries {
		name := n.name()
		if target != "" {
			// The client's own path is repeated, as real servers do.
			prefix := target
			if !isDir {
				prefix = path.Dir(target)
			}
			if name = path.Join(prefix, name); strings.HasPrefix(target, "./") {
				name = "./" + name
			}
		}
		lines = append(lines, printable(name))
	}
	s.sendLines("Here comes the directory listing.", lines)
}

func (s *session) cmdMlsd(arg string) {
	if !s.files.isDir(s.resolve(arg)) {
		s.reply(501, "Not a directory.")
		return
	}
	if !s.needData() {
		return
	}
	entries, _, _ := s.entriesFor(arg)
	var lines []string
	for _, n := range entries {
		lines = append(lines, factLine(n, n.name()))
	}
	s.sendLines("Here comes the directory listing.", lines)
}

func (s *session) sendLines(opening string, lines []string) {
	var listing strings.Builder
	for _, line := range lines {
		listing.WriteString(line)
		listing.WriteString("\r\n")
	}
	s.transfer(opening, "Directory send OK.", func(conn transferConn) error {
		_, err := io.WriteString(conn, listing.String())
		return err
	})
}

// transfer runs one data transfer over the passive connection that the client
// opened, and closes it. The caller has checked needData.
func (s *session) transfer(opening, closing string, run func(conn transferConn) error) {
	defer s.closeData()
	conn := s.data.wait()
	if conn == nil {
		s.reply(425, "Failed to establish connection.")
		return
	}
	s.reply(150, opening)
	err := run(transferConn{conn: conn, idle: s.srv.idleTimeout, end: s.end})
	// Close first: the end of the data is the end of the connection.
	s.closeData()
	switch {
	case errors.Is(err, errUploadTooLarge):
		s.reply(552, "Exceeded storage allocation.")
	case err != nil:
		s.reply(426, "Failure in data transfer; connection closed.")
	default:
		s.reply(226, closing)
	}
}

func (s *session) cmdRetr(arg string) {
	offset := s.restart
	s.restart = 0
	target := s.resolve(arg)
	n := s.files.lookup(target)
	if n == nil || n.dir {
		s.reply(550, "Failed to open file.")
		return
	}
	if !s.needData() {
		return
	}

	var reader io.Reader
	size := n.size
	if content, ok := s.generate("RETR " + target); ok {
		s.turn.output = shorten(content, maxStoredOutput)
		size = int64(len(content))
		reader = strings.NewReader(content[min(offset, size):])
	} else if n.unreadable {
		// Uploads are never served back: the decoy must not pass files on.
		s.reply(550, "Failed to open file.")
		return
	} else {
		reader = newContentReader(n, offset)
		for key, value := range n.bait.Metadata() {
			s.note(key, value)
		}
	}

	var sent int64
	s.transfer(fmt.Sprintf("Opening BINARY mode data connection for %s (%d bytes).", arg, size), "Transfer complete.",
		func(conn transferConn) error {
			var err error
			sent, err = io.Copy(conn, io.LimitReader(reader, s.srv.limits.MaxDownloadBytes))
			if err == nil && offset+sent < size {
				err = errors.New("download limit reached")
			}
			return err
		})
	s.note(metaPath, target)
	s.note(metaBytes, strconv.FormatInt(sent, 10))
}

func (s *session) cmdStore(arg string, appendTo bool) {
	target := s.resolve(arg)
	if arg == "" || s.files.isDir(target) {
		s.reply(553, "Could not create file.")
		return
	}
	s.store(arg, target, "Ok to send data.", appendTo)
}

// cmdStoreUnique stores under a name that the server picks. A name sent by the
// client is ignored, as RFC 959 defines no argument.
func (s *session) cmdStoreUnique() {
	target := ""
	for target == "" || s.files.lookup(target) != nil {
		s.uploadCount++
		target = s.resolve(fmt.Sprintf("ftp.%04d", s.uploadCount))
	}
	s.store(path.Base(target), target, "FILE: "+path.Base(target), false)
}

// store reads an upload and hands it to the artifact capture. The name is only
// metadata: no file is created for it. The client sees a normal upload even if
// nothing is kept.
func (s *session) store(name, target, opening string, appendTo bool) {
	s.restart = 0
	if !s.needData() {
		return
	}
	var received int64
	var captured bool
	s.transfer(opening, "Transfer complete.", func(conn transferConn) error {
		limit, release := s.srv.capture.ReadLimit(-1)
		defer release()
		data, err := io.ReadAll(io.LimitReader(conn, limit))
		var discarded int64
		if err == nil {
			discarded, err = io.Copy(io.Discard, io.LimitReader(conn, maxUploadBytes-int64(len(data))))
		}
		received = int64(len(data)) + discarded
		if err == nil && received >= maxUploadBytes {
			err = errUploadTooLarge
		}
		captured = s.srv.capture.Capture(artifacts.Sample{
			Origin:    s.origin(),
			Source:    artifacts.SourceFTPUpload,
			Data:      data,
			Truncated: discarded > 0 || err != nil,
			Name:      name,
		})
		s.addUpload(target, received, appendTo)
		return err
	})
	s.note(metaPath, target)
	s.note(metaUploadName, printable(name))
	s.note(metaBytes, strconv.FormatInt(received, 10))
	s.note(metaUploadCaptured, strconv.FormatBool(captured))
}

// addUpload shows the upload in the session's listings, without its content.
func (s *session) addUpload(target string, size int64, appendTo bool) {
	if !s.files.isDir(path.Dir(target)) {
		return
	}
	if old := s.files.lookup(target); old != nil && appendTo {
		size += old.size
	}
	s.files.put(&node{
		path: target, size: size, modified: time.Now().UTC(), unreadable: true,
	})
}
