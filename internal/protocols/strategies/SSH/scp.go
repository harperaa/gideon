package SSH

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/harperaa/gideon/v3/internal/artifacts"
)

const (
	// scpMaxLine bounds one control line, which carries a file name.
	scpMaxLine = 4096
	// scpMaxRecords bounds the files, directories and times of one session.
	scpMaxRecords = 64
	// scpMaxFileBytes is the largest file accepted. What exceeds the capture
	// limit is read and discarded, so that the client sees a normal upload.
	scpMaxFileBytes = 64 << 20
)

// scpUpload matches the command an SCP client runs on the server to send files.
var scpUpload = regexp.MustCompile(`^\s*(?:[^\s;|&]*/)?scp(?:\s+-[a-zA-Z]+)*\s+-[a-zA-Z]*t[a-zA-Z]*(?:\s|$)`)

func isSCPUpload(command string) bool {
	return scpUpload.MatchString(command)
}

// receiveSCP plays the receiving side of the SCP protocol and captures every
// file. Names and paths are only recorded: no file is created for them.
func receiveSCP(client io.ReadWriter, capture *artifacts.Capturer, origin artifacts.Origin) error {
	reader := bufio.NewReaderSize(client, scpMaxLine)
	if err := scpAccept(client); err != nil {
		return err
	}
	for range scpMaxRecords {
		line, err := reader.ReadSlice('\n')
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading SCP control line: %w", err)
		}
		switch line[0] {
		case 'C':
			size, name, ok := parseSCPFile(string(line))
			if !ok {
				return scpReject(client, "protocol error: unexpected <newline>")
			}
			if size > scpMaxFileBytes {
				return scpReject(client, "No space left on device")
			}
			if err := scpAccept(client); err != nil {
				return err
			}
			if err := captureSCPFile(reader, size, name, capture, origin); err != nil {
				return err
			}
		case 'D', 'E', 'T':
			// Directories and times are accepted, but have no content.
		default:
			return scpReject(client, "protocol error: expected control record")
		}
		if err := scpAccept(client); err != nil {
			return err
		}
	}
	return scpReject(client, "No space left on device")
}

func scpAccept(client io.Writer) error {
	_, err := client.Write([]byte{0})
	return err
}

// scpReject sends a fatal error, as a real server would, and returns it.
func scpReject(client io.Writer, message string) error {
	_, err := client.Write([]byte("\x02scp: " + message + "\n"))
	return errors.Join(errors.New(message), err)
}

// parseSCPFile reads a "C<mode> <size> <name>" line.
func parseSCPFile(line string) (size int64, name string, ok bool) {
	fields := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(fields) != 3 {
		return 0, "", false
	}
	size, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || size < 0 {
		return 0, "", false
	}
	return size, fields[2], true
}

// captureSCPFile reads the content of one file and the status byte after it.
func captureSCPFile(reader *bufio.Reader, size int64, name string, capture *artifacts.Capturer, origin artifacts.Origin) error {
	limit, release := capture.ReadLimit(size)
	defer release()

	data, err := io.ReadAll(io.LimitReader(reader, min(size, limit)))
	capture.Capture(artifacts.Sample{
		Origin:    origin,
		Source:    artifacts.SourceSCPUpload,
		Data:      data,
		Truncated: int64(len(data)) < size,
		Name:      name,
	})
	if err != nil {
		return fmt.Errorf("reading SCP file: %w", err)
	}
	if _, err := io.CopyN(io.Discard, reader, size-int64(len(data))); err != nil {
		return fmt.Errorf("reading SCP file: %w", err)
	}
	if _, err := reader.ReadByte(); err != nil {
		return fmt.Errorf("reading SCP file status: %w", err)
	}
	return nil
}
