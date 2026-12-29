package shell

import (
	"slices"
	"strings"
)

// Piece is a part of an output, with its line breaks.
type Piece struct {
	Text string
	// Error is set for the error stream.
	Error bool
}

// Result is what a client gets that runs a single command: exactly what the
// command writes, and its exit status.
type Result struct {
	Pieces []Piece
	Status int
}

// Exit statuses of a shell.
const (
	notRunnable  = 126
	notFoundExit = 127
	notForked    = 254
)

// ResultOf works out the result of a command of which only the output is known,
// as Session.Static returns it. A command without output worked.
func ResultOf(c *Command, output string) Result {
	if output == "" {
		return Result{}
	}
	text := strings.TrimSuffix(output, "\n") + "\n" // an empty last line has its own
	lines := strings.Split(strings.TrimSpace(text), "\n")
	return Result{
		Pieces: []Piece{{Text: text, Error: !slices.ContainsFunc(lines, func(line string) bool { return c.exitStatus(line) == 0 })}},
		Status: c.exitStatus(lines[len(lines)-1]),
	}
}

// exitStatus returns the status of a command that ends with line. It is 0 unless
// line is an error.
func (c *Command) exitStatus(line string) int {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "Connecting to ") && strings.HasSuffix(line, "failed: Connection refused.") {
		return wgetNetwork
	}
	if !c.isError(line) {
		return 0
	}
	program, message, _ := strings.Cut(strings.TrimPrefix(line, "-"), ": ")
	switch {
	case strings.HasPrefix(message, "fork: "):
		return notForked
	case strings.HasSuffix(message, "not found"):
		return notFoundExit
	case shells[program]:
		started := slices.ContainsFunc(c.segments, func(s *segment) bool {
			return s.name != "" && (strings.HasPrefix(message, s.name+": ") || strings.HasPrefix(message, "/usr/bin/"+s.name+": "))
		})
		switch {
		case !started || strings.HasPrefix(message, "cd: "):
		case strings.HasSuffix(message, "No such file or directory"):
			return notFoundExit
		default:
			return notRunnable
		}
	case program == "ls", strings.HasSuffix(program, "grep"):
		return 2
	case program == "wget":
		return wgetNetwork
	case program == "curl":
		number, _, _ := strings.Cut(strings.TrimPrefix(message, "("), ")")
		if code, ok := parseNumber(number); ok && code > 0 && code < 100 {
			return int(code)
		}
	}
	return 1
}
