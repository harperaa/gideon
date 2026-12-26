// Package trace reads the neutral trace format, in which a collector of the
// operator hands over what the runtime of a sandbox saw a sample do, and derives
// alerts from it.
//
// The sample decides what most strings of a trace say, so the whole trace is
// treated as hostile: Parse bounds everything it reads and keeps, and what
// Analyze returns is cleaned and defanged.
package trace

import (
	"encoding/json"
	"errors"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// FileName is the trace in the output directory of a run.
const FileName = "trace.ndjson"

// Classes of events. Lines of any other class are counted and dropped.
const (
	ClassProcessExec  = "process_exec"
	ClassProcessExit  = "process_exit"
	ClassProcessClone = "process_clone"
	ClassFileOpen     = "file_open"
	ClassFileRead     = "file_read"
	ClassFileWrite    = "file_write"
	ClassFileUnlink   = "file_unlink"
	ClassFileRename   = "file_rename"
	ClassNetSocket    = "net_socket"
	ClassNetConnect   = "net_connect"
	ClassNetBind      = "net_bind"
	ClassNetListen    = "net_listen"
	ClassNetAccept    = "net_accept"
	ClassNetSendto    = "net_sendto"
	ClassDNSQuery     = "dns_query"
	ClassMemMapExec   = "mem_map_exec"
	ClassMemProtect   = "mem_protect"
	ClassPtrace       = "ptrace"
	ClassModuleLoad   = "module_load"
	ClassMemfdCreate  = "memfd_create"
)

// Classes lists all classes.
var Classes = []string{
	ClassProcessExec, ClassProcessExit, ClassProcessClone,
	ClassFileOpen, ClassFileRead, ClassFileWrite, ClassFileUnlink, ClassFileRename,
	ClassNetSocket, ClassNetConnect, ClassNetBind, ClassNetListen, ClassNetAccept, ClassNetSendto,
	ClassDNSQuery, ClassMemMapExec, ClassMemProtect, ClassPtrace, ClassModuleLoad, ClassMemfdCreate,
}

// Longer values are cut, so that a sample cannot hide an event behind them.
const (
	maxCommBytes  = 64
	maxPathBytes  = 4096
	maxArgs       = 64
	maxArgBytes   = 4096
	maxTokenBytes = 256
	// maxPayloadBytes is the largest DNS message without extensions.
	maxPayloadBytes = 512
)

// Families of net events that reach beyond the sandbox.
const (
	familyIPv4 = "AF_INET"
	familyIPv6 = "AF_INET6"
)

// Event is one line of a trace. Which fields are set depends on Class.
type Event struct {
	TS    time.Time `json:"ts"`
	PID   int       `json:"pid"`
	PPID  int       `json:"ppid"`
	TID   int       `json:"tid"`
	Comm  string    `json:"comm"`
	Class string    `json:"class"`
	// Result is what the system call returned. A failure is the negative error
	// number, such as -101. It is nil when it is not known.
	Result *int64 `json:"result,omitempty"`

	// Path is what was executed, opened, read, written or removed.
	Path string   `json:"path,omitempty"`
	Argv []string `json:"argv,omitempty"`
	CWD  string   `json:"cwd,omitempty"`
	Code *int     `json:"code,omitempty"`
	// ChildPID belongs to process_clone, TargetPID to ptrace.
	ChildPID  int `json:"child_pid,omitempty"`
	TargetPID int `json:"target_pid,omitempty"`
	// Flags, Prot, Family, Type and Request are the symbolic names of the
	// system, joined with "|", such as "O_WRONLY|O_CREAT".
	Flags string `json:"flags,omitempty"`
	Mode  string `json:"mode,omitempty"`
	FD    *int   `json:"fd,omitempty"`
	Bytes int64  `json:"bytes,omitempty"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`

	Family  string `json:"family,omitempty"`
	Type    string `json:"type,omitempty"`
	Address string `json:"address,omitempty"`
	Port    int    `json:"port,omitempty"`
	// Payload is the start of the data sent to port 53, in base64.
	Payload []byte `json:"payload,omitempty"`

	// Name belongs to dns_query, module_load and memfd_create.
	Name    string `json:"name,omitempty"`
	Prot    string `json:"prot,omitempty"`
	Length  int64  `json:"length,omitempty"`
	WX      *bool  `json:"wx,omitempty"`
	Request string `json:"request,omitempty"`
}

var (
	errMalformed    = errors.New("malformed line")
	errUnknownClass = errors.New("unknown class")
)

// parseEvent reads one line. Unknown fields are ignored, so that a collector can
// be newer than Gideon.
func parseEvent(line []byte) (*Event, error) {
	// The decoder would replace invalid bytes without a word.
	if !utf8.Valid(line) {
		return nil, errMalformed
	}
	var head struct {
		Class *string `json:"class"`
	}
	if err := json.Unmarshal(line, &head); err != nil || head.Class == nil {
		return nil, errMalformed
	}
	if !slices.Contains(Classes, *head.Class) {
		return nil, errUnknownClass
	}
	event := &Event{}
	if err := json.Unmarshal(line, event); err != nil {
		return nil, errMalformed
	}
	event.shorten()
	if !event.valid() {
		return nil, errMalformed
	}
	return event, nil
}

func (e *Event) shorten() {
	for _, field := range []struct {
		value *string
		limit int
	}{
		{&e.Comm, maxCommBytes}, {&e.Path, maxPathBytes}, {&e.CWD, maxPathBytes}, {&e.From, maxPathBytes},
		{&e.To, maxPathBytes}, {&e.Flags, maxTokenBytes}, {&e.Mode, maxTokenBytes}, {&e.Family, maxTokenBytes},
		{&e.Type, maxTokenBytes}, {&e.Address, maxTokenBytes}, {&e.Name, maxTokenBytes}, {&e.Prot, maxTokenBytes},
		{&e.Request, maxTokenBytes},
	} {
		*field.value = cut(*field.value, field.limit)
	}
	e.Argv = e.Argv[:min(len(e.Argv), maxArgs)]
	for i, arg := range e.Argv {
		e.Argv[i] = cut(arg, maxArgBytes)
	}
	e.Payload = e.Payload[:min(len(e.Payload), maxPayloadBytes)]
}

// cut shortens valid UTF-8 without splitting a character.
func cut(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	for limit > 0 && !utf8.RuneStart(text[limit]) {
		limit--
	}
	return text[:limit]
}

func (e *Event) valid() bool {
	if e.TS.IsZero() || e.PID <= 0 || e.PPID < 0 || e.TID < 0 || e.ChildPID < 0 || e.TargetPID < 0 ||
		e.Bytes < 0 || e.Length < 0 || e.Port < 0 || e.Port > 65535 || (e.FD != nil && *e.FD < 0) {
		return false
	}
	switch e.Class {
	case ClassProcessExec, ClassFileOpen, ClassFileUnlink:
		return e.Path != ""
	case ClassProcessExit:
		return e.Code != nil
	case ClassFileRead, ClassFileWrite:
		return e.Path != "" || e.FD != nil
	case ClassFileRename:
		return e.From != "" && e.To != ""
	case ClassNetSocket:
		return e.Family != ""
	case ClassNetConnect:
		// Local sockets can have no address.
		return e.Address != "" || e.Family != ""
	case ClassDNSQuery:
		return e.Name != ""
	case ClassMemMapExec, ClassMemProtect:
		return e.Prot != "" || e.WX != nil
	case ClassPtrace:
		return e.Request != ""
	default:
		return true
	}
}

func (e *Event) failed() bool {
	return e.Result != nil && *e.Result < 0
}

// absolute resolves a path against the working directory, when it is known.
func (e *Event) absolute(name string) string {
	if name == "" {
		return ""
	}
	if !path.IsAbs(name) && path.IsAbs(e.CWD) {
		return path.Join(e.CWD, name)
	}
	return path.Clean(name)
}

// opensForWriting tells whether a file_open can change the file.
func (e *Event) opensForWriting() bool {
	return containsAny(strings.ToUpper(e.Flags), "O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
}

// writableAndExecutable tells whether memory becomes both at the same time.
func (e *Event) writableAndExecutable() bool {
	if e.WX != nil && *e.WX {
		return true
	}
	prot := strings.ToUpper(e.Prot)
	return strings.Contains(prot, "PROT_WRITE") && strings.Contains(prot, "PROT_EXEC")
}

// remote returns the internet address of an event. It is not valid for sockets
// of other families.
func (e *Event) remote() netip.Addr {
	address, err := netip.ParseAddr(e.Address)
	if err != nil || address.Zone() != "" || !e.maybeInternet() {
		return netip.Addr{}
	}
	return address.Unmap()
}

// maybeInternet is false for sockets that are known to be local ones. The C
// library uses such sockets all the time.
func (e *Event) maybeInternet() bool {
	family := strings.ToUpper(e.Family)
	return family == "" || family == familyIPv4 || family == familyIPv6
}

func containsAny(text string, parts ...string) bool {
	return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(text, part) })
}
