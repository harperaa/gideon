//go:build linux

package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
)

const maxProcFileBytes = 1 << 20

// tracker finds the processes and connections of the sample by reading /proc
// again and again. What starts and ends between two looks is not seen.
type tracker struct {
	proc string
	all  bool
	// root is the first process of the sample.
	root int

	ignored map[int]bool // processes that were there before
	known   map[int]*tracked
	order   []*tracked
	alive   []int

	oldSockets  map[string]bool
	connections map[agentreport.Connection]int // index in found
	found       []agentreport.Connection
	truncated   bool
}

type tracked struct {
	agentreport.Process
}

func newTracker(proc string, all bool) *tracker {
	t := &tracker{
		proc:        proc,
		all:         all,
		ignored:     make(map[int]bool),
		known:       make(map[int]*tracked),
		oldSockets:  make(map[string]bool),
		connections: make(map[agentreport.Connection]int),
	}
	for _, pid := range t.pids() {
		t.ignored[pid] = true
	}
	for _, s := range t.sockets() {
		t.oldSockets[s.key] = true
	}
	return t
}

// begin adds the first process, which may end before anyone looks at it.
func (t *tracker) begin(pid int, command string) {
	t.root = pid
	process := &tracked{agentreport.Process{PID: pid, PPID: os.Getpid(), Command: command}}
	t.known[pid] = process
	t.order = append(t.order, process)
}

// poll records what is new and returns how many processes of the sample live.
func (t *tracker) poll() int {
	t.alive = t.alive[:0]
	stats := make(map[int]procStat)
	for _, pid := range t.pids() {
		if t.ignored[pid] {
			continue
		}
		if stat, ok := t.stat(pid); ok {
			stats[pid] = stat
		}
	}
	// A child can have a lower number than its parent, so look until nothing
	// is added.
	for added := true; added; {
		added = false
		for pid, stat := range stats {
			if t.known[pid] == nil && t.belongs(stat) {
				t.add(pid, stat)
				added = true
			}
		}
	}
	for pid, stat := range stats {
		process := t.known[pid]
		if process == nil || stat.state == 'Z' || stat.state == 'X' {
			continue
		}
		t.alive = append(t.alive, pid)
		// The command changes when a new process executes its program.
		if command := t.command(pid); command != "" {
			process.Command = command
		}
	}
	t.pollConnections()
	return len(t.alive)
}

func (t *tracker) belongs(stat procStat) bool {
	return t.all || stat.group == t.root ||
		t.known[stat.parent] != nil || t.known[stat.session] != nil
}

func (t *tracker) add(pid int, stat procStat) {
	process := &tracked{agentreport.Process{PID: pid, PPID: stat.parent, Command: "[" + stat.name + "]"}}
	t.known[pid] = process
	if len(t.order) < agentreport.MaxProcesses {
		t.order = append(t.order, process)
	} else {
		t.truncated = true
	}
}

// kill ends the living processes and returns how many there were.
func (t *tracker) kill() int {
	alive := t.poll()
	for _, pid := range t.alive {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return alive
}

func (t *tracker) fill(report *agentreport.Report) {
	for _, process := range t.order {
		process.Command = agentreport.Clean(process.Command, agentreport.MaxCommandBytes)
		report.Processes = append(report.Processes, process.Process)
	}
	report.Connections = t.found
	report.Truncated = report.Truncated || t.truncated
}

func (t *tracker) pids() []int {
	dir, err := os.Open(t.proc)
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(-1)
	var pids []int
	for _, name := range names {
		if pid, err := strconv.Atoi(name); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

type procStat struct {
	name                   string
	state                  byte
	parent, group, session int
}

func (t *tracker) stat(pid int) (procStat, bool) {
	return parseStat(t.read(strconv.Itoa(pid), "stat"))
}

// parseStat reads "pid (name) state ppid pgrp session ...". The name can
// contain spaces and parentheses.
func parseStat(data []byte) (procStat, bool) {
	open, end := bytes.IndexByte(data, '('), bytes.LastIndexByte(data, ')')
	if open < 0 || end < open {
		return procStat{}, false
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 4 || len(fields[0]) != 1 {
		return procStat{}, false
	}
	stat := procStat{name: string(data[open+1 : end]), state: fields[0][0]}
	for i, target := range []*int{&stat.parent, &stat.group, &stat.session} {
		value, err := strconv.Atoi(fields[i+1])
		if err != nil {
			return procStat{}, false
		}
		*target = max(value, 0)
	}
	return stat, true
}

func (t *tracker) command(pid int) string {
	data := t.read(strconv.Itoa(pid), "cmdline")
	data = data[:min(len(data), agentreport.MaxCommandBytes)]
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}

func (t *tracker) read(elements ...string) []byte {
	file, err := os.Open(filepath.Join(append([]string{t.proc}, elements...)...))
	if err != nil {
		return nil
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxProcFileBytes))
	if err != nil {
		return nil // the process ended
	}
	return data
}

// socket is a line of /proc/net with a remote address.
type socket struct {
	key        string // local and remote address
	inode      string
	connection agentreport.Connection
}

func (t *tracker) sockets() []socket {
	var sockets []socket
	for _, table := range []struct{ file, protocol string }{
		{"tcp", agentreport.ProtocolTCP}, {"tcp6", agentreport.ProtocolTCP},
		{"udp", agentreport.ProtocolUDP}, {"udp6", agentreport.ProtocolUDP},
	} {
		sockets = append(sockets, parseSockets(t.read("self", "net", table.file), table.protocol)...)
	}
	return sockets
}

func parseSockets(data []byte, protocol string) []socket {
	var sockets []socket
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		remote, ok := parseAddress(fields[2])
		if !ok || remote.Port() == 0 {
			continue // the header, a listener or an unconnected socket
		}
		state := agentreport.StateEstablished
		// SYN_SENT and CLOSE. UDP has no handshake that would show an answer.
		if fields[3] == "02" || fields[3] == "07" || protocol == agentreport.ProtocolUDP {
			state = agentreport.StateAttempted
		}
		sockets = append(sockets, socket{
			key:   protocol + fields[1] + fields[2],
			inode: fields[9],
			connection: agentreport.Connection{
				Protocol: protocol, Address: remote.Addr().String(), Port: int(remote.Port()), State: state,
			},
		})
	}
	return sockets
}

// parseAddress reads an address of /proc/net, such as "0100007F:0050": 32-bit
// words in the byte order of the machine.
func parseAddress(text string) (netip.AddrPort, bool) {
	host, portText, ok := strings.Cut(text, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(portText, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(raw); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(raw[i:]))
	}
	addr, _ := netip.AddrFromSlice(raw)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

func (t *tracker) pollConnections() {
	var owners map[string]int
	for _, s := range t.sockets() {
		if t.oldSockets[s.key] {
			continue
		}
		if owners == nil {
			owners = t.socketOwners()
		}
		pid, owned := owners[s.inode]
		if !owned && !t.all {
			continue // another program on this machine
		}
		// The same destination is reported once.
		key := s.connection
		key.State = ""
		index, seen := t.connections[key]
		switch {
		case seen:
			if s.connection.State == agentreport.StateEstablished {
				t.found[index].State = agentreport.StateEstablished
			}
		case len(t.found) >= agentreport.MaxConnections:
			t.truncated = true
		default:
			s.connection.PID = pid
			t.connections[key] = len(t.found)
			t.found = append(t.found, s.connection)
		}
	}
}

// socketOwners maps the socket inodes of the living processes to their PIDs.
func (t *tracker) socketOwners() map[string]int {
	owners := make(map[string]int)
	for _, pid := range t.alive {
		dir := filepath.Join(t.proc, strconv.Itoa(pid), "fd")
		handle, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := handle.Readdirnames(maxOpenFiles)
		handle.Close()
		for _, name := range names {
			target, err := os.Readlink(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(target, "socket:["); ok {
				owners[strings.TrimSuffix(inode, "]")] = pid
			}
		}
	}
	return owners
}

// maxOpenFiles limits how many open files of one process are looked at.
const maxOpenFiles = 4096
