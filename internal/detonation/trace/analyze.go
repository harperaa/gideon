package trace

import (
	"bytes"
	"errors"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/detonation/agentreport"
	"github.com/harperaa/gideon/v3/internal/textscan"
)

// Limits and thresholds that apply when the operator sets none.
const (
	DefaultMaxBytes        = 16 << 20
	DefaultMaxEvents       = 200_000
	DefaultMassFileChanges = 100
	DefaultMassFileWindow  = 10 * time.Second
)

// MaxLineBytes is the longest line that is parsed.
const MaxLineBytes = 64 << 10

// ProtocolUnknown is the Protocol of a connection whose socket was not seen.
const ProtocolUnknown = "unknown"

const (
	maxNotablePerRule = 8
	maxDetailBytes    = 300
	// maxObserved limits each list of a Result.
	maxObserved     = 1000
	maxWritesPerPID = 16
	// maxPipelineGap is how far apart the parts of a pipeline may start.
	maxPipelineGap = 5 * time.Second

	// harnessPath is the agent in the sandbox image.
	harnessPath = "/detonation-agent"
	initPID     = 1
)

// Options limit the analysis. Zero values mean the defaults above.
type Options struct {
	// MaxEvents is how many lines are read.
	MaxEvents int
	// More than MassFileChanges changed files within MassFileWindow raise the
	// alert mass_file_change.
	MassFileChanges int
	MassFileWindow  time.Duration
}

// Summary is the part of a trace that goes into the report. Its text is cleaned
// and defanged, but remains untrusted.
type Summary struct {
	// Events counts the events by class. UnknownClasses and MalformedLines count
	// what was dropped.
	Events         int            `json:"events"`
	Classes        map[string]int `json:"classes,omitempty"`
	UnknownClasses int            `json:"unknownClasses,omitempty"`
	MalformedLines int            `json:"malformedLines,omitempty"`
	// Truncated is set when a limit left something out.
	Truncated   bool   `json:"truncated,omitempty"`
	MaxSeverity string `json:"maxSeverity,omitempty"`
	// Alerts has at most one entry per rule, the most severe first.
	Alerts []Alert `json:"alerts,omitempty"`
	// Notable holds the first events that matched each rule.
	Notable []Notable `json:"notable,omitempty"`
	// RawFile is the name of the raw trace in the report directory.
	RawFile string `json:"rawFile,omitempty"`
}

// Alert is a rule that matched.
type Alert struct {
	Rule     string    `json:"rule"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	Count    int       `json:"count"`
	FirstTs  time.Time `json:"firstTs"`
}

// Notable is an event that matched a rule.
type Notable struct {
	Rule   string    `json:"rule"`
	TS     time.Time `json:"ts"`
	PID    int       `json:"pid"`
	Comm   string    `json:"comm,omitempty"`
	Class  string    `json:"class"`
	Detail string    `json:"detail,omitempty"`
	Result *int64    `json:"result,omitempty"`
}

// Process, File and Connection are what the trace has in common with the report
// of the agent. Unlike the Summary, they are not defanged.
type Process struct {
	PID, PPID int
	Command   string
}

// File is a file that was written to.
type File struct {
	Path  string
	Bytes int64
}

// Connection is a remote address that was contacted.
type Connection struct {
	// Protocol is tcp, udp or unknown.
	Protocol    string
	Address     string
	Port        int
	PID         int
	Established bool
}

// Result is everything that Analyze finds.
type Result struct {
	Summary     Summary
	Processes   []Process
	Files       []File
	Connections []Connection
	// Incomplete is set when not all lines were read. Summary.Truncated is set
	// then too, but also when only a list of the result was full.
	Incomplete bool
}

type fdKey struct{ pid, fd int }

type connectionKey struct {
	protocol, address string
	port              int
}

type alertState struct {
	count    int
	first    time.Time
	severity string
	details  []string
}

type analyzer struct {
	options Options
	result  *Result
	alerts  map[string]*alertState

	// harness is the process of the agent, which the rules leave out. It is 0
	// until it is known and once it can no longer be trusted.
	harness      int
	harnessSeen  bool
	sampleStarts bool // the agent started the sample

	files      map[fdKey]string
	sockets    map[fdKey]string // protocol
	lastSocket map[int]string

	memfd bool
	// Base64 decoders and shells that read their input, by parent.
	decoders, shells map[int]time.Time
	decoderPIDs      map[int]bool
	writes           map[int][]string // paths that a process wrote to
	decoded          map[string]bool

	changed     map[string]bool
	changeTimes []time.Time

	processIndex    map[Process]bool
	fileIndex       map[string]int
	connectionIndex map[connectionKey]int
}

// Analyze reads a trace. It never fails: what it cannot use is counted. cutOff
// tells that data is only the start of the trace.
func Analyze(data []byte, cutOff bool, options Options) *Result {
	if options.MaxEvents <= 0 {
		options.MaxEvents = DefaultMaxEvents
	}
	if options.MassFileChanges <= 0 {
		options.MassFileChanges = DefaultMassFileChanges
	}
	if options.MassFileWindow <= 0 {
		options.MassFileWindow = DefaultMassFileWindow
	}
	a := &analyzer{
		options:         options,
		result:          &Result{Summary: Summary{Classes: make(map[string]int)}, Incomplete: cutOff},
		alerts:          make(map[string]*alertState),
		files:           make(map[fdKey]string),
		sockets:         make(map[fdKey]string),
		lastSocket:      make(map[int]string),
		decoders:        make(map[int]time.Time),
		shells:          make(map[int]time.Time),
		decoderPIDs:     make(map[int]bool),
		writes:          make(map[int][]string),
		decoded:         make(map[string]bool),
		changed:         make(map[string]bool),
		processIndex:    make(map[Process]bool),
		fileIndex:       make(map[string]int),
		connectionIndex: make(map[connectionKey]int),
	}
	summary := &a.result.Summary
	lines := 0
	for len(data) > 0 {
		line, rest, complete := bytes.Cut(data, []byte("\n"))
		data = rest
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if lines++; lines > options.MaxEvents {
			a.result.Incomplete = true
			break
		}
		if len(line) > MaxLineBytes {
			summary.MalformedLines++
			continue
		}
		event, err := parseEvent(line)
		switch {
		case err == nil:
			a.add(event)
		case errors.Is(err, errUnknownClass):
			summary.UnknownClasses++
		case !complete:
			a.result.Incomplete = true // the end of the last line is missing
		default:
			summary.MalformedLines++
		}
	}
	summary.Truncated = summary.Truncated || a.result.Incomplete
	a.finish()
	return a.result
}

func (a *analyzer) add(e *Event) {
	if query := e.asDNSQuery(); query != nil {
		e = query
	}
	a.result.Summary.Events++
	a.result.Summary.Classes[e.Class]++

	e.Path, e.From, e.To = e.absolute(e.Path), e.absolute(e.From), e.absolute(e.To)
	if a.isHarness(e) {
		return
	}
	a.track(e)
	if !a.startsSample(e) {
		for _, r := range rules {
			if r.match == nil {
				continue
			}
			if severity := r.match(a, e); severity != "" {
				a.raise(r.ID, severity, e)
			}
		}
	}
	a.observe(e)
}

// isHarness tells whether an event comes from the agent, which prepares the
// sample and looks at the files afterwards. The agent is found by the first
// execution of its path, which is on the read-only file system of the image. Its
// name would prove nothing, because every process can change its own.
func (a *analyzer) isHarness(e *Event) bool {
	if !a.harnessSeen && e.Class == ClassProcessExec && e.Path == harnessPath && !e.failed() {
		a.harness, a.harnessSeen = e.PID, true
		return true
	}
	if a.harness == 0 {
		return false
	}
	if e.PID == a.harness {
		if e.Class == ClassProcessExec || e.Class == ClassProcessExit {
			a.harness = 0
		}
		return e.Class != ClassProcessExec
	}
	// The sample has the rights of the agent and could make it do its work.
	if (e.Class == ClassPtrace && e.TargetPID == a.harness) ||
		(e.Class == ClassFileOpen && e.opensForWriting() && e.Path == "/proc/"+strconv.Itoa(a.harness)+"/mem") {
		a.harness = 0
	}
	return false
}

// startsSample recognizes the one execution that the agent asked for. It is no
// behavior of the sample.
func (a *analyzer) startsSample(e *Event) bool {
	if a.harness == 0 || a.sampleStarts || e.Class != ClassProcessExec || e.PPID != a.harness {
		return false
	}
	a.sampleStarts = !e.failed()
	return true
}

// track keeps what later events are compared with.
func (a *analyzer) track(e *Event) {
	if e.FD != nil && e.Path == "" && (e.Class == ClassFileRead || e.Class == ClassFileWrite) {
		e.Path = a.files[fdKey{e.PID, *e.FD}]
	}
	switch e.Class {
	case ClassFileOpen:
		if e.Result != nil && *e.Result >= 0 && *e.Result <= math.MaxInt32 {
			key := fdKey{e.PID, int(*e.Result)}
			a.files[key] = e.Path
			delete(a.sockets, key)
		}
	case ClassNetSocket:
		protocol := ProtocolUnknown
		switch kind := strings.ToUpper(e.Type); {
		case strings.Contains(kind, "SOCK_STREAM"):
			protocol = agentreport.ProtocolTCP
		case strings.Contains(kind, "SOCK_DGRAM"):
			protocol = agentreport.ProtocolUDP
		}
		a.lastSocket[e.PID] = protocol
		if e.Result != nil && *e.Result >= 0 && *e.Result <= math.MaxInt32 {
			key := fdKey{e.PID, int(*e.Result)}
			a.sockets[key] = protocol
			delete(a.files, key)
		}
	case ClassMemfdCreate:
		a.memfd = a.memfd || !e.failed()
	case ClassProcessExec:
		if e.decodesBase64() {
			a.decoders[e.PPID] = e.TS
			a.decoderPIDs[e.PID] = true
			// A shell opens the target of a redirection before it executes the
			// decoder.
			for _, name := range a.writes[e.PID] {
				a.decoded[name] = true
			}
		} else {
			delete(a.decoderPIDs, e.PID)
		}
		if e.readsScriptFromInput() {
			a.shells[e.PPID] = e.TS
		}
	case ClassFileRename:
		if a.decoded[e.From] {
			a.decoded[e.To] = true
		}
	}
	if name := e.written(); name != "" && !e.failed() {
		if a.decoderPIDs[e.PID] {
			a.decoded[name] = true
		}
		if known := a.writes[e.PID]; len(known) < maxWritesPerPID && !slices.Contains(known, name) {
			a.writes[e.PID] = append(known, name)
		}
	}
	a.trackChange(e)
}

// written returns the file that an event writes to or opens for that.
func (e *Event) written() string {
	if e.Class == ClassFileWrite || (e.Class == ClassFileOpen && e.opensForWriting()) {
		return e.Path
	}
	return ""
}

// isStoredFile leaves out devices, the views of the kernel and anything that is
// not a path.
func isStoredFile(name string) bool {
	if strings.HasPrefix(name, "/dev/shm/") {
		return true
	}
	return path.IsAbs(name) && !strings.HasPrefix(name, "/dev/") && !strings.HasPrefix(name, "/proc/") &&
		!strings.HasPrefix(name, "/sys/")
}

// trackChange counts each file once for each kind of change.
func (a *analyzer) trackChange(e *Event) {
	key := ""
	switch {
	case e.failed():
	case isStoredFile(e.written()):
		key = "write " + e.Path
	case e.Class == ClassFileUnlink && isStoredFile(e.Path):
		key = "unlink " + e.Path
	case e.Class == ClassFileRename && isStoredFile(e.From):
		key = "rename " + e.From
	}
	if key != "" && !a.changed[key] {
		a.changed[key] = true
		a.changeTimes = append(a.changeTimes, e.TS)
	}
}

func (a *analyzer) raise(rule, severity string, e *Event) {
	state := a.alerts[rule]
	if state == nil {
		state = &alertState{first: e.TS}
		a.alerts[rule] = state
	}
	state.count++
	if e.TS.Before(state.first) {
		state.first = e.TS
	}
	state.severity = moreSevere(state.severity, severity)

	if len(state.details) >= maxNotablePerRule {
		return
	}
	detail := e.describe()
	if slices.Contains(state.details, detail) {
		return
	}
	state.details = append(state.details, detail)
	a.result.Summary.Notable = append(a.result.Summary.Notable, Notable{
		Rule: rule, TS: e.TS.UTC(), PID: e.PID, Comm: safeText(e.Comm, maxCommBytes), Class: e.Class,
		Detail: detail, Result: e.Result,
	})
}

func (a *analyzer) finish() {
	a.findMassChange()
	summary := &a.result.Summary
	for _, r := range rules {
		state := a.alerts[r.ID]
		if state == nil {
			continue
		}
		summary.Alerts = append(summary.Alerts, Alert{
			Rule: r.ID, Severity: state.severity, Title: r.Title, Count: state.count, FirstTs: state.first.UTC(),
		})
		summary.MaxSeverity = moreSevere(summary.MaxSeverity, state.severity)
	}
	slices.SortStableFunc(summary.Alerts, func(x, y Alert) int {
		return slices.Index(severities, y.Severity) - slices.Index(severities, x.Severity)
	})
}

// findMassChange looks for the window with the most changes. The order of the
// lines does not matter.
func (a *analyzer) findMassChange() {
	times := a.changeTimes
	slices.SortFunc(times, time.Time.Compare)
	most, first, from := 0, 0, 0
	for to := range times {
		for times[to].Sub(times[from]) > a.options.MassFileWindow {
			from++
		}
		if count := to - from + 1; count > most {
			most, first = count, from
		}
	}
	if most <= a.options.MassFileChanges {
		return
	}
	a.alerts[RuleMassFileChange] = &alertState{count: most, first: times[first], severity: SeverityHigh}
}

// observe collects what the agent looks for too.
func (a *analyzer) observe(e *Event) {
	switch e.Class {
	case ClassProcessExec:
		if !e.failed() && e.PID != initPID {
			a.addProcess(e)
		}
	case ClassFileWrite, ClassFileOpen:
		if !e.failed() {
			written := int64(0)
			if e.Class == ClassFileWrite {
				written = e.Bytes
			}
			a.addFile(e.written(), written)
		}
	case ClassFileRename:
		if !e.failed() {
			a.addFile(e.To, 0)
		}
	case ClassNetConnect, ClassNetSendto, ClassDNSQuery:
		a.addConnection(e)
	}
}

func (a *analyzer) addProcess(e *Event) {
	command := strings.TrimSpace(strings.Join(e.Argv, " "))
	if command == "" {
		command = e.Path
	}
	// The same steps as in the agent, so that both can be compared.
	process := Process{PID: e.PID, PPID: e.PPID, Command: agentreport.Clean(command, agentreport.MaxCommandBytes)}
	if a.processIndex[process] {
		return
	}
	if len(a.result.Processes) >= maxObserved {
		a.result.Summary.Truncated = true
		return
	}
	a.processIndex[process] = true
	a.result.Processes = append(a.result.Processes, process)
}

func (a *analyzer) addFile(name string, written int64) {
	if !isStoredFile(name) {
		return
	}
	name = agentreport.Clean(name, agentreport.MaxPathBytes)
	index, known := a.fileIndex[name]
	if !known {
		if len(a.result.Files) >= maxObserved {
			a.result.Summary.Truncated = true
			return
		}
		index = len(a.result.Files)
		a.fileIndex[name] = index
		a.result.Files = append(a.result.Files, File{Path: name})
	}
	file := &a.result.Files[index]
	if file.Bytes += written; file.Bytes < 0 {
		file.Bytes = math.MaxInt64
	}
}

func (a *analyzer) addConnection(e *Event) {
	address := e.remote()
	if !address.IsValid() || e.Port == 0 {
		return
	}
	protocol := a.protocol(e)
	key := connectionKey{protocol, address.String(), e.Port}
	index, known := a.connectionIndex[key]
	if !known {
		if len(a.result.Connections) >= maxObserved {
			a.result.Summary.Truncated = true
			return
		}
		index = len(a.result.Connections)
		a.connectionIndex[key] = index
		a.result.Connections = append(a.result.Connections, Connection{
			Protocol: protocol, Address: key.address, Port: e.Port, PID: e.PID,
		})
	}
	// Only TCP has a handshake that shows an answer.
	if e.Class == ClassNetConnect && protocol == agentreport.ProtocolTCP && e.Result != nil && *e.Result == 0 {
		a.result.Connections[index].Established = true
	}
}

func (a *analyzer) protocol(e *Event) string {
	if e.FD != nil {
		if protocol, ok := a.sockets[fdKey{e.PID, *e.FD}]; ok {
			return protocol
		}
	}
	if protocol, ok := a.lastSocket[e.PID]; ok {
		return protocol
	}
	return ProtocolUnknown
}

// describe returns one line about an event that is safe to show.
func (e *Event) describe() string {
	text := ""
	switch e.Class {
	case ClassProcessExec:
		text = e.Path
		if len(e.Argv) > 0 {
			text += ": " + strings.Join(e.Argv, " ")
		}
	case ClassFileRename:
		text = e.From + " -> " + e.To
	case ClassNetConnect, ClassNetSendto, ClassNetBind, ClassNetListen:
		if e.Address != "" {
			text = strings.NewReplacer(".", "[.]", ":", "[:]").Replace(e.Address) + " port " + strconv.Itoa(e.Port)
		}
	case ClassDNSQuery:
		text = strings.ReplaceAll(e.Name, ".", "[.]")
	case ClassMemMapExec, ClassMemProtect:
		text = e.Prot + " " + e.Flags + " " + strconv.FormatInt(e.Length, 10) + " bytes"
	case ClassPtrace:
		text = e.Request + " " + strconv.Itoa(e.TargetPID)
	case ClassModuleLoad:
		text = e.Name + " " + e.Path
	default:
		text = e.Path
	}
	return safeText(strings.TrimSpace(text), maxDetailBytes)
}

// safeText cuts before the patterns run, so that their input is bounded.
func safeText(text string, limit int) string {
	return agentreport.Clean(textscan.Defang(agentreport.Clean(text, limit)), 2*limit)
}
