package shell

import (
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
)

// A player follows a script the way a shell would, and works out what the client
// sees. It runs nothing: every program is either known here, such as "chmod" and
// "wget", or makes the outcome unknown. Three rules keep it honest:
//
//   - A value or result that is not known stays unknown. A part of the script
//     that depends on it may only do what nobody sees.
//   - A script with anything else is given up, and changes nothing.
//   - Everything it does costs a part of a budget, so that a hostile script ends
//     soon.

// Limits of a player.
const (
	// maxWork is the budget of one command, whoever plays it how often. A unit
	// stands for about 50 nanoseconds.
	maxWork = 400_000
	// maxPlayers is how many scripts are played at the same time, and
	// maxPlayersPerSource how many of them for one address. Nobody waits: any
	// other one counts as not understood.
	maxPlayers          = 16
	maxPlayersPerSource = 3

	maxSteps       = 4096
	maxTexts       = 4 // scripts in scripts, as in "sh -c"
	maxFetches     = 8
	maxEdits       = 64
	maxPlayedBytes = 64 << 10
	maxValueBytes  = 8 << 10
	// maxDelay is far below the time that a model may take.
	maxDelay = 6 * time.Second
)

// places counts the scripts that are played now.
type places struct {
	mu       sync.Mutex
	used     int
	bySource map[string]int
}

var players = places{bySource: make(map[string]int)}

func (p *places) take(source string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used >= maxPlayers || p.bySource[source] >= maxPlayersPerSource {
		return false
	}
	p.used++
	p.bySource[source]++
	return true
}

func (p *places) free(source string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used--
	if p.bySource[source]--; p.bySource[source] <= 0 {
		delete(p.bySource, source)
	}
}

// budget counts what one command costs. Nil has no limit.
type budget struct{ used int }

// spend reports whether there is something left after units.
func (b *budget) spend(units int) bool {
	if b == nil {
		return true
	}
	b.used += units
	return b.used <= maxWork
}

// textWork is what it costs to go through a text once.
func textWork(length int) int { return 2 + length/16 }

// value is a text that a shell works with. Text is only complete when known is
// set. Otherwise it has the known pieces.
type value struct {
	text  string
	known bool
	// fetched is set for the content of a download, which nobody has.
	fetched bool
	// open is set when it stands for any number of words, as "*" does.
	open bool
}

func textValue(text string) value { return value{text: text, known: true} }

// status is the outcome of a command.
type status int

const (
	succeeded status = iota
	failed
	unsure
)

func statusOf(ok bool) status {
	if ok {
		return succeeded
	}
	return failed
}

func (s status) not() status {
	switch s {
	case succeeded:
		return failed
	case failed:
		return succeeded
	}
	return unsure
}

// sink is where an output goes: to the client, into a text or into a file.
// Without any of them it disappears.
type sink struct {
	client bool
	// errors is set for the error stream of the client.
	errors bool
	kept   *strings.Builder
	file   string
	// appends is set when the file keeps what it had.
	appends bool
	// unknown is set after something that nobody knows went there.
	unknown, fetched bool
}

// source is where an input comes from.
type source struct {
	lines          []string
	known, fetched bool
	// size is that of a download, and 0 when it is not known.
	size int
}

func sourceOf(text string) *source {
	if text == "" {
		return &source{known: true}
	}
	return &source{known: true, lines: strings.Split(strings.TrimSuffix(text, "\n"), "\n")}
}

func (s *sink) source() *source {
	if s.unknown {
		return &source{fetched: s.fetched}
	}
	return sourceOf(s.kept.String())
}

// streams are those of a command. in is nil for the input of the client.
type streams struct {
	in       *source
	out, err *sink
}

type flow int

const (
	continues flow = iota
	breaksLoop
	continuesLoop
	exits
)

type player struct {
	s    Session
	now  time.Time
	last bool // nothing else can answer
	// downloads is set when the script has a download. A test of something that
	// nobody has seen then fails instead of ending the attempt.
	downloads bool

	nowhere *sink
	output  []byte
	// errors are the parts of output that went to the error stream, from the
	// first to the second index.
	errors [][2]int
	notice string // of a program that started in the background
	waited time.Duration

	steps, texts, fetches, loops, shells, background int

	// previous is "$?", and captured the status of the last "$(...)". code is
	// the number behind the last failed.
	previous, captured status
	code               int
	flow               flow
	levels             int // of "break 2"

	// unclear gives the script up. unsteady gives up only the innermost loop,
	// which may then still be one that nobody sees anything of.
	unclear, unsteady bool
	// renamed is set after a variable changed.
	renamed bool
}

// play answers a script. The session is unchanged when it cannot.
func (s *Session) play(c *Command, now time.Time, last bool) (string, bool) {
	downloads := c.Downloads()
	if s.files == nil || !PlainUser(s.user) || s.foreign && !downloads || !c.work.spend(0) {
		return "", false
	}
	source := s.source
	if !players.take(source) {
		return "", false
	}
	defer players.free(source) // also after a panic
	parsed := parseScript(c.text)
	if parsed == nil || len(parsed.chains) == 0 {
		return "", false
	}
	p := &player{s: *s, now: now, last: last, downloads: downloads, nowhere: &sink{}, previous: unsure}
	p.s.variables = maps.Clone(s.variables)
	p.s.lost = false // the prompt shows the directory
	p.s.work = &c.work
	result := p.run(parsed, streams{out: &sink{client: true}, err: &sink{client: true, errors: true}})
	if p.unclear || p.unsteady || !c.work.spend(0) {
		return "", false
	}

	next := p.s
	next.work = nil
	if next.forgot {
		s.files.forget(s.owner, func(file) bool { return true })
	}
	next.save(next.edits)
	next.edits, next.forgot = nil, false
	next.lost = s.lost && next.directory == s.directory
	next.delay = min(p.waited, maxDelay)
	next.result = &Result{Pieces: p.pieces()}
	if result == failed {
		next.result.Status = p.code
	}
	if p.renamed {
		next.generation = generations.Add(1)
	}
	*s = next

	output := string(p.output)
	if output != "\n" && !strings.HasSuffix(output, "\n\n") {
		output = strings.TrimSuffix(output, "\n")
	}
	return output, true
}

func (p *player) stopped() bool { return p.unclear || p.unsteady || p.flow != continues }

// giveUp makes the script unclear.
func (p *player) giveUp() status {
	p.unclear = true
	return unsure
}

// spend takes units from the budget, and gives up when nothing is left.
func (p *player) spend(units int) bool {
	if !p.s.work.spend(units) {
		p.giveUp()
		return false
	}
	return true
}

// fail ends a program with an exit status.
func (p *player) fail(code int) status {
	p.code = code
	return failed
}

// pieces splits the output by stream.
func (p *player) pieces() []Piece {
	var pieces []Piece
	add := func(text []byte, isError bool) {
		switch last := len(pieces) - 1; {
		case len(text) == 0:
		case last >= 0 && pieces[last].Error == isError:
			pieces[last].Text += string(text)
		default:
			pieces = append(pieces, Piece{Text: string(text), Error: isError})
		}
	}
	at := 0
	for _, part := range p.errors {
		add(p.output[at:part[0]], false)
		add(p.output[part[0]:part[1]], true)
		at = part[1]
	}
	add(p.output[at:], false)
	return pieces
}

func (p *player) print(to *sink, text string) {
	p.spend(textWork(len(text)))
	switch {
	case text == "":
	case to.client:
		if to.errors {
			start := len(p.output)
			p.errors = append(p.errors, [2]int{start, start + len(text)})
		}
		if p.output = append(p.output, text...); len(p.output) > maxPlayedBytes {
			p.giveUp()
		}
	case to.kept != nil:
		if to.kept.Len()+len(text) > maxValueBytes {
			to.unknown = true
			return
		}
		to.kept.WriteString(text)
	}
}

// printUnknown stands for an output that nobody knows.
func (p *player) printUnknown(to *sink, fetched bool) {
	if to.client {
		p.giveUp()
		return
	}
	to.unknown, to.fetched = true, to.fetched || fetched
}

func (p *player) run(list *script, io streams) status {
	result := succeeded
	if list == nil {
		return result
	}
	for i := range list.chains {
		if p.stopped() {
			return result // that of "exit", for example
		}
		if list.chains[i].background {
			result = p.runBackground(&list.chains[i], io)
		} else {
			result = p.runChain(&list.chains[i], io)
		}
	}
	return result
}

func (p *player) runChain(c *chain, io streams) status {
	result := p.runPipeline(&c.pipelines[0], io)
	for i, operator := range c.operators {
		if p.stopped() {
			return result
		}
		switch {
		case result == unsure:
			p.maybe(io, &script{chains: []chain{{pipelines: c.pipelines[i+1 : i+2]}}})
		case (operator == "&&") == (result == succeeded):
			result = p.runPipeline(&c.pipelines[i+1], io)
		}
	}
	return result
}

// runBackground starts a job. What it would show later is not known now.
func (p *player) runBackground(c *chain, io streams) status {
	before, waited, notice := len(p.output), p.waited, p.notice
	p.notice = ""
	p.background++
	p.inShell(func() { p.runChain(c, io) })
	p.background--
	if p.stopped() || len(p.output) != before {
		return p.giveUp()
	}
	if p.s.interactive && p.shells == 0 {
		p.print(io.err, p.s.startedJob(p.now)+p.notice)
	}
	p.waited, p.notice = waited, notice
	return succeeded
}

// inShell calls run in a shell of its own, which only shares the files.
func (p *player) inShell(run func()) {
	outer, loops := p.s, p.loops
	p.spend(8 + len(p.s.variables))
	p.s.variables = maps.Clone(p.s.variables)
	p.shells++
	p.loops = 0
	run()
	p.loops = loops
	p.shells--
	outer.edits, outer.forgot = p.s.edits, p.s.forgot
	p.s = outer
	p.flow, p.levels = continues, 0
}

func (p *player) runPipeline(line *pipeline, io streams) status {
	var result status
	if len(line.nodes) == 1 {
		result = p.runNode(line.nodes[0], io)
	} else {
		for i, n := range line.nodes {
			own, piped := io, &sink{kept: &strings.Builder{}}
			if i < len(line.nodes)-1 {
				own.out = piped
			}
			p.inShell(func() { result = p.runNode(n, own) })
			if p.stopped() {
				return unsure
			}
			p.spend(piped.kept.Len() / 2) // up to one line for each two bytes
			io.in = piped.source()
		}
	}
	if line.negated && !p.stopped() {
		if result = result.not(); result == failed {
			p.code = 1
		}
	}
	p.previous = result
	return result
}

func (p *player) runNode(n *node, io streams) status {
	if p.steps++; p.steps > maxSteps || !p.spend(16) {
		return p.giveUp()
	}
	if n.kind == simpleNode {
		return p.runSimple(n, io)
	}
	io, ok := p.open(n.redirects, io)
	if !ok {
		return p.fail(1)
	}
	switch n.kind {
	case ifNode:
		condition := p.run(n.condition, io)
		switch {
		case p.stopped():
			return unsure
		case condition == succeeded:
			return p.run(n.body, io)
		case condition == failed:
			return p.run(n.otherwise, io)
		}
		p.maybe(io, n.body, n.otherwise)
		return unsure
	case whileNode:
		return p.runWhile(n, io)
	case forNode:
		return p.runFor(n, io)
	case caseNode:
		return p.runCase(n, io)
	case subshellNode:
		result := unsure
		p.inShell(func() { result = p.run(n.body, io) })
		return result
	}
	return p.run(n.body, io)
}

func (p *player) runWhile(n *node, io streams) status {
	before, result := p.mark(), succeeded
	p.loops++
	for {
		condition := p.run(n.condition, io)
		if p.stopped() {
			break
		}
		if condition == unsure {
			p.unsteady = true
			break
		}
		if (condition == succeeded) == n.until {
			break
		}
		if result = p.run(n.body, io); p.leavesLoop() {
			break
		}
	}
	p.loops--
	return p.settle(n, io, before, result)
}

func (p *player) runFor(n *node, io streams) status {
	var values []value
	for _, w := range n.words {
		values = append(values, p.expand(w, io)...)
		if p.stopped() || len(values) > maxSteps {
			return p.giveUp()
		}
	}
	if slices.ContainsFunc(values, func(v value) bool { return v.open }) && !p.inspect(io, scriptOf(n)).downloads {
		p.maybe(io, scriptOf(n)) // how often is not known
		return unsure
	}
	before, result := p.mark(), succeeded
	p.loops++
	for _, v := range values {
		v.known, v.open = v.known && !v.open, false
		p.set(n.name, v)
		if result = p.run(n.body, io); p.leavesLoop() {
			break
		}
	}
	p.loops--
	return p.settle(n, io, before, result)
}

// leavesLoop handles "break" and "continue" after the body of a loop.
func (p *player) leavesLoop() bool {
	switch {
	case p.unclear, p.unsteady, p.flow == exits:
		return true
	case p.flow == continues:
		return false
	case p.levels > 1 && p.loops > 1:
		p.levels--
		return true
	}
	leaves := p.flow == breaksLoop
	p.flow, p.levels = continues, 0
	return leaves
}

// mark is what a loop that turns out to be unsteady goes back to.
type mark struct {
	s       Session
	output  int
	errors  int
	waited  time.Duration
	fetches int
}

func (p *player) mark() mark {
	p.spend(8 + len(p.s.variables))
	before := mark{p.s, len(p.output), len(p.errors), p.waited, p.fetches}
	before.s.variables = maps.Clone(p.s.variables)
	return before
}

func (p *player) settle(n *node, io streams, before mark, result status) status {
	if p.unclear || !p.unsteady {
		return result
	}
	p.unsteady, p.flow = false, continues
	p.errors = p.errors[:before.errors]
	p.s, p.output, p.waited, p.fetches = before.s, p.output[:before.output], before.waited, before.fetches
	if io.in != nil {
		io.in.known = false
	}
	p.maybe(io, scriptOf(n))
	return unsure
}

func scriptOf(n *node) *script {
	return &script{chains: []chain{{pipelines: []pipeline{{nodes: []*node{n}}}}}}
}

func (p *player) runCase(n *node, io streams) status {
	subject := p.single(n.words[0], io)
	if p.stopped() {
		return unsure
	}
	for _, b := range n.branches {
		for _, w := range b.patterns {
			pattern, ok := p.pattern(w, io)
			if p.stopped() {
				return unsure
			}
			if !ok || !subject.known {
				var bodies []*script
				for _, b := range n.branches {
					bodies = append(bodies, b.body)
				}
				p.maybe(io, bodies...)
				return unsure
			}
			if !p.spend(4 + len(pattern)*len(subject.text)/8) {
				return unsure
			}
			if matches(pattern, subject.text) {
				return p.run(b.body, io)
			}
		}
	}
	return succeeded
}

// open applies redirections. It fails when the shell cannot open a file, and
// the command then does not run.
func (p *player) open(redirects []redirection, io streams) (streams, bool) {
	for _, r := range redirects {
		target := p.single(r.target, io)
		if p.stopped() {
			return io, false
		}
		if !target.known {
			if r.operator != "<" && r.operator != "<<" && r.operator != "<<<" || r.stream != "0" {
				p.giveUp()
				return io, false
			}
			io.in = &source{}
			continue
		}
		switch r.operator {
		case "<":
			if io.in = p.input(target.text, io.err); r.stream != "0" {
				p.giveUp()
			}
			if io.in == nil || p.unclear {
				return io, false
			}
		case "<<", "<<<":
			text := target.text
			if r.operator == "<<<" {
				text += "\n"
			}
			if r.stream != "0" || !p.spend(len(text)/2) {
				p.giveUp()
				return io, false
			}
			io.in = sourceOf(text)
		case ">&", "<&":
			if !p.copyStream(&io, r, target.text) {
				return io, false
			}
		default:
			to := p.create(target.text, io.err)
			if to == nil {
				return io, false
			}
			if to != p.nowhere {
				to.appends = strings.HasSuffix(r.operator, ">>")
			}
			switch {
			case r.operator[0] == '&':
				io.out, io.err = to, to
			case r.stream == "1":
				io.out = to
			case r.stream == "2":
				io.err = to
			default:
				p.giveUp()
				return io, false
			}
		}
	}
	return io, true
}

func (p *player) copyStream(io *streams, r redirection, target string) bool {
	to := p.nowhere
	switch {
	case target == "1":
		to = io.out
	case target == "2":
		to = io.err
	case target == "-" && r.stream == "0":
		io.in = &source{known: true}
		return true
	case target == "-":
	case r.operator == ">&" && r.stream == "1" && !isNumber(target):
		if to = p.create(target, io.err); to == nil {
			return false
		}
		io.err = to
	default:
		p.giveUp()
		return false
	}
	switch r.stream {
	case "1":
		io.out = to
	case "2":
		io.err = to
	default:
		p.giveUp()
		return false
	}
	return true
}

// create opens a file for writing. What gets into it is not known.
func (p *player) create(name string, errors *sink) *sink {
	if name == "/dev/null" {
		return p.nowhere
	}
	full := p.s.full(name)
	reason, sure := p.s.refuses(full)
	switch {
	case isTerminal(name), !sure:
		p.giveUp()
		return nil
	case reason != "":
		p.print(errors, "bash: "+name+": "+reason+"\n")
		return nil
	}
	p.edit(file{path: full, mode: p.s.modeOf(full), modified: p.time(), vague: true, encoded: base64Text{invalid: true}})
	return &sink{file: full}
}

// input opens a file for reading.
func (p *player) input(name string, errors *sink) *source {
	if name == "/dev/null" {
		return &source{known: true}
	}
	full := p.s.full(name)
	text, state := p.read(full)
	switch state {
	case textKnown:
		p.spend(len(text) / 2)
		return sourceOf(text)
	case textFetched:
		f, _ := p.s.lookup(full)
		return &source{fetched: true, size: f.size}
	case textMissing:
		p.print(errors, "bash: "+name+": No such file or directory\n")
		return nil
	}
	return &source{}
}

type textState int

const (
	textUnknown textState = iota
	textKnown
	textFetched
	textMissing
)

// read returns the text of a file.
func (p *player) read(full string) (string, textState) {
	if mountTables[full] {
		if p.s.level < LevelHost {
			return "", textUnknown // the operator may describe another host
		}
		p.spend(mountWork)
		return p.s.host.MountTable(), textKnown
	}
	f, found := p.s.lookup(full)
	switch {
	case !found, f.mode.IsDir(), !f.gone && !p.s.may(f, 0o400):
		return "", textUnknown
	case f.gone:
		return "", textMissing
	case f.fetched:
		return "", textFetched
	case f.hasText:
		return f.text, textKnown
	}
	return "", textUnknown
}

// time is the clock of the host at this point of the script.
func (p *player) time() time.Time { return p.now.Add(p.waited) }

// edit changes a file.
func (p *player) edit(changed file) {
	if len(p.s.edits) >= maxEdits {
		p.giveUp()
		return
	}
	p.s.edits = append(p.s.edits, changed)
}

// set changes a variable. A session keeps a few short ones.
func (p *player) set(name string, v value) {
	p.spend(4 + textWork(len(name)+len(v.text)))
	switch name {
	case "IFS", "HOME", "PWD", "CDPATH", "BASH_ENV", "ENV":
		p.giveUp() // these change what other commands mean
		return
	}
	if _, found := p.s.variables[name]; len(name) > maxNameBytes || !found && len(p.s.variables) >= maxVariables {
		p.s.hazy = true // it is unknown from now on
		return
	}
	if len(v.text) > maxVariableBytes {
		v = value{}
	}
	if p.s.variables == nil {
		p.s.variables = make(map[string]value)
	}
	v.text = strings.Clone(v.text)
	p.s.variables[strings.Clone(name)] = v
	p.renamed = true
}

// variable returns the value of a variable.
func (p *player) variable(name string) value {
	if name == "?" {
		switch p.previous {
		case succeeded:
			return textValue("0")
		case failed:
			return textValue(formatNumber(int64(p.code)))
		}
		return value{}
	}
	if v, found := p.s.variables[name]; found {
		return v
	}
	if p.s.hazy {
		return value{}
	}
	switch name {
	case "HOME":
		return textValue(p.s.home)
	case "PWD":
		return textValue(p.s.directory)
	case "USER", "LOGNAME":
		return textValue(p.s.user)
	}
	if strings.ToLower(name) != name {
		return value{} // it can come from the environment
	}
	return textValue("")
}

// valueOf expands one part of a word.
func (p *player) valueOf(piece part, io streams) value {
	if !p.spend(textWork(len(piece.text))) {
		return value{}
	}
	switch piece.kind {
	case literalPart:
		return textValue(piece.text)
	case variablePart:
		v := p.variable(piece.text)
		if piece.fallback != "" && v.known && v.text == "" {
			return textValue(piece.fallback)
		}
		return v
	case outputPart, filePart:
		return p.capture(piece, io)
	case numberPart:
		return p.calculate(piece.text)
	}
	return value{}
}

// capture returns the output of "$(...)".
func (p *player) capture(piece part, io streams) value {
	kept := &sink{kept: &strings.Builder{}}
	io.out = kept
	p.inShell(func() { p.captured = p.run(piece.script, io) })
	if piece.kind == filePart {
		return value{fetched: kept.fetched} // the name of a pipe
	}
	return value{text: strings.TrimRight(kept.kept.String(), "\n"), known: !kept.unknown, fetched: kept.fetched}
}

// single expands a word that stays one word, as in an assignment.
func (p *player) single(w word, io streams) value {
	joined := value{known: true}
	for i, piece := range w {
		v := p.valueOf(piece, io)
		if i == 0 && piece.kind == literalPart && !piece.quoted {
			v = p.home(v, len(w) == 1)
		}
		joined = joined.with(v)
		if !p.spend(textWork(len(joined.text))) || len(joined.text) > maxValueBytes {
			p.giveUp()
		}
		if p.stopped() {
			return value{}
		}
	}
	return joined
}

func (v value) with(next value) value {
	return value{text: v.text + next.text, known: v.known && next.known, fetched: v.fetched || next.fetched, open: v.open || next.open}
}

// home replaces "~" in front of a word.
func (p *player) home(v value, whole bool) value {
	switch {
	case !strings.HasPrefix(v.text, "~"):
		return v
	case v.text == "~" && whole, strings.HasPrefix(v.text, "~/"):
		return textValue(p.s.home + v.text[1:])
	}
	return value{}
}

const globCharacters = "*?["

// isGlob reports whether an unquoted text can stand for several files.
func isGlob(text string) bool {
	start := strings.IndexByte(text, '[')
	return strings.ContainsAny(text, "*?") || start >= 0 && strings.IndexByte(text[start:], ']') > 1
}

// expand returns the words that a word becomes.
func (p *player) expand(w word, io streams) []value {
	var words []value
	current, started := value{known: true}, false
	end := func() {
		if started {
			words = append(words, current)
		}
		current, started = value{known: true}, false
	}
	for i, piece := range w {
		v := p.valueOf(piece, io)
		if p.stopped() {
			return nil
		}
		if !p.spend(4+textWork(len(current.text)+2*len(v.text))) || len(current.text)+len(v.text) > maxValueBytes || len(words) > maxSteps {
			p.giveUp()
			return nil
		}
		switch {
		case piece.quoted:
		case piece.kind == literalPart:
			if i == 0 {
				v = p.home(v, len(w) == 1)
			}
			if strings.Contains(v.text, "{") && strings.ContainsAny(v.text, ",.") {
				v.known, v.open = false, true
			}
			v.open = v.open || isGlob(v.text)
		case !v.known:
			v.open = true
		default:
			fields := strings.Fields(v.text)
			p.spend(4 * len(fields))
			if v.text != "" && strings.IndexByte(" \t\n", v.text[0]) >= 0 {
				end()
			}
			for j, field := range fields {
				if j > 0 {
					end()
				}
				current = current.with(value{text: field, known: true, open: isGlob(field)})
				started = true
			}
			if len(fields) > 0 && strings.IndexByte(" \t\n", v.text[len(v.text)-1]) >= 0 {
				end()
			}
			continue
		}
		current, started = current.with(v), true
	}
	end()
	return words
}

// pattern returns a word of "case" with a backslash in front of every quoted
// character.
func (p *player) pattern(w word, io streams) (string, bool) {
	var pattern strings.Builder
	for _, piece := range w {
		v := p.valueOf(piece, io)
		if !v.known || !p.spend(2+len(v.text)/8) {
			return "", false
		}
		for i := range len(v.text) {
			if piece.quoted && strings.IndexByte(`*?[]\`, v.text[i]) >= 0 {
				pattern.WriteByte('\\')
			}
			pattern.WriteByte(v.text[i])
		}
	}
	return pattern.String(), pattern.Len() <= maxValueBytes
}

// matches reports whether text fits a pattern of the shell.
func matches(pattern, text string) bool {
	at, star, retry := 0, -1, 0
	for i := 0; i < len(text); {
		if at < len(pattern) {
			if pattern[at] == '*' {
				star, retry = at, i
				at++
				continue
			}
			if size := matchesOne(pattern[at:], text[i]); size > 0 {
				at += size
				i++
				continue
			}
		}
		if star < 0 {
			return false
		}
		retry++
		at, i = star+1, retry
	}
	return strings.Trim(pattern[at:], "*") == ""
}

// matchesOne returns the length of the piece in front of pattern when it stands
// for c, and 0 when it does not.
func matchesOne(pattern string, c byte) int {
	switch pattern[0] {
	case '?':
		return 1
	case '\\':
		if len(pattern) > 1 && pattern[1] == c {
			return 2
		}
		return 0
	case '[':
		inner := pattern[1:min(len(pattern), 64)]
		negated := strings.HasPrefix(inner, "!") || strings.HasPrefix(inner, "^")
		if negated {
			inner = inner[1:]
		}
		if end := strings.IndexByte(inner[min(1, len(inner)):], ']'); end >= 0 {
			set, found := inner[:end+1], false
			for i := 0; i < len(set); i++ {
				if i+2 < len(set) && set[i+1] == '-' {
					found = found || set[i] <= c && c <= set[i+2]
					i += 2
					continue
				}
				found = found || set[i] == c
			}
			if found == negated {
				return 0
			}
			return 2 + len(set) + boolInt(negated)
		}
	}
	return boolInt(pattern[0] == c)
}

func boolInt(is bool) int {
	if is {
		return 1
	}
	return 0
}

// calculate works out "$((...))" with whole numbers.
func (p *player) calculate(expression string) value {
	if len(expression) > maxNameBytes || !p.spend(8+len(expression)) {
		return value{}
	}
	c := &calculation{text: strings.ReplaceAll(expression, "$", ""), p: p, ok: true}
	result := c.sum(0)
	if c.skip(); !c.ok || c.text != "" {
		return value{}
	}
	return textValue(formatNumber(result))
}

type calculation struct {
	text string
	p    *player
	ok   bool
}

func (c *calculation) skip() { c.text = strings.TrimLeft(c.text, " \t") }

// operator returns the next character when it is one of operators.
func (c *calculation) operator(operators string) byte {
	c.skip()
	if c.text == "" || strings.IndexByte(operators, c.text[0]) < 0 {
		return 0
	}
	next := c.text[0]
	c.text = c.text[1:]
	return next
}

func (c *calculation) sum(depth int) int64 {
	left := c.product(depth)
	for c.ok {
		switch c.operator("+-") {
		case '+':
			left += c.product(depth)
		case '-':
			left -= c.product(depth)
		default:
			return left
		}
	}
	return left
}

func (c *calculation) product(depth int) int64 {
	left := c.factor(depth)
	for c.ok {
		operator := c.operator("*/%")
		if operator == 0 {
			return left
		}
		right := c.factor(depth)
		switch {
		case operator == '*':
			left *= right
		case right == 0:
			c.ok = false
		case operator == '/':
			left /= right
		default:
			left %= right
		}
	}
	return left
}

func (c *calculation) factor(depth int) int64 {
	if depth > maxScriptDepth {
		c.ok = false
		return 0
	}
	switch c.operator("(-") {
	case '(':
		inner := c.sum(depth + 1)
		if c.operator(")") == 0 {
			c.ok = false
		}
		return inner
	case '-':
		return -c.factor(depth + 1)
	}
	length := nameLength(c.text)
	text := c.text[:length]
	if length > 0 {
		v := c.p.variable(text)
		c.ok = c.ok && v.known
		if text = strings.TrimSpace(v.text); text == "" {
			text = "0"
		}
	} else {
		length = len(c.text) - len(strings.TrimLeft(c.text, "0123456789"))
		text = c.text[:length]
	}
	c.text = c.text[length:]
	number, ok := parseNumber(text)
	c.ok = c.ok && ok && (len(text) == 1 || text[0] != '0') // not an octal one
	return number
}

// effects is what a part of a script can do.
type effects struct {
	names     []string // of the variables that it sets
	visible   bool     // the client may see something
	moves     bool     // to another directory
	changes   bool     // files
	leaves    bool     // the loop or shell around it
	downloads bool
}

// maybe handles parts of a script that may or may not run, any number of times.
func (p *player) maybe(io streams, parts ...*script) {
	done := p.inspect(io, parts...)
	switch {
	case done.visible, done.moves, done.leaves && p.loops == 0:
		p.giveUp()
		return
	case done.leaves:
		p.unsteady = true
		return
	}
	for _, name := range done.names {
		p.set(name, value{})
	}
	if done.changes {
		p.s.edits, p.s.forgot = nil, true
	}
}

func (p *player) inspect(io streams, parts ...*script) *effects {
	done := &effects{}
	for _, part := range parts {
		p.inspectScript(part, scope{hidden: !io.out.client}, done)
	}
	return done
}

// scope is where a part of a script is.
type scope struct {
	// hidden is set when the client does not see the output.
	hidden bool
	// nested is set in a shell of its own.
	nested bool
	loops  int
}

func (p *player) inspectScript(list *script, in scope, done *effects) {
	if list == nil {
		return
	}
	for _, c := range list.chains {
		done.visible = done.visible || c.background
		for _, line := range c.pipelines {
			for i, n := range line.nodes {
				own := in
				own.hidden = in.hidden || i < len(line.nodes)-1
				own.nested = in.nested || len(line.nodes) > 1
				p.inspectNode(n, own, done)
			}
		}
	}
}

func (p *player) inspectNode(n *node, in scope, done *effects) {
	if p.steps++; p.steps > maxSteps || !p.spend(8) {
		done.visible = true
		return
	}
	for _, r := range n.redirects {
		p.inspectWord(r.target, in, done)
		target, _ := r.target.literal()
		writes := r.operator[0] != '<' && r.operator != ">&"
		done.changes = done.changes || writes && target != "/dev/null"
		done.visible = done.visible || isTerminal(target) || r.operator == ">&" && target != "1" && target != "2" && target != "-"
		switch {
		case writes && r.stream == "1":
			in.hidden = true
		case r.operator == ">&" && r.stream == "1" && target != "1":
			in.hidden = in.hidden && target == "-"
		}
	}
	for _, w := range n.words {
		p.inspectWord(w, in, done)
	}
	for _, a := range n.assigns {
		p.inspectWord(a.value, in, done)
		if !in.nested && len(n.words) == 0 {
			done.names = append(done.names, a.name)
		}
	}
	if n.kind == simpleNode {
		p.inspectProgram(n, in, done)
		return
	}
	if n.kind == forNode && !in.nested {
		done.names = append(done.names, n.name)
	}
	if n.kind == forNode || n.kind == whileNode {
		in.loops++
	}
	if n.kind == subshellNode {
		in.nested, in.loops = true, 0
	}
	p.inspectScript(n.condition, in, done)
	p.inspectScript(n.body, in, done)
	p.inspectScript(n.otherwise, in, done)
	for _, b := range n.branches {
		for _, w := range b.patterns {
			p.inspectWord(w, in, done)
		}
		p.inspectScript(b.body, in, done)
	}
}

func (p *player) inspectWord(w word, in scope, done *effects) {
	p.spend(2 + len(w))
	for _, piece := range w {
		p.inspectScript(piece.script, scope{hidden: true, nested: true}, done)
	}
}

// inspectProgram judges a program by its name and arguments.
func (p *player) inspectProgram(n *node, in scope, done *effects) {
	if len(n.words) == 0 {
		return
	}
	g := &segment{}
	for _, w := range n.words {
		text, ok := w.literal()
		if !ok {
			text = w.start() + "$"
		}
		p.spend(8 + textWork(2*len(text)))
		g.words = append(g.words, text)
	}
	g.resolve()
	done.changes = done.changes || g.changes() && !processPrograms[g.name]
	switch programName(g.words[0]) {
	case "sudo", "doas":
		done.visible = done.visible || p.s.user != "root" // it asks for a password
	case "exec":
		done.visible = true
	}
	switch g.name {
	case "wget", "curl", "tftp", "ftpget":
		done.downloads = done.downloads || g.downloads(0)
		done.visible = true
	case "cd", "pushd", "popd":
		done.moves = done.moves || !in.nested
		done.visible = done.visible || g.name != "cd" || !g.quiet()
	case "break", "continue":
		levels := 1
		if len(g.args) > 0 {
			levels = maxScriptDepth
			if number, ok := parseNumber(g.args[0]); ok && number < maxScriptDepth {
				levels = int(number)
			}
		}
		done.leaves = done.leaves || !in.nested && levels > in.loops
	case "exit", "return":
		done.leaves = done.leaves || !in.nested
	case "read", "export", "unset", "local":
		for _, arg := range g.args {
			name, _, _ := strings.Cut(arg, "=")
			if !in.nested && !strings.HasPrefix(arg, "-") {
				done.names = append(done.names, name)
			}
		}
		done.visible = done.visible || !g.quiet() || g.name == "read" && slices.Contains(g.args, "-p")
	case "let", "eval", "source", ".", "exec", "alias", "sudo", "doas":
		done.visible = true
	case "":
		done.visible = true // the name is not known
	default:
		switch {
		case strings.Contains(g.name, "$"):
			done.visible = true
		case g.quiet(), g.quietly():
		case !in.hidden, !known(g.name) && !builtins[g.name]:
			done.visible = true
		}
	}
}

// processPrograms change no files.
var processPrograms = setOf("kill", "pkill", "killall", "wait", "disown", "sync", "export", "unset", "set", "umask", "let", "local",
	"[[", "echo", "printf", "xargs", "history", "trap")

// quietly reports whether the arguments keep a program from printing.
func (s *segment) quietly() bool {
	switch s.name {
	case "grep", "egrep", "fgrep", "zgrep", "killall":
		return slices.ContainsFunc(s.args, func(arg string) bool {
			return arg == "--quiet" || strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.Contains(arg, "q")
		})
	case "pkill":
		return !slices.Contains(s.args, "-e") && len(s.args) > 0
	case "history":
		return slices.Contains(s.args, "-c")
	case "trap", "ulimit":
		return len(s.args) > 1
	case "xargs":
		for i, arg := range s.args {
			if !strings.HasPrefix(arg, "-") && !isNumber(arg) {
				inner := &segment{name: programName(arg), args: s.args[i+1:]}
				return inner.name != "xargs" && (inner.quiet() || inner.quietly())
			}
		}
	}
	return false
}

// glob returns the known files that a pattern stands for. A pattern in the name
// of a directory is not worked out.
func (p *player) glob(pattern string) ([]file, bool) {
	directory, base := path.Split(p.s.full(pattern))
	if strings.ContainsAny(directory, globCharacters) || base == "" {
		return nil, false
	}
	found := p.s.filesIn(path.Clean(directory))
	return slices.DeleteFunc(found, func(f file) bool {
		name := path.Base(f.path)
		return name[0] == '.' && base[0] != '.' || !matches(base, name)
	}), true
}
