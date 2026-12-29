package shell

import (
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

func formatNumber(number int64) string { return strconv.FormatInt(number, 10) }

func parseNumber(text string) (int64, bool) {
	number, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	return number, err == nil
}

// textsOf returns the words when all of them are known.
func textsOf(values []value) ([]string, bool) {
	texts := make([]string, len(values))
	for i, v := range values {
		if !v.known || v.open {
			return nil, false
		}
		texts[i] = v.text
	}
	return texts, true
}

// call is a program with its expanded arguments.
type call struct {
	*segment
	values []value // one for each of args
	// texts are the arguments when all are known.
	texts []string
	known bool
	// owns is set when nothing else writes to the output.
	owns bool
}

func (p *player) runSimple(n *node, io streams) status {
	var words []value
	for _, w := range n.words {
		words = append(words, p.expand(w, io)...)
		if p.stopped() {
			return unsure
		}
	}
	if len(words) > maxWords || !p.spend(16+4*len(words)) {
		return p.giveUp()
	}
	if len(words) == 0 {
		return p.assign(n, io)
	}

	g := &segment{}
	for i, v := range words {
		if v.known && strings.Contains(v.text, "://") {
			words[i].open = false // no file has such a name, so the shell keeps the word
		}
		g.words = append(g.words, v.text)
	}
	g.resolve()
	named := len(words) - len(g.args) - 1
	if named < 0 || g.name == "" || !words[named].known || words[named].open {
		return p.giveUp()
	}
	c := &call{segment: g, values: words[named+1:]}
	c.texts, c.known = textsOf(c.values)
	if !p.allows(n, c, words[:named]) {
		return p.giveUp()
	}

	if done, result := p.writeText(n, c, io); done {
		return result
	}
	outer := io.out
	io, ok := p.open(n.redirects, io)
	p.code = 1
	if !ok {
		return failed
	}
	c.owns = io.out != outer
	if n.opaque {
		return unsure
	}
	if g.wrapper == "nohup" && p.s.interactive && io.out.client {
		notice := "nohup: ignoring input and appending output to 'nohup.out'\n"
		if p.background > 0 {
			p.notice += notice
		} else {
			p.print(io.err, notice)
		}
		io.out, io.err = p.nowhere, p.nowhere
	}
	return p.start(c, io)
}

// assign handles a command that only has assignments or redirections.
func (p *player) assign(n *node, io streams) status {
	if len(n.words) > 0 && len(n.redirects) == 0 && len(n.assigns) == 0 {
		return succeeded // a variable without a value
	}
	io, ok := p.open(n.redirects, io)
	if !ok {
		return p.fail(1)
	}
	result := succeeded
	for _, a := range n.assigns {
		v := p.single(a.value, io)
		if p.stopped() {
			return unsure
		}
		if slices.ContainsFunc(a.value, func(piece part) bool { return piece.kind == outputPart }) {
			result = p.captured
		}
		if a.appends {
			v = p.variable(a.name).with(v)
		}
		p.set(a.name, v)
	}
	return result
}

// allows reports whether nothing in front of the program changes what it does.
func (p *player) allows(n *node, c *call, front []value) bool {
	for _, v := range front {
		name := programName(v.text)
		switch {
		case !v.known, name == "exec":
			return false
		case name == "sudo" || name == "doas":
			if p.s.user != "root" || len(c.wrapperOptions) > 0 {
				return false // it asks for a password
			}
		}
	}
	if wrappers[c.name] {
		return false // nothing follows it
	}
	for _, a := range n.assigns {
		switch {
		case a.name == "IFS" && c.name == "read":
			if text, ok := a.value.literal(); !ok || strings.Trim(text, " \t\n") != "" {
				return false
			}
		case a.name == "LANG", strings.HasPrefix(a.name, "LC_"):
		case !strings.Contains(c.name, "/") && !downloaders[c.name]:
			return false
		}
	}
	return true
}

// writeText handles a text that goes to a file, which is then known.
func (p *player) writeText(n *node, c *call, io streams) (done bool, result status) {
	if c.name != "echo" && c.name != "printf" && c.name != "base64" {
		return false, unsure
	}
	g, targets, toFile := *c.segment, make([]string, len(n.redirects)), false
	for i, r := range n.redirects {
		v := p.single(r.target, io)
		if !v.known {
			return true, p.giveUp()
		}
		targets[i] = v.text
		copies := r.operator == ">&" && (v.text == "-" || isNumber(v.text))
		toFile = toFile || r.operator[0] != '<' && !copies && v.text != "/dev/null"
	}
	if !toFile {
		return false, unsure
	}
	for _, v := range c.values {
		p.spend(len(v.text) / 4) // each character counts for base64
	}
	for i, r := range n.redirects {
		target := targets[i]
		switch {
		case r.operator == ">" && r.stream == "2" && target == "/dev/null":
		case (r.operator == ">" || r.operator == ">>") && r.stream == "1" && !isTerminal(target):
			g.toFile, g.output, g.appends = true, target, r.operator == ">>"
			if target != "/dev/null" {
				g.written = append(g.written, target)
			}
		default:
			return p.keepsText(), unsure
		}
	}
	if c.known && len(n.assigns) == 0 {
		g.args = c.texts
		if p.s.write(&Command{}, &g, p.time()) {
			if len(p.s.edits) > maxEdits {
				return true, p.giveUp()
			}
			return true, succeeded
		}
	}
	return p.keepsText(), unsure
}

// keepsText gives up a text that is written in a way that is not followed. In a
// script with a download the file is only unknown.
func (p *player) keepsText() bool {
	if !p.downloads {
		p.giveUp()
	}
	return !p.downloads
}

// start does what a program does.
func (p *player) start(c *call, io streams) status {
	switch c.name {
	case "true", ":":
		return succeeded
	case "false":
		return failed
	case "test", "[", "[[":
		return p.test(c)
	case "cd":
		return p.changeDirectory(c, io)
	case "break", "continue", "exit", "return":
		return p.leave(c)
	case "read":
		return p.readLine(c, io)
	case "export", "unset", "readonly", "declare", "typeset", "local":
		return p.declare(c)
	case "set", "umask":
		return p.setOption(c)
	case "sleep":
		return p.sleep(c)
	case "echo", "printf":
		return p.echo(c, io)
	case "cat":
		return p.cat(c, io)
	case "rm":
		return p.remove(c, io)
	case "chmod":
		return p.changeMode(c, io)
	case "mkdir":
		return p.makeDirectory(c, io)
	case "touch":
		return p.touch(c, io)
	case "mv", "cp":
		return p.move(c, io)
	case "ls":
		return p.list(c, io)
	case "wc":
		if c.known && io.in != nil && io.in.size > 0 && slices.Equal(c.texts, []string{"-c"}) {
			p.print(io.out, strconv.Itoa(io.in.size)+"\n")
			return succeeded
		}
		if text, ok := p.useFiles(c); ok {
			p.print(io.out, text)
			return succeeded
		}
	case "chown", "chgrp", "chattr":
		if p.s.user == "root" && p.onlyKnown(c) {
			return succeeded // the owner is root anyway
		}
	case "command", "which", "type":
		return p.find(c, io)
	case "basename":
		if c.known && len(c.texts) == 1 && c.texts[0] != "" {
			p.print(io.out, path.Base(c.texts[0])+"\n")
			return succeeded
		}
	case "eval":
		return p.evaluate(c, io)
	case "source", ".":
		if len(c.values) == 1 {
			return p.runFile(c, c.values[0], io)
		}
		return p.giveUp()
	case "wget", "curl":
		return p.fetch(c, io)
	}
	if shells[c.name] {
		return p.startShell(c, io)
	}
	if strings.Contains(c.name, "/") {
		return p.execute(c, io)
	}
	return p.startOther(c, io)
}

// startOther handles the programs that nothing is known about but their names.
func (p *player) startOther(c *call, io streams) status {
	if !p.spend(100) {
		return unsure
	}
	if c.known && !p.s.switched {
		if text, ok := p.s.answer(c.segment, p.time(), p.s.level); ok {
			p.print(io.out, text+"\n")
			return succeeded
		}
	}
	if p.readsFetched(c, io) {
		if io.out.client {
			return p.forkError(io)
		}
		p.printUnknown(io.out, true) // a part of the download, or something made of it
		return unsure
	}
	shows := io.err.client
	switch {
	case !known(c.name) && !builtins[c.name] && !shellState[c.name]:
		if !p.downloads || shows && !isPlainPath(c.name) {
			return p.giveUp()
		}
		p.print(io.err, notFound(c.segment)+"\n")
		return p.fail(notFoundExit)
	case c.quietly():
	case c.name == "iptables" || c.name == "ip6tables":
		if p.s.user != "root" && shows || c.known && !p.setsRules(c) {
			return p.giveUp()
		}
	case c.name == "kill":
		// Whether there is such a process is not known.
		if !c.quiet() || shows && c.known {
			return p.giveUp()
		}
	case c.quiet():
		if shows && c.changes() && !processPrograms[c.name] {
			return p.giveUp() // it can fail
		}
	case c.name == "killall" && !shows, c.name == "wait", c.name == "sync":
	default:
		p.printUnknown(io.out, false)
	}
	if c.changes() && !processPrograms[c.name] && !strings.HasPrefix(c.name, "ip") {
		p.s.edits, p.s.forgot = nil, true
	}
	return unsure
}

// setsRules reports whether iptables only changes rules.
func (p *player) setsRules(c *call) bool {
	return slices.ContainsFunc(c.texts, func(arg string) bool {
		return slices.Contains([]string{"-F", "-X", "-Z", "-A", "-I", "-D", "-P", "-N"}, arg)
	}) && !slices.ContainsFunc(c.texts, func(arg string) bool { return strings.HasPrefix(arg, "-L") || arg == "-S" || arg == "-v" })
}

// readsFetched reports whether the program needs the content of a download.
func (p *player) readsFetched(c *call, io streams) bool {
	if io.in != nil && io.in.fetched {
		return readers[c.name]
	}
	return readers[c.name] && slices.ContainsFunc(c.values, func(v value) bool {
		if !v.known || v.text == "" || strings.HasPrefix(v.text, "-") {
			return false
		}
		f, found := p.s.lookup(p.s.full(v.text))
		return found && !f.gone && f.fetched
	})
}

// forkError stands for an output that nobody can make up. The program does not
// start, which contradicts nothing.
func (p *player) forkError(io streams) status {
	p.print(io.err, ForkError+"\n")
	return p.fail(notForked)
}

// onlyKnown reports whether every file after the first operand, which is an
// owner or a flag, is one that the client made.
func (p *player) onlyKnown(c *call) bool {
	files := c.operands()
	if c.name != "chattr" || len(files) > 0 && strings.HasPrefix(files[0], "+") {
		files = files[min(1, len(files)):] // "chattr -i" has an option instead
	}
	return c.known && len(files) > 0 && !slices.ContainsFunc(files, func(name string) bool {
		f, found := p.s.lookup(p.s.full(name))
		return !found || f.gone
	})
}

// useFiles is Session.useFiles for a program of a script.
func (p *player) useFiles(c *call) (string, bool) {
	if !c.known {
		return "", false
	}
	g := &segment{name: c.name, args: c.texts}
	return p.s.useFiles(&Command{segments: []*segment{g}}, g, p.time())
}

func (p *player) changeDirectory(c *call, io streams) status {
	if !c.known {
		return p.giveUp()
	}
	if len(c.texts) == 1 && c.texts[0] == "" {
		return succeeded
	}
	output, ok := p.s.changeDirectory(c.texts)
	switch {
	case !ok && p.downloads && len(c.texts) == 1:
		output = "bash: cd: " + c.texts[0] + ": No such file or directory"
	case !ok:
		return p.giveUp()
	}
	if strings.HasPrefix(output, "bash: cd: ") {
		p.print(io.err, output+"\n")
		return failed
	}
	if output != "" {
		p.print(io.out, output+"\n")
	}
	return succeeded
}

func (p *player) leave(c *call) status {
	switch {
	case c.name == "exit" || c.name == "return":
		p.flow = exits
		if len(c.texts) == 0 {
			return p.previous
		}
		code, ok := parseNumber(c.texts[0])
		if !ok {
			return p.giveUp()
		}
		if code &= 255; code != 0 {
			return p.fail(int(code))
		}
	case p.loops == 0 || !c.known:
		return p.giveUp()
	default:
		p.flow, p.levels = breaksLoop, 1
		if c.name == "continue" {
			p.flow = continuesLoop
		}
		if len(c.texts) > 0 {
			levels, ok := parseNumber(c.texts[0])
			if !ok || levels < 1 {
				return p.giveUp()
			}
			p.levels = maxScriptDepth
			if levels < maxScriptDepth {
				p.levels = int(levels)
			}
		}
	}
	return succeeded
}

// readLine is "read". A line of the client is not waited for.
func (p *player) readLine(c *call, io streams) status {
	if !c.known || io.in == nil {
		return p.giveUp()
	}
	var names []string
	for _, arg := range c.texts {
		switch {
		case arg == "-r", arg == "-s":
		case !isAssignment(arg + "="):
			return p.giveUp()
		default:
			names = append(names, arg)
		}
	}
	if len(names) == 0 {
		names = []string{"REPLY"}
	}
	if !io.in.known {
		for _, name := range names {
			p.set(name, value{})
		}
		return unsure
	}
	line := ""
	result := statusOf(len(io.in.lines) > 0)
	if result == succeeded {
		line, io.in.lines = io.in.lines[0], io.in.lines[1:]
	}
	for i, name := range names {
		p.spend(textWork(len(line)))
		line = strings.TrimLeft(line, " \t")
		field := strings.TrimRight(line, " \t")
		if i < len(names)-1 {
			end := strings.IndexAny(line, " \t")
			if end < 0 {
				end = len(line)
			}
			field, line = line[:end], line[end:]
		}
		p.set(name, textValue(field))
	}
	return result
}

// declare is "export" and the like.
func (p *player) declare(c *call) status {
	if len(c.values) == 0 {
		return p.giveUp() // it shows them
	}
	for _, v := range c.values {
		name, text, assigned := strings.Cut(v.text, "=")
		switch {
		case c.name == "unset" && v.known && (v.text == "-v" || v.text == "-f"):
			continue
		case !isAssignment(name + "="):
			return p.giveUp()
		case c.name == "unset":
			p.set(name, textValue(""))
		case assigned:
			v.text, v.open = text, false
			p.set(name, v)
		case !v.known:
			return p.giveUp()
		}
	}
	return succeeded
}

func (p *player) setOption(c *call) status {
	if !c.known || len(c.texts) == 0 {
		return p.giveUp()
	}
	p.s.options = true
	if c.name == "umask" {
		mask, err := strconv.ParseUint(c.texts[0], 8, 32)
		if err != nil || mask > 0o777 || len(c.texts) > 1 {
			return p.giveUp()
		}
		p.s.mask = fs.FileMode(mask)
		return succeeded
	}
	for _, arg := range c.texts {
		if !strings.HasPrefix(arg, "+") && arg != "-o" && arg != "history" && arg != "-m" {
			return p.giveUp() // it can change what is shown and what runs
		}
	}
	return succeeded
}

func (p *player) sleep(c *call) status {
	if !c.known || len(c.texts) != 1 {
		return p.giveUp()
	}
	seconds, err := strconv.ParseFloat(strings.TrimSuffix(c.texts[0], "s"), 64)
	if err != nil || !(seconds >= 0 && seconds <= maxDelay.Seconds()) { // also for "NaN"
		seconds = maxDelay.Seconds()
	}
	// A download afterwards still needs some time.
	p.waited += min(time.Duration(seconds*float64(time.Second)), max(0, maxDelay-time.Second-p.waited))
	return succeeded
}

func (p *player) echo(c *call, io streams) status {
	text, ok := "", c.known
	if ok {
		g := *c.segment
		g.args = c.texts
		text, ok = literal(&Command{}, &g)
	}
	if !ok {
		p.printUnknown(io.out, false)
		return succeeded
	}
	p.print(io.out, text)
	return succeeded
}

func (p *player) cat(c *call, io streams) status {
	if len(c.values) == 0 {
		if io.in == nil {
			return p.giveUp()
		}
		if !io.in.known {
			return p.show("", io.in.fetched, io)
		}
		text := ""
		if len(io.in.lines) > 0 && p.spend(len(io.in.lines)) {
			text = strings.Join(io.in.lines, "\n") + "\n"
		}
		if c.owns && io.out.file != "" && !io.out.appends {
			p.fill(io.out.file, text)
		}
		p.print(io.out, text)
		return succeeded
	}
	result := succeeded
	for _, v := range c.values {
		if !v.known || v.open || strings.HasPrefix(v.text, "-") {
			p.printUnknown(io.out, false)
			return unsure
		}
		full := p.s.full(v.text)
		text, state := p.read(full)
		switch state {
		case textKnown:
			p.print(io.out, text)
		case textMissing:
			p.print(io.err, "cat: "+v.text+": No such file or directory\n")
			result = failed
		case textFetched:
			if io.out.file != "" && len(c.values) == 1 && !io.out.appends {
				p.copyFile(full, io.out.file)
				continue
			}
			return p.show(full, true, io)
		default:
			p.printUnknown(io.out, false)
			return unsure
		}
	}
	return result
}

// show stands for a text that is not known here.
func (p *player) show(full string, fetched bool, io streams) status {
	if fetched && io.out.client {
		return p.forkError(io)
	}
	p.printUnknown(io.out, fetched)
	if fetched {
		return succeeded
	}
	return unsure
}

// fill gives a file that was just opened its text.
func (p *player) fill(full, text string) {
	f, found := p.s.lookup(full)
	if !found || !p.spend(len(text)/4) {
		return
	}
	f.setText(text)
	f.vague = false
	p.edit(f)
}

// copyFile gives target the content of the file at full. The mode stays.
func (p *player) copyFile(full, target string) {
	copied, found := p.s.lookup(full)
	if !found || full == target {
		return
	}
	copied.path, copied.mode, copied.modified = target, p.s.modeOf(target), p.time()
	p.edit(copied)
}

// options splits the arguments when every option is one of allowed.
func (c *call) options(allowed string) (options string, operands []value, ok bool) {
	for i, v := range c.values {
		switch {
		case v.known && v.text == "--":
			return options, append(operands, c.values[i+1:]...), true
		case !strings.HasPrefix(v.text, "-") || v.text == "-":
			operands = append(operands, v)
		case !v.known || strings.Trim(v.text[1:], allowed) != "":
			return "", nil, false
		default:
			options += v.text[1:]
		}
	}
	return options, operands, true
}

func (p *player) remove(c *call, io streams) status {
	options, operands, ok := c.options("rRf")
	force, recursive := strings.Contains(options, "f"), strings.ContainsAny(options, "rR")
	if !ok || len(operands) == 0 && !force {
		return p.giveUp()
	}
	shows, result := io.err.client, succeeded
	for _, v := range operands {
		if !v.known {
			if !force && shows {
				return p.giveUp()
			}
			p.s.edits, p.s.forgot = nil, true
			continue
		}
		if v.open {
			if !force && shows || !p.removeAll(v.text, recursive, shows) {
				return p.giveUp()
			}
			continue
		}
		full := p.s.full(v.text)
		if v.text == "" || full == "/" || directories[full] || full == p.s.home || full == "/root" ||
			strings.HasPrefix(p.s.directory+"/", full+"/") {
			return p.giveUp()
		}
		f, found := p.s.lookup(full)
		switch {
		case found && f.gone && force:
			continue
		case found && f.gone:
			p.print(io.err, "rm: cannot remove '"+v.text+"': No such file or directory\n")
			result = failed
			continue
		case found && f.mode.IsDir() && !recursive:
			p.print(io.err, "rm: cannot remove '"+v.text+"': Is a directory\n")
			result = failed
			continue
		case found:
		case shows && (!force || p.s.user != "root" && isSystemPath(full)):
			return p.giveUp()
		}
		p.markGone(full)
	}
	return result
}

// markGone removes a file or directory with all that is in it.
func (p *player) markGone(full string) {
	for name, f := range p.s.allFiles() {
		if !f.gone && strings.HasPrefix(name, full+"/") {
			p.edit(file{path: name, gone: true, modified: p.time()})
		}
	}
	p.edit(file{path: full, gone: true, modified: p.time()})
}

// removeAll removes what a pattern stands for. After "rm -rf /tmp/*" nothing but
// hidden files can be left there. The files of others that the user may not
// remove were never shown here.
func (p *player) removeAll(pattern string, recursive, shows bool) bool {
	found, ok := p.glob(pattern)
	if !ok {
		return false
	}
	for _, f := range found {
		if f.mode.IsDir() && !recursive {
			return false
		}
		p.markGone(f.path)
	}
	directory := path.Dir(p.s.full(pattern))
	if directory == "/" || directory == "/proc" || directory == "/sys" || directory == "/dev" || shows && !p.s.mayWrite(directory) {
		return false // a part of it cannot be removed
	}
	if exists, _ := p.s.isDirectory(directory); path.Base(pattern) == "*" && recursive && exists && p.s.mayWrite(directory) {
		mode := fs.ModeDir | 0o755
		if openDirectories[directory] {
			mode = fs.ModeDir | fs.ModeSticky | 0o777
		}
		p.edit(file{path: directory, mode: mode, modified: p.time(), whole: true})
	}
	return true
}

func (p *player) changeMode(c *call, io streams) status {
	var operands []value
	for _, v := range c.values {
		if v.text == "-R" && p.downloads {
			continue
		}
		operands = append(operands, v)
	}
	if len(operands) < 2 || !operands[0].known {
		return p.giveUp()
	}
	change, result := operands[0].text, succeeded
	if _, ok := newMode(change, 0); !ok {
		return p.giveUp()
	}
	for _, v := range operands[1:] {
		if !v.known {
			return p.giveUp()
		}
		if v.open {
			found, ok := p.glob(v.text)
			if !ok || len(found) == 0 && !p.downloads {
				return p.giveUp()
			}
			for _, f := range found {
				f.mode, _ = newMode(change, f.mode)
				p.edit(f)
			}
			continue
		}
		full := p.s.full(v.text)
		f, found := p.s.lookup(full)
		exists, _ := p.s.isDirectory(full)
		switch {
		case strings.HasPrefix(v.text, "-"):
			return p.giveUp()
		case found && !f.gone:
			f.mode, _ = newMode(change, f.mode)
			p.edit(f)
		case !found && exists && (p.s.user == "root" || full == p.s.home):
		case !found && exists:
			p.print(io.err, "chmod: changing permissions of '"+v.text+"': Operation not permitted\n")
			result = failed
		case found || p.downloads:
			p.print(io.err, "chmod: cannot access '"+v.text+"': No such file or directory\n")
			result = failed
		case io.err.client:
			return p.giveUp()
		default:
			result = unsure
		}
	}
	return result
}

func (p *player) makeDirectory(c *call, io streams) status {
	options, operands, ok := c.options("p")
	names, known := textsOf(operands)
	if !ok || !known || len(names) == 0 {
		return p.giveUp()
	}
	parents, result := options != "", succeeded
	for _, name := range names {
		if reason, ok := p.makeOne(p.s.full(name), parents, 0); !ok {
			return p.giveUp()
		} else if reason != "" {
			p.print(io.err, "mkdir: cannot create directory '"+name+"': "+reason+"\n")
			result = failed
		}
	}
	return result
}

// makeOne creates a directory, with the ones above it when parents is set.
func (p *player) makeOne(full string, parents bool, depth int) (reason string, ok bool) {
	if exists, _ := p.s.isDirectory(full); exists {
		if parents {
			return "", true
		}
		return "File exists", true
	}
	if f, found := p.s.lookup(full); found && !f.gone {
		return "File exists", true
	}
	above := path.Dir(full)
	if exists, _ := p.s.isDirectory(above); !exists && parents {
		if depth > maxScriptDepth {
			return "", false
		}
		if reason, ok := p.makeOne(above, true, depth+1); reason != "" || !ok {
			return reason, ok
		}
	}
	if reason, ok := p.s.refuses(full); reason != "" || !ok {
		return reason, ok
	}
	// Without a sure answer it can exist already, and then have files in it.
	_, sure := p.s.isDirectory(full)
	p.edit(file{path: full, mode: fs.ModeDir | 0o777&^p.s.mask, modified: p.time(), whole: sure || p.downloads})
	return "", true
}

func (p *player) touch(c *call, io streams) status {
	names, ok := textsOf(c.values)
	if !ok || len(names) == 0 {
		return p.giveUp()
	}
	result := succeeded
	for _, name := range names {
		full := p.s.full(name)
		reason, sure := p.s.refuses(full)
		if exists, _ := p.s.isDirectory(full); exists {
			reason = ""
			if !p.s.mayWrite(full) {
				reason = "Permission denied"
			}
		}
		switch f, found := p.s.lookup(full); {
		case strings.HasPrefix(name, "-"), !sure:
			return p.giveUp()
		case reason != "":
			p.print(io.err, "touch: cannot touch '"+name+"': "+reason+"\n")
			result = failed
		case found && !f.gone:
			f.modified = p.time()
			p.edit(f)
		case !p.last && !p.downloads && !p.inScript():
			return p.giveUp() // the model may have shown the file before
		default:
			p.edit(file{path: full, mode: p.s.modeOf(full), modified: p.time(), hasText: true})
		}
	}
	return result
}

// inScript reports whether the command is more than one program.
func (p *player) inScript() bool { return p.steps > 1 }

// move is "mv" and "cp" of one known file.
func (p *player) move(c *call, io streams) status {
	_, operands, ok := c.options("fpr")
	names, known := textsOf(operands)
	if !ok || !known || len(names) != 2 {
		return p.moveUnknown(io)
	}
	source, target := p.s.full(names[0]), p.s.full(names[1])
	f, found := p.s.lookup(source)
	if exists, _ := p.s.isDirectory(target); exists {
		target = path.Join(target, path.Base(source))
	}
	reason, sure := p.s.refuses(target)
	if !found || f.gone || f.mode.IsDir() || !sure || reason != "" || source == target {
		return p.moveUnknown(io)
	}
	moved := f
	moved.path = target
	if c.name == "cp" {
		moved.modified = p.time()
	} else {
		p.edit(file{path: source, gone: true, modified: p.time()})
	}
	p.edit(moved)
	return succeeded
}

// moveUnknown handles files that are not known, when nobody sees an error.
func (p *player) moveUnknown(io streams) status {
	if io.err.client {
		return p.giveUp()
	}
	p.s.edits, p.s.forgot = nil, true
	return unsure
}

// list is "ls" of known files, or of a directory when all of its files are
// known. As a last resort it shows the known ones.
func (p *player) list(c *call, io streams) status {
	options, operands, ok := c.options("laAh1")
	names, known := textsOf(operands)
	if !ok || !known || len(names) > 1 {
		return p.listFiles(c, io)
	}
	name := "."
	if len(names) == 1 {
		name = names[0]
	}
	full := p.s.full(name)
	exists, sure := p.s.isDirectory(full)
	above, _ := p.s.lookup(full)
	hidden := strings.ContainsAny(options, "aA")
	found := p.s.filesIn(full)
	switch {
	case !exists:
		if f, ok := p.s.lookup(full); sure && (!ok || f.gone) {
			p.print(io.err, "ls: cannot access '"+name+"': No such file or directory\n")
			return p.fail(2)
		}
		return p.listFiles(c, io)
	case p.last && len(found) > 0:
	case !above.whole:
		return p.listFiles(c, io)
	}
	if !hidden {
		found = slices.DeleteFunc(found, func(f file) bool { return path.Base(f.path)[0] == '.' })
	}
	return p.printFiles(found, options, full, io)
}

func (p *player) printFiles(found []file, options, directory string, io streams) status {
	shown := make([]string, len(found))
	blocks := 0
	for i, f := range found {
		if f.vague && strings.Contains(options, "l") {
			return p.giveUp()
		}
		if shown[i] = path.Base(f.path); !isPlainPath(shown[i]) {
			return p.giveUp()
		}
		if f.mode.IsDir() {
			found[i].size = 4096
		}
		blocks += (found[i].size + 4095) / 4096 * 4
	}
	all := strings.Contains(options, "a")
	if !strings.Contains(options, "l") {
		if all {
			shown = append([]string{".", ".."}, shown...)
		}
		separator := "  "
		if strings.Contains(options, "1") || !p.s.interactive || !io.out.client || len(strings.Join(shown, separator)) > 80 {
			separator = "\n"
		}
		if len(shown) > 0 {
			p.print(io.out, strings.Join(shown, separator)+"\n")
		}
		return succeeded
	}
	text := ""
	if all {
		mode := fs.ModeDir | 0o755
		if openDirectories[directory] {
			mode = fs.ModeDir | fs.ModeSticky | 0o777
		}
		text = fmt.Sprintf("%s 2 root root 4096 %s .\n%s 19 root root 4096 %s ..\n", listedMode(mode), p.time().UTC().Format("Jan _2 15:04"),
			listedMode(fs.ModeDir|0o755), p.s.host.Boot(p.now).UTC().Format("Jan _2 15:04"))
		blocks += 8
	}
	if len(found) > 0 {
		lines, ok := p.s.list(found, shown, options)
		if !ok {
			return p.giveUp()
		}
		text += lines
	}
	p.print(io.out, fmt.Sprintf("total %d\n", blocks)+text)
	return succeeded
}

// listFiles is "ls" of files.
func (p *player) listFiles(c *call, io streams) status {
	text, ok := p.useFiles(c)
	if !ok {
		p.printUnknown(io.out, false)
		return unsure
	}
	if strings.HasPrefix(text, "ls: ") {
		p.print(io.err, text)
		return p.fail(2)
	}
	p.print(io.out, text)
	return succeeded
}

// find is "command -v", "which" and "type".
func (p *player) find(c *call, io streams) status {
	names := c.texts
	if c.name == "command" {
		if len(names) != 2 || names[0] != "-v" {
			return p.giveUp()
		}
		names = names[1:]
	}
	if !c.known || len(names) != 1 || strings.ContainsAny(names[0], "/-") || c.name == "type" || io.out.client && !p.inScript() {
		p.printUnknown(io.out, false)
		return unsure
	}
	switch {
	case otherPrograms[names[0]] || readers[names[0]] && !builtins[names[0]]:
		p.print(io.out, "/usr/bin/"+names[0]+"\n")
		return succeeded
	case known(names[0]) || builtins[names[0]]:
		p.printUnknown(io.out, false)
		return unsure
	}
	return failed
}

// runText follows a script in a text.
func (p *player) runText(text string, io streams) status {
	if p.texts >= maxTexts || !p.spend(8+4*len(text)) {
		return p.giveUp()
	}
	parsed := parseScript(text)
	if parsed == nil {
		return p.giveUp()
	}
	p.downloads = p.downloads || Parse(text).Downloads()
	p.texts++
	result := p.run(parsed, io)
	p.texts--
	return result
}

func (p *player) evaluate(c *call, io streams) status {
	switch {
	case c.known:
		return p.runText(strings.Join(c.texts, " "), io)
	case slices.ContainsFunc(c.values, func(v value) bool { return v.fetched }):
		return succeeded // a download never runs, and shows nothing
	}
	return p.giveUp()
}

// startShell is "sh file", "sh -c text" and "... | sh".
func (p *player) startShell(c *call, io streams) status {
	isText := false
	for _, v := range c.values {
		if strings.HasPrefix(v.text, "-") && len(v.text) > 1 && !isText {
			switch {
			case !v.known || strings.Trim(v.text, "-ceils") != "" || strings.HasPrefix(v.text, "--"):
				return p.giveUp()
			case strings.Contains(v.text, "s"):
				return p.readScript(io)
			}
			isText = strings.Contains(v.text, "c")
			continue
		}
		if !isText {
			return p.runFile(c, v, io)
		}
		switch {
		case v.known:
			result := unsure
			p.inShell(func() { result = p.runText(v.text, io) })
			return result
		case v.fetched:
			return succeeded
		}
		return p.giveUp()
	}
	if isText {
		return p.giveUp()
	}
	return p.readScript(io)
}

// readScript follows a script that comes through a pipe.
func (p *player) readScript(io streams) status {
	switch {
	case io.in == nil:
		return p.giveUp() // the client types into another shell
	case io.in.fetched:
		return succeeded
	case !io.in.known:
		return p.giveUp()
	}
	text := strings.Join(io.in.lines, "\n")
	io.in = &source{known: true}
	result := unsure
	p.inShell(func() { result = p.runText(text, io) })
	return result
}

// runFile follows a file that is started. A download shows nothing.
func (p *player) runFile(c *call, v value, io streams) status {
	if v.fetched && !v.known {
		return succeeded // "<(curl ...)"
	}
	if !v.known || v.open {
		return p.giveUp()
	}
	f, found := p.s.lookup(p.s.full(v.text))
	switch {
	case !found && !p.downloads, found && !f.gone && (f.mode.IsDir() || f.vague):
		return p.giveUp()
	case !found, f.gone:
		p.print(io.err, c.name+": "+v.text+": No such file or directory\n")
		return p.fail(notFoundExit)
	case !p.s.may(f, 0o400):
		p.print(io.err, c.name+": "+v.text+": Permission denied\n")
		return p.fail(notRunnable)
	case f.fetched, f.hasText && f.text == "":
		return succeeded
	case !f.hasText || !p.spend(4*len(f.text)) || !Parse(f.text).Downloads():
		return p.giveUp()
	}
	result := unsure
	p.inShell(func() { result = p.runText(f.text, io) })
	return result
}

// execute is "./file".
func (p *player) execute(c *call, io streams) status {
	full := p.s.full(c.name)
	f, found := p.s.lookup(full)
	reason, code := "", notRunnable
	switch {
	case !found && (!p.downloads || isSystemPath(full)):
		return p.giveUp()
	case !found, f.gone:
		reason, code = "No such file or directory", notFoundExit
	case f.mode.IsDir():
		reason = "Is a directory"
	case f.mode&0o111 == 0 || !p.s.may(f, 0o100) || p.s.noexec(full):
		reason = "Permission denied"
	}
	if reason != "" {
		p.print(io.err, "bash: "+c.name+": "+reason+"\n")
		return p.fail(code)
	}
	return p.runFile(c, textValue(full), io)
}

// test works out "[ ... ]".
func (p *player) test(c *call) status {
	values := c.values
	if c.name != "test" {
		closing := map[string]string{"[": "]", "[[": "]]"}[c.name]
		if len(values) == 0 || values[len(values)-1].text != closing {
			return p.giveUp()
		}
		values = values[:len(values)-1]
	}
	return p.testAll(values)
}

func (p *player) testAll(values []value) status {
	for _, v := range values {
		p.spend(textWork(len(v.text)))
	}
	isWord := func(v value, text string) bool { return v.known && v.text == text }
	if len(values) > 3 {
		for _, operator := range []string{"-o", "-a"} {
			at := slices.IndexFunc(values[1:], func(v value) bool { return isWord(v, operator) }) + 1
			if at == 0 || at == len(values)-1 {
				continue
			}
			left, right := p.testAll(values[:at]), p.testAll(values[at+1:])
			decides := statusOf(operator == "-o")
			switch {
			case left == decides || right == decides:
				return decides
			case left == unsure || right == unsure:
				return unsure
			}
			return left
		}
	}
	if len(values) > 1 && isWord(values[0], "!") {
		return p.testAll(values[1:]).not()
	}
	switch len(values) {
	case 0:
		return failed
	case 1:
		return p.testLength(values[0], true)
	case 2:
		return p.testOne(values[0], values[1])
	case 3:
		return p.testTwo(values[0], values[1], values[2])
	}
	return p.giveUp()
}

func (p *player) testLength(v value, wantsText bool) status {
	if !v.known {
		return unsure
	}
	return statusOf((v.text != "") == wantsText)
}

func (p *player) testOne(operator, v value) status {
	if !operator.known {
		return unsure
	}
	switch operator.text {
	case "-z":
		return p.testLength(v, false)
	case "-n":
		return p.testLength(v, true)
	case "-e", "-f", "-d", "-r", "-w", "-x", "-s", "-L", "-h":
		result := p.testFile(operator.text, v)
		if result == unsure && p.downloads && (!v.known || !isSystemPath(p.s.full(v.text))) {
			return failed // nobody has shown it
		}
		return result
	}
	if strings.HasPrefix(operator.text, "-") && len(operator.text) == 2 {
		return unsure
	}
	return p.giveUp()
}

func (p *player) testFile(operator string, v value) status {
	if !v.known || v.open {
		return unsure
	}
	if v.text == "" {
		return failed
	}
	full := p.s.full(v.text)
	f, found := p.s.lookup(full)
	exists, sure := p.s.isDirectory(full)
	if exists {
		switch operator {
		case "-w":
			return statusOf(p.s.mayWrite(full))
		case "-r", "-x":
			return statusOf(p.s.mayEnter(full))
		case "-e", "-d", "-s":
			return succeeded
		}
		return failed
	}
	switch {
	case found && f.gone, !found && sure:
		return failed
	case found:
		switch operator {
		case "-e", "-f":
			return succeeded
		case "-s":
			if f.vague {
				return unsure
			}
			return statusOf(f.size > 0)
		case "-r":
			return statusOf(p.s.may(f, 0o400))
		case "-w":
			return statusOf(p.s.may(f, 0o200))
		case "-x":
			return statusOf(f.mode&0o111 != 0 && p.s.may(f, 0o100))
		}
		return failed
	case programName(full) != full && known(programName(full)):
		switch operator {
		case "-w":
			return statusOf(p.s.user == "root")
		case "-L", "-h":
			return unsure
		}
		return statusOf(operator != "-d")
	}
	return unsure
}

func (p *player) testTwo(left, operator, right value) status {
	if !operator.known {
		return unsure
	}
	isKnown := left.known && right.known
	switch operator.text {
	case "=", "==", "!=":
		if !isKnown || right.open {
			return unsure
		}
		return statusOf((left.text == right.text) == (operator.text != "!="))
	case "-eq", "-ne", "-lt", "-le", "-gt", "-ge":
		if !isKnown {
			return unsure
		}
		a, ok := parseNumber(left.text)
		b, okToo := parseNumber(right.text)
		if !ok || !okToo {
			return p.giveUp() // an error about the number
		}
		return statusOf(map[string]bool{"-eq": a == b, "-ne": a != b, "-lt": a < b, "-le": a <= b, "-gt": a > b, "-ge": a >= b}[operator.text])
	case "-nt", "-ot", "-ef":
		return unsure
	}
	return p.giveUp()
}
