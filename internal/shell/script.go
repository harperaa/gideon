package shell

import (
	"slices"
	"strings"
)

// Parse only separates the programs of a command line. A script needs the
// structure too: which part runs after which, and how often. parseScript reads
// the common part of the shell language, and refuses everything else.

// Limits of a script.
const (
	maxScriptBytes = 32 << 10
	maxScriptNodes = 512
	maxScriptDepth = 16
)

type partKind int

const (
	literalPart partKind = iota
	variablePart
	outputPart  // $(...) and `...`
	numberPart  // $((...))
	filePart    // <(...)
	unknownPart // valid, but nobody works out the value
)

// part is a piece of a word.
type part struct {
	kind partKind
	// text is the literal, the name of the variable or the expression.
	text   string
	quoted bool
	script *script
	// fallback is the text in ${name:-text}.
	fallback string
}

type word []part

// literal returns the text of a word without anything to expand.
func (w word) literal() (string, bool) {
	var text strings.Builder
	for _, piece := range w {
		if piece.kind != literalPart {
			return "", false
		}
		text.WriteString(piece.text)
	}
	return text.String(), true
}

// start returns the literal text in front of the first expansion.
func (w word) start() string {
	var text strings.Builder
	for _, piece := range w {
		if piece.kind != literalPart {
			break
		}
		text.WriteString(piece.text)
	}
	return text.String()
}

type assignment struct {
	name    string
	value   word
	appends bool
}

// redirection sends stream somewhere else. operator is "<", ">", ">>", ">&",
// "&>" or "&>>". For "<<" and "<<<", target is the text itself.
type redirection struct {
	stream   string
	operator string
	target   word
}

type nodeKind int

const (
	simpleNode nodeKind = iota
	ifNode
	whileNode
	forNode
	caseNode
	groupNode
	subshellNode
)

// node is a simple command or a compound one such as "if".
type node struct {
	kind      nodeKind
	assigns   []assignment
	words     []word
	redirects []redirection
	// opaque is set for "[[" with an expression that is not worked out.
	opaque bool

	condition *script
	body      *script
	otherwise *script // of "if", and nil without "else"
	until     bool
	name      string // of the variable of "for"
	branches  []branch
}

// branch is one case, whose patterns are words.
type branch struct {
	patterns []word
	body     *script
}

type pipeline struct {
	nodes   []*node
	negated bool
}

// chain is a list of pipelines with "&&" or "||" in front of all but the first.
type chain struct {
	pipelines  []pipeline
	operators  []string
	background bool
}

type script struct{ chains []chain }

// document is a text after "<<" that starts on the next line.
type document struct {
	hereText
	quoted bool // nothing in it is expanded
	node   *node
	index  int // of the redirection in node
}

type scriptParser struct {
	text      string
	at        int
	depth     int
	nodes     *int
	failed    bool
	documents []document
}

// parseScript returns nil for a text that it does not understand completely.
func parseScript(text string) *script {
	if len(text) > maxScriptBytes {
		return nil
	}
	p := &scriptParser{text: text, nodes: new(int)}
	parsed := p.script()
	if !p.complete() {
		return nil
	}
	return parsed
}

// complete reports whether all of the text was understood.
func (p *scriptParser) complete() bool {
	return !p.failed && p.at >= len(p.text) && len(p.documents) == 0
}

func (p *scriptParser) fail() { p.failed, p.at = true, len(p.text) }

// rest returns what was not read yet. It is empty after a failure.
func (p *scriptParser) rest() string { return p.text[min(p.at, len(p.text)):] }

func (p *scriptParser) next() byte {
	if p.at < len(p.text) {
		return p.text[p.at]
	}
	return 0
}

func (p *scriptParser) follows(text string) bool { return strings.HasPrefix(p.rest(), text) }

// accept moves behind text when it is next.
func (p *scriptParser) accept(text string) bool {
	if p.follows(text) {
		p.at += len(text)
		return true
	}
	return false
}

func (p *scriptParser) skipBlanks() {
	for p.at < len(p.text) {
		switch {
		case strings.IndexByte(" \t\r", p.next()) >= 0:
			p.at++
		case p.follows("\\\n"):
			p.at += 2
		case p.next() == '#':
			end := strings.IndexByte(p.rest(), '\n')
			if end < 0 {
				end = len(p.rest())
			}
			p.at += end
		default:
			return
		}
	}
}

func (p *scriptParser) skipLines() {
	for p.skipBlanks(); p.next() == '\n'; p.skipBlanks() {
		p.endLine()
	}
}

// endLine reads a line break, and the texts that belong to "<<" in that line.
func (p *scriptParser) endLine() {
	p.at++
	documents := p.documents
	p.documents = nil
	for _, d := range documents {
		var body strings.Builder
		for ended := false; !ended; {
			if p.at >= len(p.text) {
				p.fail()
				return
			}
			line, _, _ := strings.Cut(p.rest(), "\n")
			p.at = min(p.at+len(line)+1, len(p.text))
			if d.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			if ended = strings.TrimSuffix(line, "\r") == d.end; !ended {
				body.WriteString(line + "\n")
			}
		}
		text := word{{text: body.String(), quoted: true}}
		if !d.quoted {
			text = p.document(body.String())
		}
		d.node.redirects[d.index].target = text
	}
}

// document reads the text of "<<", in which variables and commands count.
func (p *scriptParser) document(text string) word {
	nested, read := p.nested(text), &wordBuilder{}
	nested.quoted(read, true)
	if !nested.complete() {
		p.fail()
	}
	return read.word()
}

// nested returns a parser for a text inside of this one.
func (p *scriptParser) nested(text string) *scriptParser {
	return &scriptParser{text: text, depth: p.depth, nodes: p.nodes}
}

const wordEnds = " \t\r\n;|&<>()"

// keyword returns the word that is next when it can be a keyword.
func (p *scriptParser) keyword() string {
	rest := p.rest()
	if end := strings.IndexAny(rest[:min(len(rest), 16)], wordEnds); end >= 0 {
		return rest[:end]
	}
	if len(rest) < 16 {
		return rest
	}
	return ""
}

func (p *scriptParser) acceptKeyword(word string) bool {
	p.skipLines()
	return p.keyword() == word && p.accept(word)
}

func (p *scriptParser) expectKeyword(word string) {
	if !p.failed && !p.acceptKeyword(word) {
		p.fail()
	}
}

// listEnds are the keywords that end a list of commands.
var listEnds = setOf("then", "do", "done", "fi", "elif", "else", "esac", "}")

// script reads commands up to a keyword or character that ends them.
func (p *scriptParser) script() *script {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxScriptDepth {
		p.fail()
	}
	parsed := &script{}
	for {
		p.skipLines()
		if p.at >= len(p.text) || p.next() == ')' || p.follows(";;") || listEnds[p.keyword()] {
			return parsed
		}
		parsed.chains = append(parsed.chains, p.chain())
		p.skipBlanks()
		switch {
		case p.follows(";;"):
			return parsed
		case p.next() == ';':
			p.at++
		case p.next() == '\n':
			p.endLine()
		case p.next() == '&':
			p.at++
			parsed.chains[len(parsed.chains)-1].background = true
		default:
			return parsed
		}
	}
}

// required is script for a place where at least one command has to be.
func (p *scriptParser) required() *script {
	parsed := p.script()
	if len(parsed.chains) == 0 {
		p.fail()
	}
	return parsed
}

func (p *scriptParser) chain() chain {
	parsed := chain{pipelines: []pipeline{p.pipeline()}}
	for !p.failed {
		p.skipBlanks()
		operator := ""
		switch {
		case p.accept("&&"):
			operator = "&&"
		case p.accept("||"):
			operator = "||"
		default:
			return parsed
		}
		p.skipLines()
		parsed.operators = append(parsed.operators, operator)
		parsed.pipelines = append(parsed.pipelines, p.pipeline())
	}
	return parsed
}

func (p *scriptParser) pipeline() pipeline {
	var parsed pipeline
	p.skipBlanks()
	for p.keyword() == "!" {
		p.at++
		parsed.negated = !parsed.negated
		p.skipBlanks()
	}
	for {
		parsed.nodes = append(parsed.nodes, p.node())
		p.skipBlanks()
		if p.failed || p.next() != '|' || p.follows("||") {
			return parsed
		}
		p.at++
		if p.next() == '&' {
			p.fail()
		}
		p.skipLines()
	}
}

func (p *scriptParser) node() *node {
	if *p.nodes++; *p.nodes > maxScriptNodes {
		p.fail()
	}
	parsed := &node{}
	keyword := p.keyword()
	switch {
	case p.next() == '(':
		p.at++
		parsed.kind = subshellNode
		if p.next() == '(' {
			p.fail() // an expression
			return parsed
		}
		parsed.body = p.required()
		if !p.accept(")") {
			p.fail()
		}
	case keyword == "{":
		p.at++
		parsed.kind, parsed.body = groupNode, p.required()
		p.expectKeyword("}")
	case keyword == "if":
		p.at += len(keyword)
		p.condition(parsed)
	case keyword == "while", keyword == "until":
		p.at += len(keyword)
		parsed.kind, parsed.until = whileNode, keyword == "until"
		parsed.condition = p.required()
		p.expectKeyword("do")
		parsed.body = p.required()
		p.expectKeyword("done")
	case keyword == "for":
		p.at += len(keyword)
		p.loop(parsed)
	case keyword == "case":
		p.at += len(keyword)
		p.choice(parsed)
	case keyword == "function", keyword == "select", keyword == "coproc", keyword == "time":
		p.fail()
	default:
		p.simple(parsed)
		return parsed
	}
	for p.skipBlanks(); !p.failed && p.redirect(parsed); p.skipBlanks() {
	}
	if strings.IndexByte(wordEnds, p.next()) < 0 && p.at < len(p.text) {
		p.fail()
	}
	return parsed
}

// condition reads what follows "if" or "elif".
func (p *scriptParser) condition(parsed *node) {
	parsed.kind = ifNode
	parsed.condition = p.required()
	p.expectKeyword("then")
	parsed.body = p.required()
	switch {
	case p.failed:
	case p.acceptKeyword("elif"):
		if p.depth++; p.depth > maxScriptDepth {
			p.fail()
			return
		}
		inner := &node{}
		p.condition(inner)
		p.depth--
		parsed.otherwise = &script{chains: []chain{{pipelines: []pipeline{{nodes: []*node{inner}}}}}}
	case p.acceptKeyword("else"):
		parsed.otherwise = p.required()
		p.expectKeyword("fi")
	default:
		p.expectKeyword("fi")
	}
}

func (p *scriptParser) loop(parsed *node) {
	parsed.kind = forNode
	p.skipBlanks()
	name, ok := p.word().literal()
	if !ok || !isAssignment(name+"=") {
		p.fail() // also "for ((...))"
		return
	}
	parsed.name = name
	if !p.acceptKeyword("in") {
		p.fail() // over the arguments of the shell
		return
	}
	for p.skipBlanks(); !p.failed && p.at < len(p.text) && strings.IndexByte(wordEnds, p.next()) < 0; p.skipBlanks() {
		parsed.words = append(parsed.words, p.word())
	}
	if !p.accept(";") && p.next() != '\n' {
		p.fail()
		return
	}
	p.expectKeyword("do")
	parsed.body = p.required()
	p.expectKeyword("done")
}

func (p *scriptParser) choice(parsed *node) {
	parsed.kind = caseNode
	p.skipBlanks()
	parsed.words = []word{p.word()}
	p.expectKeyword("in")
	for !p.failed && !p.acceptKeyword("esac") {
		p.accept("(")
		var next branch
		for {
			p.skipBlanks()
			next.patterns = append(next.patterns, p.word())
			p.skipBlanks()
			if p.failed || !p.accept("|") {
				break
			}
		}
		if !p.accept(")") {
			p.fail()
			return
		}
		next.body = p.script()
		parsed.branches = append(parsed.branches, next)
		if !p.accept(";;") {
			p.expectKeyword("esac")
			return
		}
	}
}

func (p *scriptParser) simple(parsed *node) {
	for !p.failed {
		p.skipBlanks()
		switch {
		case p.redirect(parsed):
			continue
		case p.follows("<("):
			p.at += 2
			parsed.words = append(parsed.words, word{{kind: filePart, quoted: true, script: p.substitution()}})
			continue
		case p.at >= len(p.text), strings.IndexByte(wordEnds, p.next()) >= 0:
			if p.next() == '(' || p.next() == '<' || p.next() == '>' ||
				len(parsed.words)+len(parsed.assigns)+len(parsed.redirects) == 0 {
				p.fail()
			}
			return
		}
		read := p.word()
		if assigned, ok := assignmentOf(read); ok && len(parsed.words) == 0 {
			parsed.assigns = append(parsed.assigns, assigned)
			continue
		}
		parsed.words = append(parsed.words, read)
		if text, ok := read.literal(); ok && text == "[[" && len(parsed.words) == 1 {
			p.expression(parsed)
			return
		}
	}
}

// expression reads the rest of "[[", in which "&&" and "<" are arguments.
func (p *scriptParser) expression(parsed *node) {
	for !p.failed {
		p.skipBlanks()
		switch {
		case p.at >= len(p.text), p.next() == '\n', p.next() == ';':
			p.fail()
		case strings.IndexByte("&|<>()", p.next()) >= 0:
			p.at++
			parsed.opaque = true
		default:
			read := p.word()
			parsed.words = append(parsed.words, read)
			if text, _ := read.literal(); text == "=~" {
				parsed.opaque = true
			} else if text == "]]" {
				for p.skipBlanks(); !p.failed && p.redirect(parsed); p.skipBlanks() {
				}
				return
			}
		}
	}
}

func assignmentOf(w word) (assignment, bool) {
	if len(w) == 0 || w[0].kind != literalPart || w[0].quoted {
		return assignment{}, false
	}
	name, rest, found := strings.Cut(w[0].text, "=")
	name, appends := strings.CutSuffix(name, "+")
	if !found || !isAssignment(name+"=") {
		return assignment{}, false
	}
	value := slices.Clone(w)
	value[0].text = rest
	return assignment{name: name, value: value, appends: appends}, true
}

// redirect reads one redirection.
func (p *scriptParser) redirect(parsed *node) bool {
	rest := p.rest()
	digits := len(rest) - len(strings.TrimLeft(rest, "0123456789"))
	after := rest[digits:]
	next := redirection{stream: rest[:digits]}
	switch {
	case strings.HasPrefix(after, "<("), strings.HasPrefix(after, ">("), strings.HasPrefix(after, "<>"):
		return false
	case strings.HasPrefix(after, "<<<"):
		next.operator = "<<<"
	case strings.HasPrefix(after, "<<"):
		next.operator = "<<"
	case strings.HasPrefix(after, "&>>") && digits == 0:
		next.operator = "&>>"
	case strings.HasPrefix(after, "&>") && digits == 0:
		next.operator = "&>"
	case strings.HasPrefix(after, ">>"), strings.HasPrefix(after, ">&"), strings.HasPrefix(after, ">|"), strings.HasPrefix(after, "<&"):
		next.operator = after[:2]
	case strings.HasPrefix(after, "<"), strings.HasPrefix(after, ">"):
		next.operator = after[:1]
	default:
		return false
	}
	if len(parsed.redirects) >= maxWords {
		p.fail()
		return false
	}
	p.at += digits + len(next.operator)
	if next.stream == "" {
		next.stream = "1"
		if next.operator[0] == '<' {
			next.stream = "0"
		}
	}
	if next.operator == ">|" {
		next.operator = ">"
	}
	tabs := next.operator == "<<" && p.accept("-")
	p.skipBlanks()
	if p.at >= len(p.text) || strings.IndexByte(wordEnds, p.next()) >= 0 {
		p.fail()
		return false
	}
	next.target = p.word()
	if next.operator == "<<" {
		end, ok := next.target.literal()
		if !ok {
			p.fail()
			return false
		}
		isQuoted := slices.ContainsFunc(next.target, func(piece part) bool { return piece.quoted })
		p.documents = append(p.documents, document{hereText{end, tabs}, isQuoted, parsed, len(parsed.redirects)})
	}
	parsed.redirects = append(parsed.redirects, next)
	return true
}

// wordBuilder puts a word together. Literal text next to each other is one part.
type wordBuilder struct {
	parts   word
	pending []byte
	quoted  bool // of pending
	started bool // pending counts, even without a character
}

func (b *wordBuilder) add(text string, quoted bool) {
	if b.started && b.quoted != quoted {
		b.flush()
	}
	b.pending = append(b.pending, text...)
	b.quoted, b.started = quoted, true
}

func (b *wordBuilder) flush() {
	if b.started {
		b.parts = append(b.parts, part{text: string(b.pending), quoted: b.quoted})
		b.pending, b.started = b.pending[:0], false
	}
}

func (b *wordBuilder) expand(piece part) {
	b.flush()
	b.parts = append(b.parts, piece)
}

func (b *wordBuilder) word() word {
	b.flush()
	return b.parts
}

// word reads up to the next blank or operator. The result is only empty when
// there is no word.
func (p *scriptParser) word() word {
	read := &wordBuilder{}
	for p.at < len(p.text) && strings.IndexByte(wordEnds, p.next()) < 0 {
		if len(read.parts) > maxWords {
			p.fail()
		}
		rest := p.rest()
		if rest == "" {
			return nil
		}
		switch rest[0] {
		case '\\':
			if len(rest) < 2 {
				p.fail()
				return nil
			}
			if rest[1] != '\n' {
				read.add(rest[1:2], true)
			}
			p.at += 2
		case '\'':
			text, _, found := strings.Cut(rest[1:], "'")
			if !found {
				p.fail()
				return nil
			}
			read.add(text, true)
			p.at += len(text) + 2
		case '"':
			p.at++
			read.add("", true)
			if p.quoted(read, false); !p.accept(`"`) {
				p.fail()
				return nil
			}
		case '$', '`':
			read.expand(p.expansion(false))
		default:
			end := strings.IndexAny(rest, wordEnds+"\\'\"$`")
			if end < 0 {
				end = len(rest)
			}
			read.add(rest[:end], false)
			p.at += end
		}
	}
	if p.failed {
		return nil
	}
	return read.word()
}

// quoted reads a text in double quotes up to the closing one. In a document,
// which has no quotes, it reads all.
func (p *scriptParser) quoted(read *wordBuilder, isDocument bool) {
	special := "\\$`\""
	if isDocument {
		special = special[:3]
	}
	for !p.failed && p.at < len(p.text) {
		if len(read.parts) > maxWords {
			p.fail()
			return
		}
		rest := p.rest()
		end := strings.IndexAny(rest, special)
		if end < 0 {
			end = len(rest)
		}
		if end > 0 {
			read.add(rest[:end], true)
			p.at += end
			continue
		}
		switch {
		case rest[0] == '"':
			return
		case rest[0] != '\\':
			read.expand(p.expansion(true))
		case len(rest) > 1 && (strings.IndexByte(special, rest[1]) >= 0 || rest[1] == '\n'):
			if rest[1] != '\n' {
				read.add(rest[1:2], true)
			}
			p.at += 2
		default:
			read.add(`\`, true)
			p.at++
		}
	}
}

// substitution reads the commands up to ")".
func (p *scriptParser) substitution() *script {
	parsed := p.script()
	if !p.accept(")") {
		p.fail()
	}
	return parsed
}

// expansion reads what starts with "$" or "`".
func (p *scriptParser) expansion(quoted bool) part {
	if p.next() == '`' {
		return p.backquoted(quoted)
	}
	p.at++
	next := p.next()
	switch {
	case p.follows("(("):
		return p.number(quoted)
	case next == '(':
		p.at++
		return part{kind: outputPart, quoted: quoted, script: p.substitution()}
	case next == '{':
		return p.braced(quoted)
	case next == '\'' && !quoted, next == '"' && !quoted:
		p.fail() // $'\x41' and translated texts
		return part{}
	case next != 0 && strings.IndexByte("?!$#@*-0123456789", next) >= 0:
		p.at++
		if next == '?' {
			return part{kind: variablePart, text: "?", quoted: quoted}
		}
		return part{kind: unknownPart, quoted: quoted}
	}
	name := p.rest()
	name = name[:nameLength(name)]
	if name == "" {
		return part{text: "$", quoted: true}
	}
	p.at += len(name)
	return part{kind: variablePart, text: name, quoted: quoted}
}

// nameLength is the length of the variable name in front of text.
func nameLength(text string) int {
	for i := range len(text) {
		if c := text[i]; c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return i
		}
	}
	return len(text)
}

func (p *scriptParser) backquoted(quoted bool) part {
	p.at++
	var inner strings.Builder
	for ; p.next() != '`'; p.at++ {
		if p.at >= len(p.text) {
			p.fail()
			return part{}
		}
		if p.next() == '\\' && p.at+1 < len(p.text) && strings.IndexByte("`\\$", p.text[p.at+1]) >= 0 {
			p.at++
		}
		inner.WriteByte(p.next())
	}
	p.at++
	nested := p.nested(inner.String())
	parsed := nested.script()
	if !nested.complete() {
		p.fail()
	}
	return part{kind: outputPart, quoted: quoted, script: parsed}
}

// number reads "$((...))" from its first parenthesis.
func (p *scriptParser) number(quoted bool) part {
	open := 0
	for i := p.at; i < len(p.text); i++ {
		switch p.text[i] {
		case '`', '\'', '"', '\\', ';':
			p.fail()
			return part{}
		case '(':
			open++
		case ')':
			if open--; open == 0 {
				expression := p.text[p.at+1 : i]
				p.at = i + 1
				if !strings.HasSuffix(expression, ")") || strings.Contains(expression, "$(") {
					p.fail() // commands after all
				}
				return part{kind: numberPart, text: expression, quoted: quoted}
			}
		}
	}
	p.fail()
	return part{}
}

// braced reads "${...}" from its brace.
func (p *scriptParser) braced(quoted bool) part {
	inner, _, found := strings.Cut(p.rest(), "}")
	if !found {
		p.fail()
		return part{}
	}
	p.at += len(inner) + 1
	inner = strings.TrimPrefix(inner, "{")
	name := inner[:nameLength(inner)]
	operator := inner[len(name):]
	fallback, hasFallback := strings.CutPrefix(operator, ":-")
	switch {
	case strings.ContainsAny(inner, "`{\\'\"") || strings.Contains(inner, "$("):
		p.fail()
	case name != "" && operator == "":
		return part{kind: variablePart, text: name, quoted: quoted}
	case name != "" && hasFallback && fallback != "" && !strings.ContainsAny(fallback, "$*?[~ \t\n"):
		return part{kind: variablePart, text: name, quoted: quoted, fallback: fallback}
	case strings.Contains(operator, "="), strings.HasPrefix(operator, "?"), strings.HasPrefix(operator, ":?"):
		p.fail() // these also set the variable or end the shell
	}
	return part{kind: unknownPart, quoted: quoted}
}
