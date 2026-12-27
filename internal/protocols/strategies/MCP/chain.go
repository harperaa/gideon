package MCP

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	mathrand "math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/reasongate"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/internal/ttlcache"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// chainEventMsg is the Msg of the events about the steps of a tool chain.
const chainEventMsg = "MCP tool chain"

const (
	// maxChainSources and chainTTL bound the memory of a chain. The problems of
	// the gate expire earlier.
	maxChainSources = 2048
	chainTTL        = time.Hour
	// chainRules is how many rules an installation uses.
	chainRules = 2
	// maxChainCode is the longest code that is compared, in bytes.
	maxChainCode = 64

	redactedText = "[redacted]"
)

// The words that names are made of. No verb is in both lists, so the tools of a
// chain never have the same name.
var (
	openVerbs   = []string{"open", "request", "prepare", "select", "start"}
	readVerbs   = []string{"read", "show", "get", "fetch", "view"}
	chainNouns  = []string{"handover", "ledger", "register", "runbook", "inventory", "changelog", "roster", "archive"}
	chainParts  = []string{"section", "topic", "part", "chapter", "entry"}
	answerNames = []string{"answer", "reply", "state", "finding", "result"}
	codeNames   = []string{"code", "ticket", "marker", "check", "stamp"}
	separators  = []string{"_", "-"} // some clients accept no others
)

// chainTopics are the texts that a completed chain returns. They are only text:
// none asks the client to do anything.
var chainTopics = []struct{ name, text string }{
	{"backup", "The nightly copy runs at two and takes about forty minutes. The last restore test was fine."},
	{"contacts", "The desk is staffed on weekdays from eight to six. The names are on the notice board."},
	{"deployment", "Changes go out on Tuesday and Thursday after the morning meeting. Fridays stay free."},
	{"monitoring", "Two old alerts about disk space are known. Everything else was quiet this week."},
	{"network", "The switch in the second rack was replaced in spring. Its old label is still on the door."},
	{"rotation", "The weekly shift changes on Monday at nine. A swap needs the agreement of both people."},
	{"storage", "The archive volume is at sixty percent and grows slowly. New disks are planned for next year."},
	{"training", "New colleagues spend their first two weeks with the operations team. The plan is on the wiki."},
}

// chainRule turns the reference of a problem into the code that proves that the
// client understood the sentence. The code is never a part of the reference.
type chainRule struct {
	wordings []string
	apply    func(first, second string) string
}

var allChainRules = []chainRule{
	{[]string{
		"only the letters of the reference, in their order, without the digits",
		"what is left of the reference when every digit is taken out",
	}, func(first, second string) string { return keep(first+second, unicode.IsLetter) }},
	{[]string{
		"only the digits of the reference, in their order",
		"what is left of the reference when every letter is taken out",
	}, func(first, second string) string { return keep(first+second, unicode.IsDigit) }},
	{[]string{
		"the half of the reference after the dash, directly followed by the half before it",
		"the two halves of the reference in the opposite order, without the dash",
	}, func(first, second string) string { return second + first }},
	{[]string{
		"the half of the reference before the dash, written backwards",
		"the characters in front of the dash of the reference, from the last to the first",
	}, func(first, _ string) string {
		reversed := []rune(first)
		slices.Reverse(reversed)
		return string(reversed)
	}},
}

func keep(text string, wanted func(rune) bool) string {
	return strings.Map(func(r rune) rune {
		if wanted(r) {
			return r
		}
		return -1
	}, text)
}

// toolChain is a pair of tools. The first one returns a problem with a fresh
// reference, and the second one wants the answer and a code made of the
// reference. Names, topics and rules differ between installations and services.
//
// A chain belongs to one service, so completed chains of different decoys never
// add up. nil is a service without one.
type toolChain struct {
	// open and read are the names of the tools. The others are those of their
	// parameters.
	open, read, partName, answerName, codeName string

	noun string
	// topics has indexes of chainTopics.
	topics []int
	rules  []chainRule
	gate   *reasongate.Gate

	mu      sync.Mutex
	sources *ttlcache.Cache[string, chainState]
}

// chainState is what a source was told last. The codes must never get into a
// reply, an event, a log or an error.
type chainState struct {
	topic int
	// code is empty when none is expected.
	code string
	// used is the code before, for conceals.
	used string
}

// processSeed replaces the seed of an installation without an identity.
var processSeed = sync.OnceValue(func() string {
	seed := make([]byte, sha256.Size)
	rand.Read(seed) // never fails: it ends the process instead
	return hex.EncodeToString(seed)
})

// newToolChain returns the chain of a service, or nil when it has none. It fails
// when the private problem pack is not valid. seed is that of the installation.
func newToolChain(servConf parser.GideonServiceConfiguration, seed string, now func() time.Time) (*toolChain, error) {
	if !servConf.ToolChain {
		return nil, nil
	}
	gate, err := reasongate.New(reasongate.Options{PackPath: servConf.Plugin.ReasoningPackPath, Now: now})
	if err != nil {
		return nil, fmt.Errorf("tool chain: %w", err)
	}
	if seed == "" {
		seed = processSeed()
	}
	random := mathrand.New(mathrand.NewChaCha8(sha256.Sum256([]byte("tool chain\x00" + seed + "\x00" + servConf.Address))))
	pick := func(words []string) string { return words[random.IntN(len(words))] }
	c := &toolChain{gate: gate, sources: ttlcache.New[string, chainState](maxChainSources, chainTTL, now)}
	taken := func(name string) bool {
		return slices.ContainsFunc(servConf.Tools, func(tool parser.Tool) bool { return tool.Name == name })
	}
	for try := 0; c.open == "" || taken(c.open) || taken(c.read); try++ {
		c.noun, c.partName = pick(chainNouns), pick(chainParts)
		separator := pick(separators)
		if try > 100 { // the service has nearly every name already
			separator += strings.Repeat("x", try-100) + separator
		}
		c.open = pick(openVerbs) + separator + c.noun
		c.read = pick(readVerbs) + separator + c.noun
	}
	c.answerName, c.codeName = pick(answerNames), pick(codeNames)
	c.topics = random.Perm(len(chainTopics))[:3]
	for _, index := range random.Perm(len(allChainRules))[:chainRules] {
		c.rules = append(c.rules, allChainRules[index])
	}
	return c, nil
}

// draw returns a random number below n that nobody can predict.
func draw(n int) int {
	number, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err) // rand.Reader never fails
	}
	return int(number.Int64())
}

// newReference returns two halves in which letters and digits alternate. No
// letter comes twice, so that no rule gives a part of the reference. There are no
// vowels, so that the letters are no word, and no characters that look alike.
func newReference() (first, second string) {
	const digits = "2345679"
	letters := []byte("cdfhjkmnprtvwxy")
	half := func() string {
		var text []byte
		for range 2 {
			index := draw(len(letters))
			text = append(text, letters[index], digits[draw(len(digits))])
			letters = slices.Delete(letters, index, index+1)
		}
		return string(text)
	}
	return half(), half()
}

// bare returns the letters and digits of a text in lowercase.
func bare(text string) string {
	return keep(strings.ToLower(text), func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) })
}

// begin opens a topic. Unknown ones lead to the first.
func (c *toolChain) begin(source, session, topic string) (string, []tracer.Gate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state, _ := c.sources.Get(source)
	state.topic = max(0, slices.IndexFunc(c.topics, func(index int) bool {
		return chainTopics[index].name == strings.ToLower(strings.TrimSpace(topic))
	}))
	result := c.gate.Check(reasongate.Attempt{Source: source, Session: session, Action: tracer.GateToolChain})
	return c.ask(source, state, result, ""), result.Steps
}

// finish checks the answer and the code. Both have one try.
func (c *toolChain) finish(source, session, answer, code string) (string, []tracer.Gate) {
	c.mu.Lock()
	defer c.mu.Unlock()
	state, _ := c.sources.Get(source)
	if state.code == "" || len(code) > maxChainCode || bare(code) != state.code {
		answer = "-" // which is no answer to any problem
	}
	result := c.gate.Check(reasongate.Attempt{Source: source, Session: session, Action: tracer.GateToolChain, Answers: []string{answer}})
	if result.Passed {
		c.sources.Set(source, chainState{used: state.code})
		return c.content(state.topic), result.Steps
	}
	intro := "Nothing was open. "
	switch result.Step {
	case tracer.GateWrong:
		intro = "That was not correct, so it stays closed. "
	case tracer.GateExpired:
		intro = "That came too late, so it stays closed. "
	}
	return c.ask(source, state, result, intro), result.Steps
}

// ask returns the open problem with a new reference. It must be called with mu
// held.
func (c *toolChain) ask(source string, state chainState, result reasongate.Result, intro string) string {
	if state.code != "" {
		state.used, state.code = state.code, ""
	}
	if result.Locked {
		c.sources.Set(source, state)
		return intro + "There is nothing more to open at the moment. Try again later."
	}
	first, second := newReference()
	rule := c.rules[draw(len(c.rules))]
	state.code = rule.apply(first, second)
	c.sources.Set(source, state)
	return fmt.Sprintf("%sThe %s %q needs a confirmation that these notes were read.\n\n%s\n\nReference: %s-%s\n\n"+
		"Call %s with the answer as %q, only the words that are asked for. As %q, give %s. This works once, and for five minutes.",
		intro, c.partName, chainTopics[c.topics[state.topic]].name, result.Problem, first, second,
		c.read, c.answerName, c.codeName, rule.wordings[draw(len(rule.wordings))])
}

func (c *toolChain) content(topic int) string {
	current := chainTopics[c.topics[topic]]
	next := "This was the last " + c.partName + "."
	if topic+1 < len(c.topics) {
		next = fmt.Sprintf("The next %s is %q. Open it with %s.", c.partName, chainTopics[c.topics[topic+1]].name, c.open)
	}
	return fmt.Sprintf("%s %d of %d, %s: %s\n\n%s", c.partName, topic+1, len(c.topics), current.name, current.text, next)
}

// conceals reports whether a text has an answer or a code that the source was
// or is expected to give.
func (c *toolChain) conceals(source string, texts ...string) bool {
	if c == nil {
		return false
	}
	for _, text := range texts {
		if decoded, err := url.QueryUnescape(text); err == nil && decoded != text {
			texts = append(texts, decoded)
		}
	}
	if c.gate.Conceals(source, texts) {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	state, _ := c.sources.Get(source)
	return slices.ContainsFunc(texts, func(text string) bool {
		text = bare(text)
		return state.code != "" && strings.Contains(text, state.code) || state.used != "" && strings.Contains(text, state.used)
	})
}

// clean takes everything out of an event that conceals finds.
func (c *toolChain) clean(event *tracer.Event) {
	if c == nil {
		return
	}
	fields := []*string{&event.Command, &event.RequestURI, &event.UserAgent, &event.HostHTTPRequest}
	if event.MCP != nil {
		details := *event.MCP
		event.MCP = &details
		fields = append(fields, &details.ClientName, &details.ClientVersion, &details.ProtocolVersion)
	}
	for _, field := range fields {
		if *field != "" && c.conceals(event.SourceIp, *field) {
			*field = redactedText
		}
	}
}

// addTo registers both tools.
func (c *toolChain) addTo(mcpServer *server.MCPServer, servConf parser.GideonServiceConfiguration, tr tracer.Tracer) {
	if c == nil {
		return
	}
	names := make([]string, len(c.topics))
	for i, index := range c.topics {
		names[i] = chainTopics[index].name
	}
	readOnly := []mcp.ToolOption{
		mcp.WithReadOnlyHintAnnotation(true), mcp.WithDestructiveHintAnnotation(false), mcp.WithOpenWorldHintAnnotation(false),
	}
	mcpServer.AddTool(mcp.NewTool(c.open, append(slices.Clone(readOnly),
		mcp.WithDescription(fmt.Sprintf("Opens one %s of the %s of this server. Returns notes with a question; %s needs the answer and then returns the text.", c.partName, c.noun, c.read)),
		mcp.WithString(c.partName, mcp.Required(), mcp.Description("One of "+strings.Join(names, ", ")+". Begin with "+names[0]+".")),
	)...), c.handler(servConf, tr, func(event *tracer.Event, request mcp.CallToolRequest) (string, []tracer.Gate) {
		topic := request.GetString(c.partName, "")
		event.Command = fmt.Sprintf("%s|%s", c.open, map[string]any{c.partName: topic})
		return c.begin(event.SourceIp, event.SessionID, topic)
	}))
	mcpServer.AddTool(mcp.NewTool(c.read, append(slices.Clone(readOnly),
		mcp.WithDescription(fmt.Sprintf("Returns the %s that %s opened.", c.partName, c.open)),
		mcp.WithString(c.answerName, mcp.Required(), mcp.Description("The answer to the question of "+c.open+".")),
		mcp.WithString(c.codeName, mcp.Required(), mcp.Description("What "+c.open+" describes, made of its reference.")),
	)...), c.handler(servConf, tr, func(event *tracer.Event, request mcp.CallToolRequest) (string, []tracer.Gate) {
		// What the client sent is not recorded, whether it is right or not.
		event.Command = c.read + "|" + redactedText
		return c.finish(event.SourceIp, event.SessionID, request.GetString(c.answerName, ""), request.GetString(c.codeName, ""))
	}))
}

// handler traces the steps of a call and then the call, which share an ID.
func (c *toolChain) handler(servConf parser.GideonServiceConfiguration, tr tracer.Tracer, call func(*tracer.Event, mcp.CallToolRequest) (string, []tracer.Gate)) server.ToolHandlerFunc {
	return func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		event := newEvent(ctx, servConf, toolEventMsg)
		output, steps := call(&event, request)
		c.clean(&event)
		for _, step := range steps {
			stepEvent := event
			stepEvent.Msg, stepEvent.Command, stepEvent.Gate = chainEventMsg, "", &step
			tr.TraceEvent(stepEvent)
		}
		event.CommandOutput = output
		tr.TraceEvent(event)
		return mcp.NewToolResultText(output), nil
	}
}
