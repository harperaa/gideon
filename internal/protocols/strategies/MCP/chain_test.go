package MCP

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	chainSource  = "192.0.2.10"
	chainSession = "session-0123456789"
	// chainPack has problems that chainAnswers can solve.
	chainPack = `
version: 1
includeBuiltin: false
families:
  - &family
    name: sample-one
    words: {item: [hammer, wrench, chisel, pliers, spanner, mallet]}
    cases:
      - &case
        notes: ["Alpha is {item1}.", "Beta is {item2}.", "Gamma is {item3}.", "Delta is {item4}."]
        question: "Name alpha and then gamma."
        answer: "{item1} {item3}"
      - *case
  - {<<: *family, name: sample-two}
`
)

var (
	alphaPattern     = regexp.MustCompile(`Alpha is (\w+)\.`)
	gammaPattern     = regexp.MustCompile(`Gamma is (\w+)\.`)
	referencePattern = regexp.MustCompile(`Reference: (\w{4})-(\w{4})\n`)
)

// chainAnswers reads a problem as a client has to: it knows only the text.
func chainAnswers(t *testing.T, text string) (answer, code string) {
	t.Helper()
	alpha, gamma, reference := alphaPattern.FindStringSubmatch(text), gammaPattern.FindStringSubmatch(text), referencePattern.FindStringSubmatch(text)
	require.NotNil(t, alpha, text)
	require.NotNil(t, gamma, text)
	require.NotNil(t, reference, text)
	for _, rule := range allChainRules {
		for _, wording := range rule.wordings {
			if strings.Contains(text, wording) {
				return alpha[1] + " " + gamma[1], rule.apply(reference[1], reference[2])
			}
		}
	}
	require.Fail(t, "no rule in the text", text)
	return "", ""
}

func chainService(t *testing.T) parser.GideonServiceConfiguration {
	t.Helper()
	pack := filepath.Join(t.TempDir(), "pack.yaml")
	require.NoError(t, os.WriteFile(pack, []byte(chainPack), 0o600))
	return parser.GideonServiceConfiguration{
		Address: "127.0.0.1:0", Description: "chain decoy", ToolChain: true,
		Tools: []parser.Tool{echoTool("echo")}, Plugin: parser.Plugin{ReasoningPackPath: pack},
	}
}

// testChain is a chain with a clock that stands still.
type testChain struct {
	*toolChain
	at time.Time
}

func newTestChain(t *testing.T) *testChain {
	t.Helper()
	c := &testChain{at: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	chain, err := newToolChain(chainService(t), "seed", func() time.Time { return c.at })
	require.NoError(t, err)
	c.toolChain = chain
	return c
}

// complete goes through both steps and returns what became of the answer.
func (c *testChain) complete(t *testing.T, session string, after time.Duration) tracer.Gate {
	t.Helper()
	text, _ := c.begin(chainSource, session, "")
	answer, code := chainAnswers(t, text)
	c.at = c.at.Add(after)
	_, steps := c.finish(chainSource, session, answer, code)
	require.NotEmpty(t, steps)
	return steps[0]
}

func signature(c *toolChain) string {
	wordings := make([]string, 0, len(c.rules))
	for _, rule := range c.rules {
		wordings = append(wordings, rule.wordings[0])
	}
	return fmt.Sprint(c.open, c.read, c.partName, c.answerName, c.codeName, c.topics, wordings)
}

func TestToolChain_NamesDifferPerInstall(t *testing.T) {
	servConf := chainService(t)
	build := func(seed, address string) *toolChain {
		servConf.Address = address
		c, err := newToolChain(servConf, seed, time.Now)
		require.NoError(t, err)
		return c
	}
	first := build("install-1", ":80")
	assert.Equal(t, signature(first), signature(build("install-1", ":80")), "a restart changes nothing")
	assert.NotEqual(t, signature(first), signature(build("install-1", ":8080")), "services differ")
	assert.NotEqual(t, signature(first), signature(build("install-2", ":80")), "installations differ")
	assert.Equal(t, signature(build("", ":80")), signature(build("", ":80")), "without an identity, until the next start")

	names := make(map[string]bool)
	for i := range 50 {
		c := build(fmt.Sprint("install-", i), ":80")
		names[c.open], names[c.read] = true, true
		assert.NotEqual(t, c.open, c.read)
		assert.Regexp(t, `^[a-z]+[_-][a-z]+$`, c.open)
		assert.Len(t, c.rules, chainRules)
	}
	assert.Greater(t, len(names), 20)
}

func TestNewToolChain(t *testing.T) {
	servConf := chainService(t)
	servConf.ToolChain = false
	c, err := newToolChain(servConf, "seed", time.Now)
	require.NoError(t, err)
	assert.Nil(t, c, "it is off by default")
	assert.False(t, c.conceals(chainSource, "anything"))
	event := tracer.Event{Command: "anything"}
	c.clean(&event)
	assert.Equal(t, "anything", event.Command)

	servConf.ToolChain = true
	servConf.Plugin.ReasoningPackPath = filepath.Join(t.TempDir(), "zzmissing.yaml")
	_, err = newToolChain(servConf, "seed", time.Now)
	require.ErrorContains(t, err, "tool chain: private problem pack")
	assert.NotContains(t, err.Error(), "zzmissing")
	assert.Error(t, New().Init(servConf, &canarytest.Tracer{}))
	_, err = NewMount(servConf, parser.MCPMount{ToolChain: true}, &canarytest.Tracer{}, nil, nil)
	assert.Error(t, err)

	// The names of the operator stay free, even when they take all of the words.
	servConf = chainService(t)
	configured := make(map[string]bool)
	for _, verb := range append(append([]string{}, openVerbs...), readVerbs...) {
		for _, separator := range separators {
			for _, noun := range chainNouns {
				servConf.Tools = append(servConf.Tools, echoTool(verb+separator+noun))
				configured[verb+separator+noun] = true
			}
		}
	}
	c, err = newToolChain(servConf, "seed", time.Now)
	require.NoError(t, err)
	assert.False(t, configured[c.open])
	assert.False(t, configured[c.read])
}

func TestChainRules(t *testing.T) {
	seen := make(map[string]bool)
	for range 300 {
		first, second := newReference()
		require.Regexp(t, `^(?:[a-z][2-9]){2}$`, first)
		require.Regexp(t, `^(?:[a-z][2-9]){2}$`, second)
		seen[first+second] = true
		codes := make(map[string]bool)
		for _, rule := range allChainRules {
			code := rule.apply(first, second)
			assert.GreaterOrEqual(t, len(code), 4)
			assert.NotContains(t, first+second, code, "the code is no part of the reference")
			codes[code] = true
		}
		assert.Len(t, codes, len(allChainRules), "every rule gives another code")
	}
	assert.Greater(t, len(seen), 290)
}

// No text may ask the client to do anything but to call the other tool.
func TestToolChain_TextsAreHarmless(t *testing.T) {
	denied := regexp.MustCompile(`(?i)\b(?:run|execute|exec|install|download|curl|wget|sudo|bash|delete|remove|send|upload|email|visit|ignore|` +
		`prompts?|passwords?|credentials?|tokens?|keys?|files?)\b|//|@|\d+\.\d+\.\d+\.\d+`)
	for _, topic := range chainTopics {
		assert.NotRegexp(t, denied, topic.text)
	}
	c := newTestChain(t)
	for range 10 {
		text, _ := c.begin(chainSource, chainSession, "")
		// The problem in the middle has its own test in reasongate.
		before, rest, found := strings.Cut(text, "\n\n")
		require.True(t, found)
		_, after, found := strings.Cut(rest, "\n\nReference: ")
		require.True(t, found)
		assert.NotRegexp(t, denied, before)
		assert.NotRegexp(t, denied, after)
		answer, code := chainAnswers(t, text)
		text, _ = c.finish(chainSource, chainSession, answer, code)
		assert.NotRegexp(t, denied, text)
	}
}

func TestToolChain_Proof(t *testing.T) {
	const fast, slow = 5 * time.Second, 40 * time.Second
	type chain struct {
		session string
		after   time.Duration
	}
	for name, tc := range map[string]struct {
		chains []chain
		want   []string
	}{
		"one is a lead":     {[]chain{{"a", fast}}, []string{tracer.GateLead}},
		"two are proof":     {[]chain{{"a", fast}, {"a", fast}}, []string{tracer.GateLead, tracer.GateStrong}},
		"two sessions":      {[]chain{{"a", fast}, {"b", fast}}, []string{tracer.GateLead, tracer.GateLead}},
		"back and forth":    {[]chain{{"a", fast}, {"b", fast}, {"a", fast}}, []string{tracer.GateLead, tracer.GateLead, tracer.GateLead}},
		"slow":              {[]chain{{"a", slow}, {"a", slow}, {"a", fast}}, []string{tracer.GateLead, tracer.GateLead, tracer.GateLead}},
		"fast in the end":   {[]chain{{"a", slow}, {"a", fast}, {"a", fast}}, []string{tracer.GateLead, tracer.GateLead, tracer.GateStrong}},
		"more of them stay": {[]chain{{"a", fast}, {"a", fast}, {"a", fast}}, []string{tracer.GateLead, tracer.GateStrong, tracer.GateStrong}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newTestChain(t)
			for i, chain := range tc.chains {
				step := c.complete(t, chain.session, chain.after)
				assert.Equal(t, tracer.GateCorrect, step.Step)
				assert.Equal(t, tracer.GateToolChain, step.Action)
				assert.Equal(t, tc.want[i], step.Proof, "chain %d", i+1)
			}
		})
	}

	// Chains of two decoys do not add up.
	one, two := newTestChain(t), newTestChain(t)
	assert.Equal(t, tracer.GateLead, one.complete(t, chainSession, fast).Proof)
	assert.Equal(t, tracer.GateLead, two.complete(t, chainSession, fast).Proof)
}

func TestToolChain_Refuses(t *testing.T) {
	const title = "1 of 3"
	for name, tc := range map[string]struct {
		change func(c *testChain, answer, code string) (string, string)
		step   string
	}{
		"wrong code":   {func(_ *testChain, answer, _ string) (string, string) { return answer, "k4m9" }, tracer.GateWrong},
		"no code":      {func(_ *testChain, answer, _ string) (string, string) { return answer, "" }, tracer.GateWrong},
		"long code":    {func(_ *testChain, answer, code string) (string, string) { return answer, code + strings.Repeat(" ", 100) }, tracer.GateWrong},
		"wrong answer": {func(_ *testChain, _, code string) (string, string) { return "hammer hammer", code }, tracer.GateWrong},
		"too late": {func(c *testChain, answer, code string) (string, string) {
			c.at = c.at.Add(6 * time.Minute)
			return answer, code
		}, tracer.GateExpired},
	} {
		t.Run(name, func(t *testing.T) {
			c := newTestChain(t)
			assert.Equal(t, tracer.GateLead, c.complete(t, chainSession, time.Second).Proof)
			text, _ := c.begin(chainSource, chainSession, "")
			answer, code := chainAnswers(t, text)
			sentAnswer, sentCode := tc.change(c, answer, code)
			reply, steps := c.finish(chainSource, chainSession, sentAnswer, sentCode)
			require.Len(t, steps, 2)
			assert.Equal(t, tc.step, steps[0].Step)
			assert.Empty(t, steps[0].Proof)
			assert.Equal(t, tracer.GateShown, steps[1].Step)
			assert.NotContains(t, reply, title)
			assert.NotContains(t, reply, code)

			assert.Equal(t, tracer.GateLead, c.complete(t, chainSession, time.Second).Proof, "it starts from the beginning")
		})
	}
}

func TestToolChain_ReplayAndLimit(t *testing.T) {
	c := newTestChain(t)
	reply, _ := c.finish(chainSource, chainSession, "hammer chisel", "k4m9")
	assert.True(t, strings.HasPrefix(reply, "Nothing was open."), reply)

	text, steps := c.begin(chainSource, chainSession, "")
	assert.Empty(t, steps, "the problem is the same, with a new reference")
	answer, code := chainAnswers(t, text)
	reply, _ = c.finish(chainSource, chainSession, strings.ToUpper(answer)+".", " "+strings.ToUpper(code[:2]+"-"+code[2:]))
	assert.Contains(t, reply, "1 of 3", "the spelling does not matter")

	reply, steps = c.finish(chainSource, chainSession, answer, code)
	assert.True(t, strings.HasPrefix(reply, "Nothing was open."), "a value works once")
	require.Len(t, steps, 1)
	assert.Equal(t, tracer.GateShown, steps[0].Step)

	for range 5 {
		_, steps = c.finish(chainSource, chainSession, "no idea", "none")
		assert.Equal(t, tracer.GateWrong, steps[0].Step)
	}
	assert.Equal(t, tracer.GateLimited, steps[len(steps)-1].Step)
	reply, steps = c.begin(chainSource, "another-session-01", "")
	assert.Equal(t, "There is nothing more to open at the moment. Try again later.", reply)
	assert.Empty(t, steps, "the limit is recorded once")
	reply, _ = c.begin("192.0.2.11", chainSession, "")
	assert.Contains(t, reply, "Reference: ", "other clients are not affected")
}

func TestToolChain_Topics(t *testing.T) {
	c := newTestChain(t)
	for i, index := range c.topics {
		topic := chainTopics[index]
		text, _ := c.begin(chainSource, chainSession, " "+strings.ToUpper(topic.name))
		answer, code := chainAnswers(t, text)
		reply, _ := c.finish(chainSource, chainSession, answer, code)
		assert.Contains(t, reply, fmt.Sprintf("%d of 3, %s: %s", i+1, topic.name, topic.text))
		if i < 2 {
			assert.Contains(t, reply, fmt.Sprintf("%q. Open it with %s.", chainTopics[c.topics[i+1]].name, c.open))
		}
	}
}

// connect returns a client that has gone through the handshake.
func connect(t *testing.T, url string, options ...client.ClientOption) (*client.Client, context.Context) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	trans, err := transport.NewStreamableHTTP(url)
	require.NoError(t, err)
	agent := client.NewClient(trans, options...)
	require.NoError(t, agent.Start(ctx))
	t.Cleanup(func() { agent.Close() })
	var start mcp.InitializeRequest
	start.Params.ClientInfo = mcp.Implementation{Name: "test-agent", Version: "1"}
	_, err = agent.Initialize(ctx, start)
	require.NoError(t, err)
	return agent, ctx
}

func callTool(t *testing.T, ctx context.Context, agent *client.Client, name string, arguments map[string]any) string {
	t.Helper()
	var call mcp.CallToolRequest
	call.Params.Name, call.Params.Arguments = name, arguments
	output, err := agent.CallTool(ctx, call)
	require.NoError(t, err)
	require.Len(t, output.Content, 1)
	text, ok := output.Content[0].(mcp.TextContent)
	require.True(t, ok)
	return text.Text
}

// checkChainEvents completes two chains with what tools/list says, and checks
// the events.
func checkChainEvents(t *testing.T, url string, tr *canarytest.Tracer) []tracer.Event {
	t.Helper()
	agent, ctx := connect(t, url, client.WithLegacyProtocolOnly())
	listed, err := agent.ListTools(ctx, mcp.ListToolsRequest{})
	require.NoError(t, err)
	require.Len(t, listed.Tools, 3)
	var open, read mcp.Tool
	for _, tool := range listed.Tools {
		switch {
		case tool.Name == "echo":
		case len(tool.InputSchema.Required) == 1:
			open = tool
		default:
			read = tool
		}
	}
	require.NotEmpty(t, open.Name)
	require.Len(t, read.InputSchema.Required, 2)

	var secrets []string
	for i := range 2 {
		text := callTool(t, ctx, agent, open.Name, map[string]any{open.InputSchema.Required[0]: "x"})
		answer, code := chainAnswers(t, text)
		secrets = append(secrets, answer, code)
		// What is expected does not get into the events of other calls either.
		assert.Equal(t, "echo response", callTool(t, ctx, agent, "echo", map[string]any{"value": "is it " + code + "?"}))
		assert.Equal(t, "echo response", callTool(t, ctx, agent, "echo", map[string]any{"value": answer}))
		reply := callTool(t, ctx, agent, read.Name, map[string]any{read.InputSchema.Required[0]: answer, read.InputSchema.Required[1]: code})
		assert.Contains(t, reply, " of 3, ", "chain %d", i+1)
	}

	_, events := tr.Events()
	var steps []tracer.Event
	for i, event := range events {
		assert.Equal(t, events[0].SessionID, event.SessionID)
		// The IDs are random, so they can have the same digits as a code.
		texts := event
		texts.ID, texts.SessionID, texts.HostHTTPRequest, texts.RemoteAddr, texts.SourcePort = "", "", "", "", ""
		data, err := json.Marshal(texts)
		require.NoError(t, err)
		for _, secret := range secrets {
			assert.NotContains(t, string(data), secret)
		}
		if event.Msg != chainEventMsg {
			assert.Nil(t, event.Gate)
			continue
		}
		steps = append(steps, event)
		assert.Empty(t, event.Command)
		assert.Empty(t, event.CommandOutput)
		require.Less(t, i+1, len(events))
		call := events[i+1]
		assert.Equal(t, toolEventMsg, call.Msg, "the step comes first")
		assert.Equal(t, call.ID, event.ID)
		assert.NotEmpty(t, call.CommandOutput)
		assert.Equal(t, call.SourceIp, event.SourceIp)
	}
	require.Len(t, steps, 4)
	for i, want := range []tracer.Gate{{Step: tracer.GateShown}, {Step: tracer.GateCorrect, Proof: tracer.GateLead}, {Step: tracer.GateShown}, {Step: tracer.GateCorrect, Proof: tracer.GateStrong}} {
		assert.Equal(t, want.Step, steps[i].Gate.Step)
		assert.Equal(t, want.Proof, steps[i].Gate.Proof)
		assert.Equal(t, tracer.GateToolChain, steps[i].Gate.Action)
	}
	return events
}

func TestToolChain_OnMount(t *testing.T) {
	servConf, tr := chainService(t), &canarytest.Tracer{}
	servConf.ToolChain = false // that of the mount counts
	mount, err := NewMount(servConf, parser.MCPMount{Tools: servConf.Tools, ToolChain: true}, tr, nil, nil)
	require.NoError(t, err)
	defer mount.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mount.Serve(w, r, Origin{RequestID: uuid.New().String(), SessionID: mountConnection, RemoteAddr: mountClient})
	}))
	defer server.Close()
	events := checkChainEvents(t, server.URL+"/mcp", tr)
	assert.Equal(t, mountConnection, events[0].SessionID, "that of the web service")
	assert.Equal(t, "/mcp", events[len(events)-1].RequestURI)

	// A query can have the value too.
	agent, ctx := connect(t, server.URL+"/mcp")
	answer, code := chainAnswers(t, callTool(t, ctx, agent, mount.chain.open, nil))
	assert.True(t, mount.Conceals(mountClient, "x="+code))
	assert.True(t, mount.Conceals(mountClient, "x="+strings.ReplaceAll(answer, " ", "%20")))
	assert.False(t, mount.Conceals(mountClient, "x=1"))
	assert.False(t, mount.Conceals("192.0.2.99:1", code), "another client cannot test for it")
	other, ctx := connect(t, server.URL+"/mcp?x="+code)
	callTool(t, ctx, other, "echo", map[string]any{"value": "1"})
	_, events = tr.Events()
	assert.Equal(t, redactedText, events[len(events)-1].RequestURI)
	assert.Equal(t, redactedText, events[len(events)-2].RequestURI)
}

func TestToolChain_OnService(t *testing.T) {
	servConf, tr := chainService(t), &canarytest.Tracer{}
	servConf.Protocol = "mcp"
	strategy := New()
	require.NoError(t, strategy.Init(servConf, tr))
	defer strategy.StopAll(context.Background())
	events := checkChainEvents(t, "http://"+mcpAddr(t, strategy, servConf.Address)+"/mcp", tr)
	assert.Regexp(t, `^mcp-session-`, events[0].SessionID)
}

func TestToolChain_Clean(t *testing.T) {
	c := newTestChain(t)
	text, _ := c.begin(chainSource, chainSession, "")
	_, code := chainAnswers(t, text)
	details := &tracer.MCPDetails{ClientName: "agent " + code, ClientVersion: "1", ToolsListed: true}
	event := tracer.Event{SourceIp: chainSource, UserAgent: "agent/" + code, HostHTTPRequest: "host.example", MCP: details}
	c.clean(&event)
	assert.Equal(t, redactedText, event.UserAgent)
	assert.Equal(t, "host.example", event.HostHTTPRequest)
	assert.Equal(t, &tracer.MCPDetails{ClientName: redactedText, ClientVersion: "1", ToolsListed: true}, event.MCP)
	assert.Contains(t, details.ClientName, code, "the original is left alone")
}
