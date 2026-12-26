package canary

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/artifacts"
	"github.com/harperaa/gideon/v3/internal/tracer"
	dto "github.com/prometheus/client_model/go"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recorder struct {
	mu     sync.Mutex
	events []tracer.Event
	// block, when set, holds the detector until it is closed.
	block chan struct{}
}

func (r *recorder) TraceEvent(event tracer.Event) {
	if r.block != nil {
		<-r.block
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recorder) all() []tracer.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]tracer.Event(nil), r.events...)
}

func droppedCount(t *testing.T, reason string) int {
	t.Helper()
	var metric dto.Metric
	require.NoError(t, droppedTotal.WithLabelValues(reason).Write(&metric))
	return int(metric.GetCounter().GetValue())
}

var testOrigin =artifacts.Origin{
	Protocol: "HTTP", Service: "web decoy", SessionID: "session-1",
	RemoteAddr: "192.0.2.10:5555", SourceIP: "192.0.2.10", SourcePort: "5555",
}

func newDetector(t *testing.T, r *Registry, config DetectorConfig, tr tracer.Tracer) *Detector {
	t.Helper()
	d, err := NewDetector(config, r, tr)
	require.NoError(t, err)
	t.Cleanup(func() { d.Close(10 * time.Second) })
	return d
}

var roomy = DetectorConfig{RateLimitRequests: 1000, RateLimitWindowSeconds: 60, QueueSize: 1000}

func TestDetector_EveryPlace(t *testing.T) {
	r, _ := newRegistry(t)
	credential := mint(t, r, Request{Type: TypeCredential, Label: "app-database", Username: "dbadmin"})
	key := mint(t, r, Request{Type: TypeAPIKey, Label: "aws-backup"})
	secret := mint(t, r, Request{Type: TypeAPIKey, Label: "internal-api"})
	url := mint(t, r, Request{Type: TypeURL, Label: "report"})
	password := credential.Password
	basic := func(text string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(text)) }
	header := func(name, value string) HTTPRequest { return HTTPRequest{Header: http.Header{name: {value}}} }
	percent := strings.ReplaceAll(password, "-", "%2D")

	login := func(where, user, password string) func(*Detector) {
		return func(d *Detector) { d.Login(testOrigin, where, user, password) }
	}
	command := func(line string) func(*Detector) { return func(d *Detector) { d.Command(testOrigin, line) } }
	request := func(request HTTPRequest) func(*Detector) { return func(d *Detector) { d.HTTP(testOrigin, request) } }
	tcp := func(payload string, decoded map[string]string) func(*Detector) {
		return func(d *Detector) { d.TCP(testOrigin, payload, decoded) }
	}
	mcp := func(request MCPRequest) func(*Detector) { return func(d *Detector) { d.MCP(testOrigin, request) } }
	escaped := strings.ReplaceAll(password, "-", `\u002d`)

	for name, tc := range map[string]struct {
		send func(*Detector)
		// want is "<canary> <where>", or "" for no hit.
		want string
	}{
		"ssh login":              {login(tracer.CanarySSHLogin, "dbadmin", password), "app-database ssh_login"},
		"telnet login":           {login(tracer.CanaryTelnetLogin, "root", password), "app-database telnet_login"},
		"ftp login":              {login(tracer.CanaryFTPLogin, "root", password), "app-database ftp_login"},
		"password as the user":   {login(tracer.CanarySSHLogin, password, "x"), "app-database ssh_login"},
		"username alone":         {login(tracer.CanarySSHLogin, "dbadmin", "wrong"), ""},
		"longer password":        {login(tracer.CanarySSHLogin, "dbadmin", password+"x"), ""},
		"key as a password":      {login(tracer.CanarySSHLogin, "root", secret.Value), ""},
		"command":                {command("curl -H 'X-API-Key: " + secret.Value + "' http://192.0.2.1/"), "internal-api command"},
		"command with a url":     {command("wget http://192.0.2.1" + url.Value), ""},
		"ordinary command":       {command("uname -a"), ""},
		"basic login":            {request(header("Authorization", basic("dbadmin:"+password))), "app-database http_login"},
		"broken basic login":     {request(header("Authorization", "Basic !")), ""},
		"key in basic":           {request(header("Authorization", basic(secret.Value+":"))), "internal-api http_header"},
		"bearer":                 {request(header("Authorization", "Bearer "+secret.Value)), "internal-api http_header"},
		"signed request":         {request(header("Authorization", "AWS4-HMAC-SHA256 Credential="+key.Value+"/20260101/us-east-1/s3/aws4_request")), "aws-backup http_header"},
		"api key header":         {request(header("X-Api-Key", " "+secret.Value)), "internal-api http_header"},
		"short api key header":   {request(header("Api-Key", secret.Value)), "internal-api http_header"},
		"other header":           {request(header("User-Agent", secret.Value)), ""},
		"query":                  {request(HTTPRequest{RawQuery: "a=1&key=" + secret.Value}), "internal-api http_query"},
		"body":                   {request(HTTPRequest{Body: []byte(`{"key":"` + secret.Value + `"}`)}), "internal-api http_body"},
		"login form":             {request(HTTPRequest{Body: []byte("user=dbadmin&password=" + password)}), "app-database http_login"},
		"encoded login form":     {request(HTTPRequest{Body: []byte("password=" + percent)}), "app-database http_login"},
		"broken encoding":        {request(HTTPRequest{Body: []byte("%zz" + percent)}), "app-database http_login"},
		"tcp payload":            {tcp("SET key "+secret.Value+"\r\n", nil), "internal-api tcp_payload"},
		"password over tcp":      {tcp("AUTH "+password, nil), "app-database tcp_payload"},
		"decoded tcp field":      {tcp("\x03\x00", map[string]string{"a": "x", "user": password}), "app-database tcp_payload"},
		"beyond the tcp limit":   {tcp(strings.Repeat(" ", maxInputBytes)+secret.Value, nil), ""},
		"ordinary tcp payload":   {tcp("PING\r\n", nil), ""},
		"mcp header":             {mcp(MCPRequest{Header: http.Header{"X-Custom": {"a", secret.Value}}}), "internal-api mcp_header"},
		"mcp basic login":        {mcp(MCPRequest{Header: http.Header{"Authorization": {basic("a:" + password)}}}), "app-database mcp_header"},
		"mcp method":             {mcp(MCPRequest{Body: []byte(`{"method":"` + secret.Value + `"}`)}), "internal-api mcp_method"},
		"mcp argument":           {mcp(MCPRequest{Body: []byte(`{"method":"tools/call","params":{"arguments":{"a":[1,{"b":"` + escaped + `"}]}}}`)}), "app-database mcp_params"},
		"mcp argument name":      {mcp(MCPRequest{Body: []byte(`{"params":{"` + secret.Value + `":null}}`)}), "internal-api mcp_params"},
		"damaged mcp message":    {mcp(MCPRequest{Body: []byte(`{"params":{"a":"` + secret.Value)}), "internal-api mcp_params"},
		"ordinary mcp message":   {mcp(MCPRequest{Body: []byte(`{"method":"tools/list"}`)}), ""},
		"path":                   {request(HTTPRequest{Path: url.Value}), "report http_path"},
		"path with a slash":      {request(HTTPRequest{Path: url.Value + "/"}), "report http_path"},
		"below the path":         {request(HTTPRequest{Path: "/files" + url.Value + "/report.pdf"}), "report http_path"},
		"url in the query":       {request(HTTPRequest{RawQuery: "next=https%3A%2F%2Fwww.labs.example" + strings.ReplaceAll(url.Value, "/", "%2F")}), "report http_query"},
		"url in the referer":     {request(header("Referer", "https://www.labs.example"+url.Value)), "report http_header"},
		"url in the body":        {request(HTTPRequest{Body: []byte("u=https://www.labs.example" + url.Value)}), "report http_body"},
		"url in another header":  {request(header("User-Agent", url.Value)), ""},
		"key in the path":        {request(HTTPRequest{Path: "/" + secret.Value}), ""},
		"other shared path":      {request(HTTPRequest{Path: "/share/" + strings.Repeat("a", 24)}), ""},
		"start of a long body":   {request(HTTPRequest{Body: []byte(secret.Value + strings.Repeat(" ", 1<<20))}), "internal-api http_body"},
		"beyond the body limit":  {request(HTTPRequest{Body: []byte(strings.Repeat(" ", maxInputBytes) + secret.Value)}), ""},
		"beyond the query limit": {request(HTTPRequest{RawQuery: strings.Repeat("a", maxInputBytes-5) + secret.Value}), ""},
		"beyond the line limit":  {command(strings.Repeat(" ", maxInputBytes) + secret.Value), ""},
		"end of the limit":       {command(strings.Repeat(" ", maxInputBytes-len(secret.Value)) + secret.Value), "internal-api command"},
	} {
		t.Run(name, func(t *testing.T) {
			tr := &recorder{}
			d := newDetector(t, r, roomy, tr)
			tc.send(d)
			d.Close(10 * time.Second)
			events := tr.all()
			if tc.want == "" {
				assert.Empty(t, events)
				return
			}
			require.Len(t, events, 1)
			assert.Equal(t, tc.want, events[0].Canary.CanaryID+" "+events[0].Canary.Where)
		})
	}
}

func TestDetector_Event(t *testing.T) {
	r, path := newRegistry(t)
	minted := mint(t, r, Request{Type: TypeAPIKey, Label: "Internal API", Placements: []Placement{{Service: "ftp", Location: "/.env"}}})
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)

	d.HTTP(testOrigin, HTTPRequest{RawQuery: "a=" + minted.Value, Body: []byte(minted.Value + minted.Value)})
	d.Command(testOrigin, "echo "+minted.Value)
	require.Eventually(t, func() bool { return len(tr.all()) == 2 }, 10*time.Second, time.Millisecond, "once per request")
	require.NoError(t, r.Revoke("internal-api"))
	d.Command(testOrigin, "echo "+minted.Value)
	d.Close(10 * time.Second)

	events := tr.all()
	require.Len(t, events, 3)
	want := tracer.Event{
		Msg: "Canary triggered", Status: "Stateless", ID: "session-1", Protocol: "HTTP", Description: "web decoy",
		SourceIp: "192.0.2.10", SourcePort: "5555", RemoteAddr: "192.0.2.10:5555",
		Severity: "high", Stage: "canary",
		Canary: &tracer.Canary{
			CanaryID: "internal-api", Type: "api_key", Label: "Internal API",
			PlacedIn: []tracer.CanaryPlacement{{Service: "ftp", Location: "/.env"}},
			Where:    "http_query", FirstHit: true, HitCount: 1,
		},
	}
	assert.Equal(t, want, events[0])
	assert.Equal(t, 2, events[1].Canary.HitCount)
	assert.False(t, events[1].Canary.FirstHit)
	assert.False(t, events[1].Canary.Revoked)
	assert.True(t, events[2].Canary.Revoked)

	encoded, err := json.Marshal(events)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), minted.Value)
	assert.Equal(t, 1, strings.Count(string(encoded), "Revoked"), "omitted when false")

	hits, err := r.Hits("internal-api", 2)
	require.NoError(t, err)
	require.Len(t, hits, 2)
	assert.Equal(t, 3, hits[0].Canary.HitCount, "the newest first")
	assert.Equal(t, *events[2].Canary, hits[0].Canary)
	assert.NotEmpty(t, hits[0].DateTime)
	assert.Equal(t, "high canary", hits[0].Severity+" "+hits[0].Stage)

	metadata, err := r.Get("internal-api")
	require.NoError(t, err)
	assert.Equal(t, 3, metadata.HitCount)
	require.NotNil(t, metadata.LastHitAt)
	require.NoError(t, r.Close())
	assert.Contains(t, readFile(t, path), `"hitCount": 3`)
	assert.NotContains(t, readFile(t, path), minted.Value)
}

// A canary that comes from more than one session or address was passed on, or
// its thief came back.
func TestDetector_SeverityOfReuse(t *testing.T) {
	r, path := newRegistry(t)
	minted := map[string]Minted{}
	for _, label := range []string{"session", "address", "request", "restart"} {
		minted[label] = mint(t, r, Request{Type: TypeAPIKey, Label: label})
	}
	from := func(session, clientSession, ip string) artifacts.Origin {
		origin := testOrigin
		origin.SessionID, origin.ClientSession, origin.SourceIP = session, clientSession, ip
		return origin
	}
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)
	use := func(d *Detector, label string, origins ...artifacts.Origin) {
		for _, origin := range origins {
			d.Command(origin, "echo "+minted[label].Value)
		}
	}
	first := from("a", "", "192.0.2.10")
	use(d, "session", first, first, from("b", "", "192.0.2.10"), first)
	use(d, "address", first, from("a", "", "192.0.2.11"))
	use(d, "request", from("a", "client", "192.0.2.10"), from("b", "client", "192.0.2.10"), from("c", "other", "192.0.2.10"))
	use(d, "restart", first)
	d.Close(10 * time.Second)

	got := map[string][]string{}
	for _, event := range tr.all() {
		got[event.Canary.CanaryID] = append(got[event.Canary.CanaryID], event.Severity)
	}
	assert.Equal(t, map[string][]string{
		"session": {"high", "high", "critical", "critical"},
		"address": {"high", "critical"},
		"request": {"high", "high", "critical"},
		"restart": {"high"},
	}, got)
	hits, err := r.Hits("address", 1)
	require.NoError(t, err)
	assert.Equal(t, "critical", hits[0].Severity)

	require.NoError(t, r.Close())
	again := openRegistry(t, path)
	tr = &recorder{}
	d = newDetector(t, again, roomy, tr)
	use(d, "restart", first)
	d.Close(10 * time.Second)
	require.Len(t, tr.all(), 1)
	assert.Equal(t, "critical", tr.all()[0].Severity, "no session outlives a restart")
}

func TestDetector_SavesCountsWhileRunning(t *testing.T) {
	r, path := newRegistry(t)
	minted := mint(t, r, Request{Type: TypeURL, Label: "report"})
	d := newDetector(t, r, roomy, &recorder{})
	d.HTTP(testOrigin, HTTPRequest{Path: minted.Value})
	assert.Eventually(t, func() bool {
		data, err := os.ReadFile(path)
		return err == nil && strings.Contains(string(data), `"hitCount": 1`)
	}, 10*time.Second, 20*time.Millisecond)
}

func TestDetector_RateLimit(t *testing.T) {
	r, _ := newRegistry(t)
	one := mint(t, r, Request{Type: TypeURL, Label: "one"})
	two := mint(t, r, Request{Type: TypeURL, Label: "two"})
	tr := &recorder{}
	d := newDetector(t, r, DetectorConfig{RateLimitRequests: 2, RateLimitWindowSeconds: 3600, QueueSize: 100}, tr)
	dropped := droppedCount(t, dropRateLimited)

	for range 5 {
		d.HTTP(testOrigin, HTTPRequest{Path: one.Value})
	}
	d.HTTP(testOrigin, HTTPRequest{Path: two.Value})
	other := testOrigin
	other.SourceIP = "192.0.2.11"
	d.HTTP(other, HTTPRequest{Path: one.Value})
	d.Close(10 * time.Second)

	var got []string
	var reported int64
	for _, event := range tr.all() {
		if event.CanaryDrops != nil {
			assert.Zero(t, event.CanaryDrops.QueueFull)
			reported += event.CanaryDrops.RateLimited
			continue
		}
		got = append(got, fmt.Sprint(event.SourceIp, " ", event.Canary.CanaryID, " ", event.Canary.HitCount))
	}
	assert.EqualValues(t, 3, reported)
	assert.Equal(t, Dropped{RateLimited: 3}, r.Stats().Dropped)
	assert.Equal(t, []string{
		"192.0.2.10 one 1", "192.0.2.10 one 2",
		"192.0.2.10 two 1", // a first use is never dropped
		"192.0.2.11 one 3",
	}, got)
	assert.Equal(t, dropped+3, droppedCount(t, dropRateLimited))
}

func TestDetector_NeverWaits(t *testing.T) {
	r, _ := newRegistry(t)
	minted := mint(t, r, Request{Type: TypeURL, Label: "one"})
	tr := &recorder{block: make(chan struct{})}
	d := newDetector(t, r, DetectorConfig{RateLimitRequests: 100, RateLimitWindowSeconds: 60, QueueSize: 1}, tr)
	dropped := droppedCount(t, dropQueueFull)

	started := time.Now()
	for range 10 {
		d.HTTP(testOrigin, HTTPRequest{Path: minted.Value})
	}
	assert.Less(t, time.Since(started), 5*time.Second)
	assert.GreaterOrEqual(t, droppedCount(t, dropQueueFull), dropped+8)

	// Close gives up on a worker that is stuck, and later input is dropped.
	d.Close(10 * time.Millisecond)
	d.Close(10 * time.Millisecond)
	d.Command(testOrigin, "uname -a")
	close(tr.block)
	<-d.done
	assert.Zero(t, d.pendingBytes.Load())
}

func TestDetector_BoundsQueuedBytes(t *testing.T) {
	r, _ := newRegistry(t)
	tr := &recorder{block: make(chan struct{})}
	minted := mint(t, r, Request{Type: TypeURL, Label: "one"})
	d := newDetector(t, r, roomy, tr)
	d.HTTP(testOrigin, HTTPRequest{Path: minted.Value})
	large := strings.Repeat("x", 1<<20)
	for range 500 {
		d.Command(testOrigin, large)
	}
	assert.LessOrEqual(t, d.pendingBytes.Load(), int64(maxPendingBytes))
	assert.LessOrEqual(t, len(d.queue), maxPendingBytes/maxInputBytes)
	close(tr.block)
}

func TestDetector_SurvivesPanics(t *testing.T) {
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)

	r, _ := newRegistry(t)
	tr := &recorder{}
	d := newDetector(t, r, roomy, tr)
	d.observe(testOrigin, input{text: "x", scan: func(string) []string { panic("synthetic secret") }})
	minted := mint(t, r, Request{Type: TypeURL, Label: "one"})
	d.HTTP(testOrigin, HTTPRequest{Path: minted.Value})
	d.Close(10 * time.Second)
	assert.Len(t, tr.all(), 1)
	assert.Contains(t, output.String(), "panic while looking for canaries")
	assert.NotContains(t, output.String(), "synthetic secret")
}

func TestDetector_NilAndInvalid(t *testing.T) {
	var none *Detector
	assert.False(t, none.Enabled())
	none.Login(testOrigin, tracer.CanarySSHLogin, "a", "b")
	none.Command(testOrigin, "a")
	none.HTTP(testOrigin, HTTPRequest{Path: "/"})
	none.TCP(testOrigin, "a", nil)
	none.MCP(testOrigin, MCPRequest{})
	none.Close(time.Second)

	r, _ := newRegistry(t)
	_, err := NewDetector(DetectorConfig{}, r, &recorder{})
	assert.Error(t, err)
}

func TestHits_Bounded(t *testing.T) {
	r, _ := newRegistry(t)
	minted := mint(t, r, Request{Type: TypeURL, Label: "one"})
	hits, err := r.Hits("one", maxHits)
	require.NoError(t, err)
	assert.NotNil(t, hits)
	assert.Empty(t, hits)

	d := newDetector(t, r, roomy, &recorder{})
	for range maxHits + 20 {
		d.HTTP(testOrigin, HTTPRequest{Path: minted.Value})
	}
	d.Close(10 * time.Second)
	hits, err = r.Hits("one", maxHits)
	require.NoError(t, err)
	require.Len(t, hits, maxHits)
	assert.Equal(t, maxHits+20, hits[0].Canary.HitCount)
	_, err = r.Hits("nope", 1)
	assert.ErrorIs(t, err, ErrNotFound)
}
