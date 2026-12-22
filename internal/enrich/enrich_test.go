package enrich

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testKey = "synthetic-key-not-real"

type eventSink chan tracer.Event

func (s eventSink) TraceEvent(event tracer.Event) { s <- event }

type fakeResolver struct {
	names []string
	err   error
	calls atomic.Int32
}

func (r *fakeResolver) LookupAddr(context.Context, string) ([]string, error) {
	r.calls.Add(1)
	return r.names, r.err
}

func testConfig() Config {
	return Config{ReverseDNS: true, CacheTTL: time.Hour, LookupsPerMinute: 60_000, QueueSize: 8}
}

// testEnricher accepts documentation addresses and never uses the network.
func testEnricher(t *testing.T, config Config, resolver resolver) (*Enricher, eventSink) {
	t.Helper()
	sink := make(eventSink, 16)
	e, err := newEnricher(config, sink)
	require.NoError(t, err)
	e.resolver = resolver
	e.isPublic = func(netip.Addr) bool { return true }
	t.Cleanup(e.cancel)
	return e, sink
}

func counterValue(t *testing.T, counter prometheus.Counter) float64 {
	t.Helper()
	var metric dto.Metric
	require.NoError(t, counter.Write(&metric))
	return metric.GetCounter().GetValue()
}

func seen(ip string) tracer.Event { return tracer.Event{SourceIp: ip, Protocol: "SSH"} }

func TestEnricher_TracesOneEventPerAddress(t *testing.T) {
	resolver := &fakeResolver{names: []string{"scanner.example.com.", "bad name<script>", "b.example.com."}}
	e, sink := testEnricher(t, testConfig(), resolver)
	go e.run()

	nextCalls := 0
	strategy := e.Wrap(func(tracer.Event) { nextCalls++ })
	for range 5 {
		strategy(seen("198.51.100.7"))
	}
	assert.Equal(t, 5, nextCalls, "events are always passed on")

	select {
	case event := <-sink:
		assert.Equal(t, EventMsg, event.Msg)
		assert.Equal(t, "198.51.100.7", event.SourceIp)
		assert.Equal(t, []string{"scanner.example.com", "b.example.com"}, event.Enrichment.ReverseDNS)
		// The event itself must not start another lookup.
		event.SourceIp = "198.51.100.8"
		e.Observe(event)
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
	}
	e.Close(10 * time.Second)
	assert.Empty(t, sink)
	assert.EqualValues(t, 1, resolver.calls.Load(), "repeated addresses come from the cache")

	e.Observe(seen("198.51.100.9"))
	assert.Empty(t, e.queue, "nothing is queued after Close")
}

func TestEnricher_NoEventWithoutResult(t *testing.T) {
	e, _ := testEnricher(t, testConfig(), &fakeResolver{err: errors.New("no such host")})
	assert.Nil(t, e.lookup(context.Background(), netip.MustParseAddr("198.51.100.7")))
}

func TestEnricher_FullQueueDropsAndRetries(t *testing.T) {
	config := testConfig()
	config.QueueSize = 1
	e, _ := testEnricher(t, config, &fakeResolver{}) // no worker is running
	before := counterValue(t, droppedTotal.WithLabelValues(dropQueueFull))
	e.Observe(seen("198.51.100.1"))
	e.Observe(seen("198.51.100.2"))
	assert.Equal(t, before+1, counterValue(t, droppedTotal.WithLabelValues(dropQueueFull)))

	<-e.queue
	e.Observe(seen("198.51.100.2"))
	assert.Equal(t, netip.MustParseAddr("198.51.100.2"), <-e.queue, "a dropped address is tried again")
}

func TestEnricher_SkipsUnusableAddresses(t *testing.T) {
	e, _ := testEnricher(t, testConfig(), &fakeResolver{})
	e.isPublic = IsPublic
	for _, ip := range []string{"", "unknown", "127.0.0.1", "10.1.2.3", "::1", "fe80::1%eth0", "198.51.100.7", "::ffff:192.168.1.1"} {
		e.Observe(seen(ip))
	}
	assert.Empty(t, e.queue)
}

func TestIsPublic(t *testing.T) {
	for _, ip := range []string{
		"0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "192.0.2.1", "192.168.0.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1",
	} {
		assert.False(t, IsPublic(netip.MustParseAddr(ip)), ip)
	}
	assert.True(t, IsPublic(netip.MustParseAddr("1.1.1.1")))
	assert.True(t, IsPublic(netip.MustParseAddr("2606:4700:4700::1111")))
}

func TestNew_RequiresASource(t *testing.T) {
	config := testConfig()
	config.ReverseDNS = false
	_, err := New(config, make(eventSink, 1))
	assert.ErrorContains(t, err, "no source")

	config = testConfig()
	config.QueueSize = 0
	_, err = New(config, make(eventSink, 1))
	assert.ErrorContains(t, err, "greater than zero")
}

// mmdb builds a minimal ASN database with one record for 198.51.100.0/24.
func mmdb(t *testing.T) string {
	t.Helper()
	text := func(s string) []byte {
		if len(s) < 29 {
			return append([]byte{2<<5 | byte(len(s))}, s...)
		}
		return append([]byte{2<<5 | 29, byte(len(s) - 29)}, s...)
	}
	uint32Value := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{6<<5 | 4}, v) }
	uint16Value := func(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{5<<5 | 2}, v) }
	mapOf := func(pairs ...[]byte) []byte {
		out := []byte{7<<5 | byte(len(pairs)/2)}
		for _, part := range pairs {
			out = append(out, part...)
		}
		return out
	}

	const nodes = 24
	network := binary.BigEndian.Uint32([]byte{198, 51, 100, 0})
	var tree []byte
	record := func(v int) { tree = append(tree, byte(v>>16), byte(v>>8), byte(v)) }
	for depth := range nodes {
		next := depth + 1
		if next == nodes {
			next = nodes + 16 // the record at offset 0 of the data section
		}
		if network>>(31-depth)&1 == 0 {
			record(next)
			record(nodes)
		} else {
			record(nodes)
			record(next)
		}
	}
	data := mapOf(
		text("autonomous_system_number"), uint32Value(64500),
		text("autonomous_system_organization"), text("Example Networks"),
	)
	metadata := mapOf(
		text("binary_format_major_version"), uint16Value(2),
		text("binary_format_minor_version"), uint16Value(0),
		text("build_epoch"), uint32Value(1_700_000_000),
		text("database_type"), text("Example-ASN"),
		text("ip_version"), uint16Value(4),
		text("node_count"), uint32Value(nodes),
		text("record_size"), uint16Value(24),
	)
	file := append(tree, make([]byte, 16)...)
	file = append(file, data...)
	file = append(file, "\xab\xcd\xefMaxMind.com"...)
	file = append(file, metadata...)
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	require.NoError(t, os.WriteFile(path, file, 0o600))
	return path
}

func TestEnricher_ASN(t *testing.T) {
	config := testConfig()
	config.ReverseDNS = false
	config.ASNDatabase = mmdb(t)
	e, _ := testEnricher(t, config, nil)
	e.resolver = nil

	result := e.lookup(context.Background(), netip.MustParseAddr("198.51.100.200"))
	require.NotNil(t, result)
	assert.EqualValues(t, 64500, result.ASN)
	assert.Equal(t, "Example Networks", result.ASOrg)
	assert.Nil(t, e.lookup(context.Background(), netip.MustParseAddr("203.0.113.1")))
}

func TestNew_BadDatabase(t *testing.T) {
	config := testConfig()
	config.ASNDatabase = filepath.Join(t.TempDir(), "missing.mmdb")
	_, err := New(config, make(eventSink, 1))
	assert.ErrorContains(t, err, "ASN database")

	config.ASNDatabase = filepath.Join(t.TempDir(), "bad.mmdb")
	require.NoError(t, os.WriteFile(config.ASNDatabase, []byte("not a database"), 0o600))
	_, err = New(config, make(eventSink, 1))
	assert.ErrorContains(t, err, "ASN database")
}

// reputationStub points the only source of config at a local server.
func reputationStub(t *testing.T, config Config, handler http.HandlerFunc) *reputationSource {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	sources := reputationSources(config)
	require.Len(t, sources, 1)
	original := sources[0].url
	sources[0].url = func(addr netip.Addr) string {
		request, err := http.NewRequest(http.MethodGet, original(addr), nil)
		assert.NoError(t, err)
		assert.Equal(t, "https", request.URL.Scheme)
		return server.URL + request.URL.RequestURI()
	}
	return sources[0]
}

func TestReputation_AbuseIPDB(t *testing.T) {
	source := reputationStub(t, Config{AbuseIPDBKey: testKey}, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v2/check", r.URL.Path)
		assert.Equal(t, "198.51.100.7", r.URL.Query().Get("ipAddress"))
		assert.Equal(t, testKey, r.Header.Get("Key"))
		_, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":87,"isTor":true}}`))
	})
	got := source.lookup(context.Background(), netip.MustParseAddr("198.51.100.7"))
	require.NotNil(t, got)
	assert.Equal(t, SourceAbuseIPDB, got.Source)
	assert.Equal(t, 87, *got.Score)
	assert.Equal(t, []string{"tor"}, got.Categories)
}

func TestReputation_GreyNoise(t *testing.T) {
	source := reputationStub(t, Config{GreyNoiseKey: testKey}, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v3/community/198.51.100.7", r.URL.Path)
		assert.Equal(t, testKey, r.Header.Get("key"))
		_, _ = w.Write([]byte(`{"noise":true,"riot":false,"classification":"malicious"}`))
	})
	got := source.lookup(context.Background(), netip.MustParseAddr("198.51.100.7"))
	require.NotNil(t, got)
	assert.Nil(t, got.Score)
	assert.Equal(t, []string{"malicious", "internet-scanner"}, got.Categories)
}

func TestReputation_FailsQuietly(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"not found":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"server error": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"bad json":     func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"no score":     func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":{}}`)) },
		"bad score":    func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":{"abuseConfidenceScore":900}}`)) },
	} {
		t.Run(name, func(t *testing.T) {
			source := reputationStub(t, Config{AbuseIPDBKey: testKey}, handler)
			assert.Nil(t, source.lookup(context.Background(), netip.MustParseAddr("198.51.100.7")))
			assert.True(t, source.pausedUntil.IsZero())
		})
	}
}

func TestReputation_RedirectIsNotFollowed(t *testing.T) {
	var calls atomic.Int32
	source := reputationStub(t, Config{AbuseIPDBKey: testKey}, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	assert.Nil(t, source.lookup(context.Background(), netip.MustParseAddr("198.51.100.7")))
	assert.EqualValues(t, 1, calls.Load())
}

func TestReputation_PausesWhenRefused(t *testing.T) {
	var calls atomic.Int32
	source := reputationStub(t, Config{AbuseIPDBKey: testKey}, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	now := time.Unix(1000, 0)
	source.now = func() time.Time { return now }
	addr := netip.MustParseAddr("198.51.100.7")
	for range 3 {
		assert.Nil(t, source.lookup(context.Background(), addr))
	}
	assert.EqualValues(t, 1, calls.Load())
	now = now.Add(121 * time.Second)
	source.lookup(context.Background(), addr)
	assert.EqualValues(t, 2, calls.Load())
}
