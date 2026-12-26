package TCP

import (
	"io"
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/harperaa/gideon/v3/pkg/plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// exchange sends a payload to a decoy and returns everything it answers.
func exchange(t *testing.T, conf parser.GideonServiceConfiguration, tr tracer.Tracer, canaries *canary.Detector, payload string) string {
	t.Helper()
	conf.DeadlineTimeoutSeconds = 5
	strategy := newStrategyWithSessions()
	strategy.SetCanaries(canaries)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := listener.Accept(); err == nil {
			handleTCPConnection(conn, conf, tr, strategy)
		}
	}()
	client, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = client.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, client.(*net.TCPConn).CloseWrite())
	reply, err := io.ReadAll(client)
	require.NoError(t, err)
	<-done
	return string(reply)
}

func TestCanaries(t *testing.T) {
	name := registerTestWire(t, &testWirePlugin{onWire: func(exchange *plugin.WireContext) error {
		exchange.Metadata = map[string]string{"field": "decoded"}
		return nil
	}})
	echo := []parser.Command{{Regex: regexp.MustCompile(`(?s)^.*GET`), Handler: "+OK\r\n"}}
	for test, conf := range map[string]parser.GideonServiceConfiguration{
		"no commands":      {},
		"matched command":  {Commands: echo, WirePlugins: []string{name}},
		"unknown command":  {Commands: []parser.Command{{Regex: regexp.MustCompile("^PING"), Handler: "+PONG"}}},
		"binary protocol":  {Commands: echo, WireEncoding: "latin1"},
		"unfinished frame": {Commands: echo, Framing: &parser.Framing{Mode: "fixed", FixedSize: 4096}},
	} {
		t.Run(test, func(t *testing.T) {
			lab := canarytest.New(t)
			payload := "\x01GET " + lab.Mint(canary.TypeAPIKey, "internal-api").Value
			conf.Description = "tcp decoy"
			reply := exchange(t, conf, lab.Tracer, lab.Detector, payload)
			assert.Equal(t, exchange(t, conf, &mockTracer{}, nil, payload), reply, "the reply is the same as without canaries")

			hits := lab.Hits()
			_, others := lab.Tracer.Events()
			require.Len(t, hits, 1)
			require.NotEmpty(t, others)
			assert.Equal(t, "internal-api tcp_payload", hits[0].Canary.CanaryID+" "+hits[0].Canary.Where)
			assert.Equal(t, "TCP", hits[0].Protocol)
			assert.Equal(t, "tcp decoy", hits[0].Description)
			assert.Equal(t, "127.0.0.1", hits[0].SourceIp)
			assert.Equal(t, others[0].ID, hits[0].ID)
		})
	}
}

// A wire plugin can decode a value that is not readable in the payload.
func TestCanaries_DecodedByWirePlugin(t *testing.T) {
	lab := canarytest.New(t)
	key := lab.Mint(canary.TypeAPIKey, "internal-api").Value
	name := registerTestWire(t, &testWirePlugin{onWire: func(exchange *plugin.WireContext) error {
		exchange.Metadata = map[string]string{"user": key}
		return nil
	}})
	exchange(t, parser.GideonServiceConfiguration{
		Commands: []parser.Command{{Regex: regexp.MustCompile("^login"), Handler: "ok"}}, WirePlugins: []string{name},
	}, lab.Tracer, lab.Detector, "login")
	require.Len(t, lab.Hits(), 1)
}
