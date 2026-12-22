package builder

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLiveEventsBuilder(address, token string) *Builder {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Tracings.LiveEvents = parser.LiveEvents{
		Enabled: true, ListenAddress: address, BearerToken: token,
	}
	b.traceStrategy = func(tracer.Event) {}
	return b
}

func httpServiceOn(address string) parser.GideonServiceConfiguration {
	return parser.GideonServiceConfiguration{Protocol: "http", Address: address}
}

func TestBuilderRun_LiveEventsDisabledByDefault(t *testing.T) {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.traceStrategy = func(tracer.Event) {}
	require.NoError(t, b.Run())
	defer b.Close()
	assert.Nil(t, b.liveEvents)
}

func TestBuilderRun_LiveEventsRequiresToken(t *testing.T) {
	b := newLiveEventsBuilder("127.0.0.1:0", " ")
	require.ErrorContains(t, b.Run(), parser.LiveEventsTokenEnvVar)
	assert.Nil(t, b.serviceGroup, "no honeypot service may start")
}

func TestBuilderRun_LiveEventsRejectsUsedAddresses(t *testing.T) {
	address := freeLoopbackAddr(t)
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)

	t.Run("honeypot service", func(t *testing.T) {
		b := newLiveEventsBuilder(address, "token")
		b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{httpServiceOn(":" + port)}
		require.ErrorContains(t, b.Run(), "conflicts with honeypot service")
	})
	t.Run("prometheus", func(t *testing.T) {
		b := newLiveEventsBuilder(address, "token")
		b.gideonCoreConfigurations.Core.Prometheus = parser.Prometheus{Enabled: true, Path: "/metrics", Port: ":" + port}
		require.ErrorContains(t, b.Run(), "conflicts with the prometheus listener")
	})
	t.Run("already bound", func(t *testing.T) {
		l, err := net.Listen("tcp", address)
		require.NoError(t, err)
		defer l.Close()
		require.Error(t, newLiveEventsBuilder(address, "token").Run())
	})
}

func TestBuilder_LiveEventsPortIsNeverADecoyPort(t *testing.T) {
	b := newLiveEventsBuilder("127.0.0.1:0", "token")
	require.NoError(t, b.Run())
	defer b.Close()
	taken := b.liveEvents.Addr()

	require.ErrorContains(t, b.DeployService(httpServiceOn(taken)), "conflicts with the live event stream")

	free := httpServiceOn(freeLoopbackAddr(t))
	require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{httpServiceOn(taken), free}))
	require.Len(t, b.gideonServicesConfiguration, 1)
	assert.Equal(t, free.Address, b.gideonServicesConfiguration[0].Address)
}

func TestBuilder_LiveEventsStreamsTracedEventsUntilClose(t *testing.T) {
	b := newLiveEventsBuilder("127.0.0.1:0", "token")
	forwarded := make(chan tracer.Event, 1)
	b.traceStrategy = func(event tracer.Event) { forwarded <- event }
	require.NoError(t, b.Run())
	address := b.liveEvents.Addr()

	req, err := http.NewRequest(http.MethodGet, "http://"+address+"/events", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer token")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	b.traceStrategy(tracer.Event{ID: "traced"})
	assert.Equal(t, "traced", (<-forwarded).ID)
	require.NoError(t, b.Close())

	var data string
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		if payload, ok := strings.CutPrefix(scanner.Text(), "data: "); ok {
			data = payload
		}
	}
	assert.Contains(t, data, `"ID":"traced"`)
	_, err = net.DialTimeout("tcp", address, time.Second)
	assert.Error(t, err)
}
