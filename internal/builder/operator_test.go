package builder

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// analystBuilder needs a model address where nothing listens.
func analystBuilder(chatAddress, modelAddress, token string) *Builder {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Analyst = parser.Analyst{
		Enabled: true,
		Host:    "http://" + modelAddress,
		Chat:    parser.AnalystChat{Enabled: chatAddress != "", ListenAddress: chatAddress, BearerToken: token},
	}
	b.traceStrategy = func(tracer.Event) {}
	return b
}

func TestBuilder_OperatorFeaturesAreOffByDefault(t *testing.T) {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.traceStrategy = func(tracer.Event) {}
	require.NoError(t, b.Run())
	defer b.Close()
	assert.Nil(t, b.analyst)
	assert.Nil(t, b.enricher)
	assert.Empty(t, b.operatorAddresses())
}

func TestBuilder_AnalystChat(t *testing.T) {
	addresses := freeLoopbackAddrs(t, 3)
	b := analystBuilder(addresses[0], addresses[1], "token")
	forwarded := make(chan tracer.Event, 1)
	b.traceStrategy = func(event tracer.Event) { forwarded <- event }
	require.NoError(t, b.Run())
	address := b.analyst.ChatAddr()

	response, err := http.Post("http://"+address+"/analyst/ask", "application/json", strings.NewReader(`{"question":"q"}`))
	require.NoError(t, err)
	response.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, response.StatusCode)

	b.traceStrategy(tracer.Event{ID: "traced"})
	assert.Equal(t, "traced", (<-forwarded).ID, "events still reach the outputs")

	assert.ErrorContains(t, b.DeployService(httpServiceOn(address)), "conflicts with the analyst chat")
	model := b.analystModelAddress
	assert.ErrorContains(t, b.DeployService(httpServiceOn(model)), "conflicts with the local analyst model")
	free := httpServiceOn(addresses[2])
	require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{httpServiceOn(address), httpServiceOn(model), free}))
	assert.Equal(t, []parser.GideonServiceConfiguration{free}, b.gideonServicesConfiguration)

	require.NoError(t, b.Close())
	assert.Nil(t, b.analyst)
	_, err = net.DialTimeout("tcp", address, time.Second)
	assert.Error(t, err)
}

func TestBuilder_AnalystRefusesUnsafeSetups(t *testing.T) {
	addresses := freeLoopbackAddrs(t, 2)
	address, model := addresses[0], addresses[1]
	_, port, err := net.SplitHostPort(address)
	require.NoError(t, err)

	t.Run("no token", func(t *testing.T) {
		assert.ErrorContains(t, analystBuilder(address, model, " ").Run(), parser.AnalystTokenEnvVar)
	})
	t.Run("decoy address", func(t *testing.T) {
		b := analystBuilder(address, model, "token")
		b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{httpServiceOn(":" + port)}
		assert.ErrorContains(t, b.Run(), "conflicts with honeypot service")
		assert.Nil(t, b.serviceGroup, "no honeypot service may start")
	})
	t.Run("prometheus address", func(t *testing.T) {
		b := analystBuilder(address, model, "token")
		b.gideonCoreConfigurations.Core.Prometheus = parser.Prometheus{Enabled: true, Path: "/metrics", Port: ":" + port}
		assert.ErrorContains(t, b.Run(), "conflicts with the prometheus listener")
	})
	t.Run("live event stream address", func(t *testing.T) {
		b := analystBuilder(address, model, "token")
		b.gideonCoreConfigurations.Core.Tracings.LiveEvents = parser.LiveEvents{Enabled: true, ListenAddress: address, BearerToken: "token"}
		defer b.Close()
		assert.ErrorContains(t, b.Run(), "conflicts with the live event stream")
	})
	t.Run("decoy in place of the model", func(t *testing.T) {
		b := analystBuilder("", model, "")
		b.gideonCoreConfigurations.Core.Analyst.Host = ""
		b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{httpServiceOn(":11434")}
		assert.ErrorContains(t, b.Run(), "local analyst model address 127.0.0.1:11434 conflicts")
	})
	t.Run("invalid provider", func(t *testing.T) {
		b := analystBuilder("", model, "")
		b.gideonCoreConfigurations.Core.Analyst.Provider = "other"
		assert.ErrorContains(t, b.Run(), "starting analyst")
	})
}

func TestLocalModelAddress(t *testing.T) {
	for host, want := range map[string]string{
		"":                           "127.0.0.1:11434",
		"http://localhost:8000/v1":   "localhost:8000",
		"http://127.0.0.1/v1":        "127.0.0.1:80",
		"https://[::1]/v1":           "[::1]:443",
		"https://llm.example.com/v1": "",
		"http://192.0.2.1:11434":     "",
	} {
		assert.Equal(t, want, localModelAddress(parser.Analyst{Provider: "local", Host: host}), "host %q", host)
	}
	assert.Empty(t, localModelAddress(parser.Analyst{Provider: "openai"}))
	assert.Empty(t, localModelAddress(parser.Analyst{Provider: "none", Host: "http://localhost:8000"}))
}

func TestBuilder_AnalystWithoutModel(t *testing.T) {
	addresses := freeLoopbackAddrs(t, 2)
	b := analystBuilder(addresses[0], addresses[1], "token")
	b.gideonCoreConfigurations.Core.Analyst.Provider = "none"
	require.NoError(t, b.Run())
	defer b.Close()
	assert.Empty(t, b.analystModelAddress)

	path := "/analyst/artifacts/" + strings.Repeat("a", 64) + "/reanalyze"
	for token, want := range map[string]int{"token": http.StatusServiceUnavailable, "other": http.StatusUnauthorized} {
		request, err := http.NewRequest(http.MethodPost, "http://"+b.analyst.ChatAddr()+path, nil)
		require.NoError(t, err)
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(request)
		require.NoError(t, err)
		response.Body.Close()
		assert.Equal(t, want, response.StatusCode, "no report directory is configured")
	}
}

func TestBuilder_Enrichment(t *testing.T) {
	b := NewBuilder()
	b.gideonCoreConfigurations = &parser.GideonCoreConfigurations{}
	b.gideonCoreConfigurations.Core.Enrichment = parser.Enrichment{Enabled: true}
	b.traceStrategy = func(tracer.Event) {}
	assert.ErrorContains(t, b.Run(), "has no source")

	// Documentation addresses are never looked up, so this resolves nothing.
	b.gideonCoreConfigurations.Core.Enrichment.ReverseDNS = true
	require.NoError(t, b.Run())
	assert.NotNil(t, b.enricher)
	b.traceStrategy(tracer.Event{SourceIp: "192.0.2.1"})
	require.NoError(t, b.Close())
	assert.Nil(t, b.enricher)
}

type recordingTracer struct{ events []tracer.Event }

func (r *recordingTracer) TraceEvent(event tracer.Event) { r.events = append(r.events, event) }

func TestDeferredTracer(t *testing.T) {
	target, deferred := &recordingTracer{}, &deferredTracer{}
	deferred.TraceEvent(tracer.Event{ID: "early"})
	deferred.set(target)
	deferred.TraceEvent(tracer.Event{ID: "later"})
	assert.Equal(t, []tracer.Event{{ID: "later"}}, target.events)
}

// What the analyst produces must never reach a honeypot client.
func TestBuilder_AnalystDoesNotChangeDecoyReplies(t *testing.T) {
	var asked bool
	model := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer model.Close()
	b := artifactBuilder("", freeLoopbackAddr(t))
	b.gideonCoreConfigurations.Core.Artifacts.Enabled = false
	b.gideonCoreConfigurations.Core.Analyst = parser.Analyst{Enabled: true, Host: model.URL}
	require.NoError(t, b.Run())
	defer b.Close()

	response, err := http.Get("http://" + b.gideonServicesConfiguration[0].Address + "/")
	require.NoError(t, err)
	defer response.Body.Close()
	body := make([]byte, 16)
	n, _ := response.Body.Read(body)
	assert.Equal(t, "ok", string(body[:n]))
	assert.False(t, asked, "a reply does not wait for the model")
}
