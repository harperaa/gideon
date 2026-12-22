package builder

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func detonationCore(address string) *parser.GideonCoreConfigurations {
	core := &parser.GideonCoreConfigurations{}
	core.Core.Detonation = parser.Detonation{
		Enabled: true, Runner: parser.DetonationRunnerFake,
		API: parser.DetonationAPI{Enabled: true, ListenAddress: address, BearerToken: "token"},
	}
	return core
}

func TestCheckDetonationAPI(t *testing.T) {
	services := []parser.GideonServiceConfiguration{{Protocol: "http", Address: ":8080"}}
	require.NoError(t, CheckDetonationAPI(&parser.GideonCoreConfigurations{}, services))
	require.NoError(t, CheckDetonationAPI(detonationCore(""), services))

	for want, change := range map[string]func(*parser.GideonCoreConfigurations){
		parser.DetonationTokenEnvVar: func(c *parser.GideonCoreConfigurations) { c.Core.Detonation.API.BearerToken = " " },
		"honeypot service http":      func(c *parser.GideonCoreConfigurations) { c.Core.Detonation.API.ListenAddress = "127.0.0.1:8080" },
		"prometheus listener": func(c *parser.GideonCoreConfigurations) {
			c.Core.Prometheus = parser.Prometheus{Enabled: true, Port: ":2115"}
		},
		liveEventsName: func(c *parser.GideonCoreConfigurations) {
			c.Core.Tracings.LiveEvents.Enabled = true
			c.Core.Detonation.API.ListenAddress = parser.DefaultLiveEventsListenAddress
		},
		analystChatName: func(c *parser.GideonCoreConfigurations) {
			c.Core.Analyst = parser.Analyst{Enabled: true, Chat: parser.AnalystChat{Enabled: true}}
			c.Core.Detonation.API.ListenAddress = parser.DefaultAnalystChatListenAddress
		},
		analystModelName: func(c *parser.GideonCoreConfigurations) {
			c.Core.Analyst = parser.Analyst{Enabled: true}
			c.Core.Detonation.API.ListenAddress = "127.0.0.1:11434"
		},
		sampleUploadName: func(c *parser.GideonCoreConfigurations) {
			c.Core.Artifacts.Upload.Enabled = true
			c.Core.Detonation.API.ListenAddress = parser.DefaultUploadListenAddress
		},
		canaryAPIName: func(c *parser.GideonCoreConfigurations) {
			c.Core.Canaries = parser.Canaries{Enabled: true, API: parser.CanaryAPI{Enabled: true}}
			c.Core.Detonation.API.ListenAddress = parser.DefaultCanaryAPIListenAddress
		},
	} {
		t.Run(want, func(t *testing.T) {
			core := detonationCore("")
			change(core)
			assert.ErrorContains(t, CheckDetonationAPI(core, services), want)
		})
	}
}

// The API is in another process, but a decoy must not take its place.
func TestBuilder_DecoysLeaveTheDetonationAPIAlone(t *testing.T) {
	address := freeLoopbackAddr(t)
	b := NewBuilder()
	b.gideonCoreConfigurations = detonationCore(address)
	b.traceStrategy = func(tracer.Event) {}
	b.gideonServicesConfiguration = []parser.GideonServiceConfiguration{httpServiceOn(address)}
	require.ErrorContains(t, b.Run(), "conflicts with honeypot service")

	b.gideonServicesConfiguration = nil
	require.NoError(t, b.Run())
	defer b.Close()
	assert.ErrorContains(t, b.DeployService(httpServiceOn(address)), "conflicts with the detonation API")
	require.NoError(t, b.Reload([]parser.GideonServiceConfiguration{httpServiceOn(address)}))
	assert.Empty(t, b.gideonServicesConfiguration)
}

func TestEventOutput(t *testing.T) {
	logOutput, formatter, level := log.StandardLogger().Out, log.StandardLogger().Formatter, log.GetLevel()
	defer func() {
		log.SetOutput(logOutput)
		log.SetFormatter(formatter)
		log.SetLevel(level)
	}()
	core := &parser.GideonCoreConfigurations{}
	core.Core.Logging.LogsPath = filepath.Join(t.TempDir(), "logs")
	output, err := NewEventOutput(core)
	require.NoError(t, err)
	output.TraceEvent(tracer.Event{Msg: "Detonation", ID: "job", Detonation: &tracer.Detonation{Status: "completed"}})
	require.NoError(t, output.Close())

	data, err := os.ReadFile(core.Core.Logging.LogsPath)
	require.NoError(t, err)
	var line struct {
		Event tracer.Event `json:"event"`
	}
	require.NoError(t, json.Unmarshal(data, &line))
	assert.Equal(t, "job", line.Event.ID)
	assert.NotEmpty(t, line.Event.DateTime)
	assert.Equal(t, "completed", line.Event.Detonation.Status)

	core.Core.Logging.LogsPath = filepath.Join(t.TempDir(), "none", "logs")
	_, err = NewEventOutput(core)
	require.ErrorContains(t, err, "starting event output")
}

func TestDetonation_IsOmittedFromOtherEvents(t *testing.T) {
	data, err := json.Marshal(tracer.Event{Msg: "New event"})
	require.NoError(t, err)
	assert.NotContains(t, string(data), "Detonation")
}

// The honeypot has no detonation endpoint, whatever its configuration says.
func TestBuilder_StartsNoDetonationAPI(t *testing.T) {
	address := freeLoopbackAddr(t)
	b := NewBuilder()
	b.gideonCoreConfigurations = detonationCore(address)
	b.traceStrategy = func(tracer.Event) {}
	require.NoError(t, b.Run())
	defer b.Close()
	_, err := net.DialTimeout("tcp", address, time.Second)
	assert.Error(t, err)
}
