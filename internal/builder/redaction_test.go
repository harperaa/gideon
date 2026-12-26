package builder

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every output is behind the trace strategy, so what it gets has no values.
func TestBuilder_RedactsCanaries(t *testing.T) {
	b := canaryBuilder(t, "127.0.0.1:0")
	forwarded := make(chan tracer.Event, 16)
	b.traceStrategy = func(event tracer.Event) {
		// The tracer of the process can keep this strategy for later tests.
		select {
		case forwarded <- event:
		default:
		}
	}
	b.gideonCoreConfigurations.Core.Tracings.LiveEvents = parser.LiveEvents{
		Enabled: true, ListenAddress: "127.0.0.1:0", BearerToken: "synthetic-token",
	}
	require.NoError(t, b.Run())
	minted, err := b.canaryRegistry.Mint(canary.Request{Type: canary.TypeCredential, Label: "app-database"})
	require.NoError(t, err)

	request, err := http.NewRequest(http.MethodGet, "http://"+b.liveEvents.Addr()+"/events", nil)
	require.NoError(t, err)
	request.Header.Set("Authorization", "Bearer synthetic-token")
	stream, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	require.NoError(t, err)
	defer stream.Body.Close()
	require.Equal(t, http.StatusOK, stream.StatusCode)

	b.traceStrategy(tracer.Event{ID: "login", Protocol: "SSH", User: "root", Password: minted.Password})
	event := <-forwarded
	assert.Equal(t, "root [canary:app-database]", event.User+" "+event.Password)
	received := ""
	for buffer := make([]byte, 4096); !strings.Contains(received, "[canary:app-database]"); {
		n, err := stream.Body.Read(buffer)
		received += string(buffer[:n])
		require.NoError(t, err)
	}
	assert.NotContains(t, received, minted.Password)

	// Log messages can quote a client.
	var output bytes.Buffer
	log.SetOutput(&output)
	defer log.SetOutput(os.Stderr)
	log.WithError(errors.New("failed: "+minted.Password)).WithField("command", "x "+minted.Password).Warn("bad request " + minted.Password)
	log.SetOutput(os.Stderr)
	assert.Equal(t, 3, strings.Count(output.String(), "[canary:app-database]"), output.String())
	assert.NotContains(t, output.String(), minted.Password)

	trace := b.traceStrategy
	require.NoError(t, b.Close())
	trace(tracer.Event{Command: minted.Password})
	assert.Equal(t, "[canary:app-database]", (<-forwarded).Command, "also for an event that comes late")
}

func TestBuilder_RedactionIsOffWithoutCanaries(t *testing.T) {
	b := canaryBuilder(t, "")
	b.gideonCoreConfigurations.Core.Canaries.Enabled = false
	require.NoError(t, b.Run())
	assert.Nil(t, b.canaryRedactor)
}

func TestCanaryRedactor_BeforeTheRegistry(t *testing.T) {
	var none *canaryRedactor
	none.use(nil)
	var got tracer.Event
	redactor := &canaryRedactor{}
	redactor.wrap(func(event tracer.Event) { got = event })(tracer.Event{Command: "id"})
	assert.Equal(t, "id", got.Command)
	assert.NoError(t, redactor.Fire(&log.Entry{Message: "m"}))
}
