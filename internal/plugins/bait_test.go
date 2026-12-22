package plugins

import (
	"testing"

	"github.com/go-resty/resty/v2"
	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBait_CloudConfigurations(t *testing.T) {
	client := resty.New()
	httpmock.ActivateNonDefault(client.GetClient())
	defer httpmock.DeactivateAndReset()
	config := "apiVersion: \"v1\"\nprotocol: \"http\"\naddress: \":8080\"\ncommands:\n  - regex: \"^/dump$\"\n    bait: \"database-dump\"\n"
	responder, err := httpmock.NewJsonResponder(200, []HoneypotConfigResponseDTO{{ID: "1", Config: config}})
	require.NoError(t, err)
	httpmock.RegisterResponder("GET", "http://cloud.example/honeypots", responder)

	cloud := InitGideonCloud("http://cloud.example", "token", nil, 0, client)
	_, _, err = cloud.GetHoneypotsConfigurations()
	require.ErrorContains(t, err, "bait templates are used")

	engine, err := bait.New(bait.Options{})
	require.NoError(t, err)
	cloud.UseBait(engine)
	services, hash, err := cloud.GetHoneypotsConfigurations()
	require.NoError(t, err)
	require.Len(t, services, 1)
	assert.Equal(t, "database-dump", services[0].Commands[0].BaitFile.Template)

	// Polling again finds no change, also without a seed.
	_, again, err := cloud.GetHoneypotsConfigurations()
	require.NoError(t, err)
	assert.Equal(t, hash, again)
}
