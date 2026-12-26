package FTP

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/canary"
	"github.com/harperaa/gideon/v3/internal/canary/canarytest"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCanaries_Login(t *testing.T) {
	lab := canarytest.New(t)
	credential := lab.Mint(canary.TypeCredential, "wordpress-ftp")
	strategy := &FTPStrategy{}
	strategy.SetCanaries(lab.Detector)
	conf := testConfig()
	require.NoError(t, strategy.Init(conf, lab.Tracer))
	c := connect(t, strategy.servers[conf.Address].listener.Addr().String())
	c.cmd(331, "USER "+credential.Username)
	c.cmd(530, "PASS "+credential.Password)
	c.cmd(221, "QUIT")
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))

	hits := lab.Hits()
	_, others := lab.Tracer.Events()
	require.Len(t, hits, 1)
	assert.Equal(t, "ftp_login", hits[0].Canary.Where)
	assert.Equal(t, "FTP", hits[0].Protocol)
	assert.Equal(t, "test ftp", hits[0].Description)
	require.NotEmpty(t, others)
	assert.Equal(t, others[0].ID, hits[0].ID)
}

func TestPromptBait(t *testing.T) {
	lab := canarytest.New(t)
	lab.Registry.EnablePrompts()
	strategy := &FTPStrategy{}
	strategy.SetCanaries(lab.Detector)
	conf := testConfig()
	require.NoError(t, strategy.Init(conf, lab.Tracer))
	line := lab.Detector.Prompt(canary.PromptFTP, conf.Address)
	token := line[strings.LastIndex(line, " ")+1:]
	assert.Equal(t, "synthetic readme\n", conf.FTP.Files[0].Content, "the configuration stays as it is")

	c := login(t, strategy.servers[conf.Address].listener.Addr().String())
	content := c.download(226, "RETR /readme.txt")
	assert.Equal(t, "synthetic readme\n\n"+line+"\n", content)
	assert.Equal(t, fmt.Sprintf("213 %d\r\n", len(content)), c.cmd(213, "SIZE /readme.txt"))
	assert.Equal(t, "<html></html>", c.download(226, "RETR /www/index.html"))
	c.cmd(550, "CWD /verify/"+token)
	c.cmd(221, "QUIT")
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	defer cancel()
	require.NoError(t, strategy.StopAll(ctx))

	hits := lab.Hits()
	require.Len(t, hits, 1)
	assert.Equal(t, "prompt_bait command fetch", hits[0].Canary.Type+" "+hits[0].Canary.Where+" "+hits[0].Canary.Action)
	assert.Nil(t, withPrompt(nil, "line"))
}

func TestBait_CanaryLifecycle(t *testing.T) {
	lab := canarytest.New(t)
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	conf := testConfig()
	conf.FTP.Files = append(conf.FTP.Files, parser.FTPFile{Path: "/config/.env", Bait: "env", Modified: "2020-01-02"})
	require.NoError(t, conf.ApplyBait(engine))
	require.NoError(t, engine.UseCanaries(lab.Registry))
	lab.Registry.OnChange(func() { assert.NoError(t, engine.RefreshCanaries()) })
	key := lab.Mint(canary.TypeAPIKey, "internal-api")

	_, address, tr := start(t, conf, &fakeCapturer{})
	c := login(t, address)
	content := c.download(226, "RETR /config/.env")
	assert.Contains(t, content, "INTERNAL_API_TOKEN="+key.Value)
	assert.Equal(t, "internal-api", tr.command(t, "RETR /config/.env").Metadata["canary_id"])
	c.cmd(350, "RNFR /config/.env")
	c.cmd(250, "RNTO /config/renamed")

	// The open session sees the change, also in the file it renamed.
	require.NoError(t, lab.Registry.Revoke("internal-api"))
	content = c.download(226, "RETR /config/renamed")
	assert.NotContains(t, content, key.Value)
	assert.Contains(t, content, "INTERNAL_API_TOKEN=sk_prod_", "a placeholder of the same shape")
	assert.Equal(t, fmt.Sprintf("213 %d\r\n", len(content)), c.cmd(213, "SIZE /config/renamed"))
	assert.Contains(t, c.download(226, "LIST /config"), fmt.Sprintf(" %d Jan 02  2020 renamed\r\n", len(content)))
	event := tr.find(t, func(e tracer.Event) bool { return strings.HasPrefix(e.Command, "RETR /config/renamed") })
	assert.NotContains(t, event.Metadata, "canary_id")
	assert.Equal(t, "env", event.Metadata["bait_template"])
}
