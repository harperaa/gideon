package FTP

import (
	"fmt"
	"testing"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func baitConfig(t *testing.T) (parser.GideonServiceConfiguration, string) {
	t.Helper()
	engine, err := bait.New(bait.Options{Seed: "test"})
	require.NoError(t, err)
	conf := testConfig()
	conf.FTP.Files = append(conf.FTP.Files, parser.FTPFile{Path: "/config/.env", Bait: "env", Modified: "2020-01-02"})
	require.NoError(t, conf.ApplyBait(engine))
	file, err := engine.Render("env")
	require.NoError(t, err)
	return conf, file.Content
}

func TestBait_SizeListingAndDownload(t *testing.T) {
	conf, content := baitConfig(t)
	_, address, tr := start(t, conf, &fakeCapturer{})
	c := login(t, address)

	size := len(content)
	assert.Equal(t, fmt.Sprintf("213 %d\r\n", size), c.cmd(213, "SIZE /config/.env"))
	assert.Contains(t, c.download(226, "LIST /config"), fmt.Sprintf(" %d Jan 02  2020 .env\r\n", size))
	assert.Contains(t, c.download(226, "MLSD /config"), fmt.Sprintf("size=%d;", size))
	assert.Equal(t, content, c.download(226, "RETR /config/.env"))
	c.cmd(350, "REST 100")
	assert.Equal(t, content[100:], c.download(226, "RETR /config/.env"))
	assert.Equal(t, "synthetic readme\n", c.download(226, "RETR /readme.txt"))

	metadata := tr.command(t, "RETR /config/.env").Metadata
	assert.Equal(t, map[string]string{
		"bait_template": "env", "ftp_path": "/config/.env", "ftp_bytes": fmt.Sprint(size),
	}, metadata)
	assert.NotContains(t, tr.command(t, "RETR /readme.txt").Metadata, "bait_template")
	assert.NotContains(t, tr.command(t, "SIZE").Metadata, "bait_template", "only reads are marked")
}

func TestBait_RenamedReplacedAndGenerated(t *testing.T) {
	conf, content := baitConfig(t)
	compileRules(&conf, parser.Command{RegexStr: "^RETR /generated$", Handler: "from the rule"})
	conf.FTP.Files = append(conf.FTP.Files, parser.FTPFile{Path: "/generated", Bait: "env", BaitFile: conf.FTP.Files[len(conf.FTP.Files)-1].BaitFile})
	_, address, tr := start(t, conf, &fakeCapturer{limit: 1024})
	c := login(t, address)

	// A renamed file is still the same bait.
	c.cmd(350, "RNFR /config/.env")
	c.cmd(250, "RNTO /config/copy")
	assert.Equal(t, content, c.download(226, "RETR /config/copy"))
	assert.Equal(t, "env", tr.command(t, "RETR /config/copy").Metadata["bait_template"])

	// Content from a rule is not.
	assert.Equal(t, "from the rule", c.download(226, "RETR /generated"))
	assert.NotContains(t, tr.command(t, "RETR /generated").Metadata, "bait_template")

	// Uploaded template actions stay text, and are never served back.
	c.upload(226, "STOR /config/copy", `{{fakePassword "x"}}`)
	data := c.data()
	defer data.Close()
	c.cmd(550, "RETR /config/copy")
}

func TestBait_NotRendered(t *testing.T) {
	_, err := newFilesystem([]parser.FTPFile{{Path: "/a", Bait: "env"}}, nil, time.Now())
	assert.ErrorContains(t, err, `bait template "env" was not rendered`)
}
