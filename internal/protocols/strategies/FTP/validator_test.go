package FTP

import (
	"strings"
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
)

func TestFTPValidator(t *testing.T) {
	validator := &FTPValidator{}
	assert.Equal(t, "ftp", validator.Name())
	assert.Nil(t, validator.Validate(parser.GideonServiceConfiguration{Protocol: "ssh"}))

	valid := testConfig()
	valid.Address = ":2121"
	valid.FTP.PassivePorts = "50000-50019"
	assert.Empty(t, validator.Validate(valid))

	for name, test := range map[string]struct {
		change  func(*parser.GideonServiceConfiguration)
		level   string
		message string
	}{
		"no login": {func(c *parser.GideonServiceConfiguration) {
			c.PasswordRegex, c.FTP.Anonymous = "", false
		}, parser.LevelError, "passwordRegex is required"},
		"bad regex": {func(c *parser.GideonServiceConfiguration) { c.PasswordRegex = "[" }, parser.LevelError, "invalid passwordRegex"},
		"bad files": {func(c *parser.GideonServiceConfiguration) {
			c.FTP.Files = []parser.FTPFile{{Path: "/a"}, {Path: "/a"}}
		}, parser.LevelError, "more than once"},
		"port overlap": {func(c *parser.GideonServiceConfiguration) { c.Address = ":50005" }, parser.LevelError, "must not include the port"},
		"random ports": {func(c *parser.GideonServiceConfiguration) { c.FTP.PassivePorts = "" }, parser.LevelWarning, "passivePorts is not set"},
		"no ftp section": {func(c *parser.GideonServiceConfiguration) { c.FTP = nil }, parser.LevelWarning, "files is empty"},
	} {
		t.Run(name, func(t *testing.T) {
			conf := testConfig()
			conf.Address = ":2121"
			conf.FTP.PassivePorts = "50000-50019"
			test.change(&conf)
			found := false
			for _, issue := range validator.Validate(conf) {
				found = found || issue.Level == test.level && strings.Contains(issue.Message, test.message)
			}
			assert.True(t, found, test.message)
		})
	}
}
