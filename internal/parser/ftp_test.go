package parser

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFTPWithDefaults(t *testing.T) {
	var unset *FTP
	config := unset.WithDefaults()
	assert.Equal(t, 60, config.IdleTimeoutSeconds)
	assert.Equal(t, 5, config.MaxSessionsPerIP)
	assert.Equal(t, int64(4<<20), config.MaxDownloadBytes)
	assert.False(t, config.Anonymous)

	original := &FTP{IdleTimeoutSeconds: 7, MaxSessions: -1}
	config = original.WithDefaults()
	assert.Equal(t, 7, config.IdleTimeoutSeconds)
	assert.Equal(t, 200, config.MaxSessions)
	assert.Equal(t, -1, original.MaxSessions, "the original is not changed")
}

func TestFTPPassivePortRange(t *testing.T) {
	for value, want := range map[string][2]int{
		"":              {0, 0},
		"50000":         {50000, 50000},
		"50000-50019":   {50000, 50019},
		" 50000-50001 ": {50000, 50001},
	} {
		first, last, err := FTP{PassivePorts: value}.PassivePortRange()
		require.NoError(t, err, value)
		assert.Equal(t, want, [2]int{first, last}, value)
	}
	for _, value := range []string{"a-b", "50000-", "21-1030", "50010-50000", "2000-9000", "60000-70000"} {
		_, _, err := FTP{PassivePorts: value}.PassivePortRange()
		assert.Error(t, err, value)
	}
}

func TestFTPFileModTime(t *testing.T) {
	modified, err := FTPFile{Modified: "2026-03-14"}.ModTime()
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 3, 14, 0, 0, 0, 0, time.UTC), modified)
	modified, err = FTPFile{Modified: "2026-03-14T02:10:00+01:00"}.ModTime()
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 3, 14, 1, 10, 0, 0, time.UTC), modified)
	modified, err = FTPFile{}.ModTime()
	require.NoError(t, err)
	assert.True(t, modified.IsZero())
	_, err = FTPFile{Modified: "yesterday"}.ModTime()
	assert.Error(t, err)
}

func TestFTPSchema(t *testing.T) {
	ResetSchemaCache()
	defer ResetSchemaCache()
	valid := func() GideonServiceConfiguration {
		return GideonServiceConfiguration{ApiVersion: "v1", Protocol: "ftp", Address: ":2121", PasswordRegex: "^x$"}
	}
	assert.Empty(t, ValidateConfigSchema(valid()))

	anonymous := valid()
	anonymous.PasswordRegex = ""
	anonymous.FTP = &FTP{Anonymous: true, PassivePorts: "50000-50019", Files: []FTPFile{{Path: "/a", Content: "b"}}}
	assert.Empty(t, ValidateConfigSchema(anonymous))

	for name, change := range map[string]func(*GideonServiceConfiguration){
		"no login possible": func(c *GideonServiceConfiguration) { c.PasswordRegex = "" },
		"unix socket":       func(c *GideonServiceConfiguration) { c.Address = "/run/ftp.sock" },
		"fallback command":  func(c *GideonServiceConfiguration) { c.FallbackCommand = Command{Handler: "x"} },
		"bad port range":    func(c *GideonServiceConfiguration) { c.FTP = &FTP{PassivePorts: "any"} },
		"relative path":     func(c *GideonServiceConfiguration) { c.FTP = &FTP{Files: []FTPFile{{Path: "a"}}} },
		"command headers":   func(c *GideonServiceConfiguration) { c.Commands = []Command{{RegexStr: "x", Headers: []string{"a: b"}}} },
		"ftp on ssh":        func(c *GideonServiceConfiguration) { c.Protocol = "tcp"; c.PasswordRegex = ""; c.FTP = &FTP{Anonymous: true} },
	} {
		config := valid()
		change(&config)
		assert.NotEmpty(t, ValidateConfigSchema(config), name)
	}
}
