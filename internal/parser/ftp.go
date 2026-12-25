package parser

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/harperaa/gideon/v3/internal/bait"
)

// FTP holds the settings that only FTP services use. A numeric field that is
// zero or negative means its default.
type FTP struct {
	// Anonymous accepts the users "anonymous" and "ftp" with any password.
	Anonymous bool `yaml:"anonymous,omitempty" json:"anonymous,omitempty"`
	// UserRegex limits the users that passwordRegex applies to. Empty means
	// every user.
	UserRegex string `yaml:"userRegex,omitempty" json:"userRegex,omitempty"`
	// PassivePorts is the inclusive range of data ports, such as
	// "50000-50019". Empty lets the system pick a free port.
	PassivePorts string `yaml:"passivePorts,omitempty" json:"passivePorts,omitempty"`
	// PassiveAddress is the IPv4 address sent in PASV replies. Empty means the
	// address the client connected to.
	PassiveAddress         string `yaml:"passiveAddress,omitempty" json:"passiveAddress,omitempty"`
	IdleTimeoutSeconds     int    `yaml:"idleTimeoutSeconds,omitempty" json:"idleTimeoutSeconds,omitempty"`
	DataTimeoutSeconds     int    `yaml:"dataTimeoutSeconds,omitempty" json:"dataTimeoutSeconds,omitempty"`
	MaxCommandLength       int    `yaml:"maxCommandLength,omitempty" json:"maxCommandLength,omitempty"`
	MaxCommandsPerSession  int    `yaml:"maxCommandsPerSession,omitempty" json:"maxCommandsPerSession,omitempty"`
	MaxLoginAttempts       int    `yaml:"maxLoginAttempts,omitempty" json:"maxLoginAttempts,omitempty"`
	MaxSessions            int    `yaml:"maxSessions,omitempty" json:"maxSessions,omitempty"`
	MaxSessionsPerIP       int    `yaml:"maxSessionsPerIp,omitempty" json:"maxSessionsPerIp,omitempty"`
	MaxDataConnections     int    `yaml:"maxDataConnections,omitempty" json:"maxDataConnections,omitempty"`
	MaxTransfersPerSession int    `yaml:"maxTransfersPerSession,omitempty" json:"maxTransfersPerSession,omitempty"`
	MaxDownloadBytes       int64  `yaml:"maxDownloadBytes,omitempty" json:"maxDownloadBytes,omitempty"`
	// Files is the fake file tree. Parent directories are implied.
	Files []FTPFile `yaml:"files,omitempty" json:"files,omitempty"`
}

// FTPFile is one entry of the fake file tree.
type FTPFile struct {
	Path      string `yaml:"path" json:"path"`
	Directory bool   `yaml:"directory,omitempty" json:"directory,omitempty"`
	// Size is the size in bytes. When it is larger than Content, the rest is
	// generated. Zero means the length of Content.
	Size int64 `yaml:"size,omitempty" json:"size,omitempty"`
	// SizeMax makes the size a value from Size to SizeMax that belongs to the
	// installation. Zero means exactly Size.
	SizeMax int64 `yaml:"sizeMax,omitempty" json:"sizeMax,omitempty"`
	// Modified is an RFC 3339 time or a date such as "2026-03-14".
	Modified string `yaml:"modified,omitempty" json:"modified,omitempty"`
	Content  string `yaml:"content,omitempty" json:"content,omitempty"`
	// Bait is the name of the bait template that gives the content, instead of
	// Content and Size.
	Bait string `yaml:"bait,omitempty" json:"bait,omitempty"`
	// BaitFile is the rendered template, set by ApplyBait.
	BaitFile *bait.File `yaml:"-" json:"-"`
}

// Bounds of a configured passive port range.
const (
	minPassivePort   = 1024
	maxPassiveRange  = 1000
	ftpDefaultLength = 512
)

// WithDefaults returns a copy with every unset limit replaced by its default.
// It accepts nil, which stands for a service without an ftp section.
func (f *FTP) WithDefaults() FTP {
	var config FTP
	if f != nil {
		config = *f
	}
	for _, field := range []struct {
		value    *int
		fallback int
	}{
		{&config.IdleTimeoutSeconds, 60},
		{&config.DataTimeoutSeconds, 10},
		{&config.MaxCommandLength, ftpDefaultLength},
		{&config.MaxCommandsPerSession, 500},
		{&config.MaxLoginAttempts, 5},
		{&config.MaxSessions, 200},
		{&config.MaxSessionsPerIP, 5},
		{&config.MaxDataConnections, 50},
		{&config.MaxTransfersPerSession, 100},
	} {
		if *field.value <= 0 {
			*field.value = field.fallback
		}
	}
	if config.MaxDownloadBytes <= 0 {
		config.MaxDownloadBytes = 4 << 20
	}
	return config
}

// PassivePortRange parses PassivePorts. Both ports are zero when it is empty.
func (f FTP) PassivePortRange() (first, last int, err error) {
	value := strings.TrimSpace(f.PassivePorts)
	if value == "" {
		return 0, 0, nil
	}
	from, to, isRange := strings.Cut(value, "-")
	if !isRange {
		to = from
	}
	low, errLow := strconv.ParseUint(strings.TrimSpace(from), 10, 16)
	high, errHigh := strconv.ParseUint(strings.TrimSpace(to), 10, 16)
	if errLow != nil || errHigh != nil {
		return 0, 0, fmt.Errorf("passivePorts %q must be a port range such as 50000-50019", f.PassivePorts)
	}
	first, last = int(low), int(high)
	if first < minPassivePort || first > last {
		return 0, 0, fmt.Errorf("passivePorts %q must be an ascending range within %d-%d", f.PassivePorts, minPassivePort, maxPort)
	}
	if last-first >= maxPassiveRange {
		return 0, 0, fmt.Errorf("passivePorts %q must not have more than %d ports", f.PassivePorts, maxPassiveRange)
	}
	return first, last, nil
}

// ModTime parses Modified. The time is zero when it is empty.
func (f FTPFile) ModTime() (time.Time, error) {
	if f.Modified == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if modified, err := time.Parse(layout, f.Modified); err == nil {
			return modified.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("modified %q must be an RFC 3339 time or a YYYY-MM-DD date", f.Modified)
}
