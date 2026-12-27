package SSH

import (
	"testing"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/stretchr/testify/assert"
)

func TestSSHValidator_Name(t *testing.T) {
	v := &SSHValidator{}
	assert.Equal(t, "ssh", v.Name())
}

func TestSSHValidator_NotSSHProtocol(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol: "http",
	}
	issues := v.Validate(config)
	assert.Empty(t, issues)
}

func TestSSHValidator_ServerVersion(t *testing.T) {
	validate := func(version string) []parser.ValidationIssue {
		return (&SSHValidator{}).Validate(parser.GideonServiceConfiguration{Protocol: "ssh", PasswordRegex: "^root$", ServerVersion: version})
	}
	for _, version := range []string{
		"OpenSSH_8.7", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH_9.2p1 Debian-2+deb12u3", "OpenSSH_7.4-hpn14v5",
		"OpenSSH_for_Windows_8.1", "dropbear_2022.83", "dropbear", "libssh_0.9.6", "Cisco-1.25", "ROSSSH",
	} {
		assert.Empty(t, validate(version), version)
	}
	for _, version := range []string{
		"OpenSSH", "openssh", "OpenSSH_", "OpenSSH Ubuntu-3ubuntu13.5", "OpenSSH_server", "SSH", "Go", "SSH-2.0-OpenSSH_8.7",
	} {
		issues := validate(version)
		if assert.Len(t, issues, 1, version) {
			assert.Equal(t, parser.LevelWarning, issues[0].Level, "existing configurations keep starting")
			assert.Contains(t, issues[0].Message, "serverVersion")
		}
	}
}

func TestSSHValidator_EmptyPasswordRegex(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol:               "ssh",
		PasswordRegex:          "",
		DeadlineTimeoutSeconds: 60,
	}
	issues := v.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Equal(t, "passwordRegex is required for ssh protocol", issues[0].Message)
}

func TestSSHValidator_InvalidPasswordRegex(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol:               "ssh",
		PasswordRegex:          "[",
		DeadlineTimeoutSeconds: 60,
	}
	issues := v.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Contains(t, issues[0].Message, "passwordRegex is not a valid regex")
}

func TestSSHValidator_ValidPasswordRegex(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol:               "ssh",
		PasswordRegex:          "^root$",
		DeadlineTimeoutSeconds: 60,
	}
	issues := v.Validate(config)
	assert.Empty(t, issues)
}

func TestSSHValidator_ZeroDeadline(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol:               "ssh",
		PasswordRegex:          "^root$",
		DeadlineTimeoutSeconds: 0,
	}
	issues := v.Validate(config)
	assert.Empty(t, issues)
}

func TestSSHValidator_ValidDeadline(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol:               "ssh",
		PasswordRegex:          "^root$",
		DeadlineTimeoutSeconds: 60,
	}
	issues := v.Validate(config)
	assert.Empty(t, issues)
}

func TestSSHValidator_MultipleIssues(t *testing.T) {
	v := &SSHValidator{}
	config := parser.GideonServiceConfiguration{
		Protocol:      "ssh",
		PasswordRegex: "",
	}
	issues := v.Validate(config)
	assert.Len(t, issues, 1)
	assert.Equal(t, parser.LevelError, issues[0].Level)
	assert.Equal(t, "passwordRegex is required for ssh protocol", issues[0].Message)
}
