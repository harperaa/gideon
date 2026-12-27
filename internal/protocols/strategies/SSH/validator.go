package SSH

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/harperaa/gideon/v3/internal/parser"
)

type SSHValidator struct{}

func (v *SSHValidator) Name() string {
	return "ssh"
}

func (v *SSHValidator) Validate(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	if config.Protocol != "ssh" {
		return nil
	}

	issues := parser.ValidatePasswordRegex(config.PasswordRegex, "ssh", config.Filename)
	if problem := versionProblem(config.ServerVersion); problem != "" {
		issues = append(issues, parser.ValidationIssue{Level: parser.LevelWarning, Message: problem, Filename: config.Filename})
	}
	return issues
}

var (
	// Some distributions send only the short form, such as OpenSSH_8.7.
	openSSHVersion = regexp.MustCompile(`^OpenSSH_(?:for_Windows_)?\d+\.\d+`)
	// versionless is software that really sends no version.
	versionless = []string{"dropbear", "ROSSSH", "mod_sftp"}
)

// versionProblem says why no real server sends version, or returns nothing. A
// missing version is an error of the schema.
func versionProblem(version string) string {
	switch {
	case version == "":
		return ""
	case strings.HasPrefix(version, "SSH-"):
		return fmt.Sprintf("serverVersion %q must not contain the SSH-2.0- prefix: clients would see it twice", version)
	case strings.HasPrefix(strings.ToLower(version), "openssh"):
		if openSSHVersion.MatchString(version) {
			return ""
		}
	case slices.Contains(versionless, version) || strings.ContainsAny(version, "0123456789"):
		return ""
	}
	return fmt.Sprintf("serverVersion %q has no version like a real server, which gives the decoy away: "+
		"use \"{{.Persona.Versions.SSH}}\", or a full one such as \"OpenSSH_8.7\"", version)
}

func init() {
	parser.RegisterServiceValidator(&SSHValidator{})
}
