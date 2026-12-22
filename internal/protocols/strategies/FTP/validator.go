package FTP

import (
	"net"
	"strconv"

	"github.com/harperaa/gideon/v3/internal/parser"
)

type FTPValidator struct{}

func (v *FTPValidator) Name() string {
	return "ftp"
}

func (v *FTPValidator) Validate(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	if config.Protocol != "ftp" {
		return nil
	}
	var issues []parser.ValidationIssue
	report := func(level, message string) {
		issues = append(issues, parser.ValidationIssue{Level: level, Message: message, Filename: config.Filename})
	}

	// newServer applies the same checks when the service starts.
	if _, err := newServer(config, nil); err != nil {
		report(parser.LevelError, err.Error())
	}

	limits := config.FTP.WithDefaults()
	if config.PasswordRegex == "" && !limits.Anonymous {
		report(parser.LevelError, "passwordRegex is required for ftp protocol unless ftp.anonymous is true")
	}
	first, last, err := limits.PassivePortRange()
	if err == nil && first == 0 {
		report(parser.LevelWarning, "ftp.passivePorts is not set, data connections use random ports that a firewall or container may not publish")
	}
	if _, port, splitErr := net.SplitHostPort(config.Address); splitErr == nil && err == nil {
		if number, convErr := strconv.Atoi(port); convErr == nil && number >= first && number <= last {
			report(parser.LevelError, "ftp.passivePorts must not include the port of the service address")
		}
	}
	if len(limits.Files) == 0 {
		report(parser.LevelWarning, "ftp.files is empty, clients see an empty server")
	}
	return issues
}

func init() {
	parser.RegisterServiceValidator(&FTPValidator{})
}
