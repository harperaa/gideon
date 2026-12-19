package SSH

import (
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

	return parser.ValidatePasswordRegex(config.PasswordRegex, "ssh", config.Filename)
}

func init() {
	parser.RegisterServiceValidator(&SSHValidator{})
}
