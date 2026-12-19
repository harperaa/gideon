package TELNET

import (
	"github.com/harperaa/gideon/v3/internal/parser"
)

type TELNETValidator struct{}

func (v *TELNETValidator) Name() string {
	return "telnet"
}

func (v *TELNETValidator) Validate(config parser.GideonServiceConfiguration) []parser.ValidationIssue {
	if config.Protocol != "telnet" {
		return nil
	}

	return parser.ValidatePasswordRegex(config.PasswordRegex, "telnet", config.Filename)
}

func init() {
	parser.RegisterServiceValidator(&TELNETValidator{})
}
