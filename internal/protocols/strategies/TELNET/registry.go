package TELNET

import "github.com/harperaa/gideon/v3/internal/protocols"

func init() {
	protocols.RegisterStrategy("telnet", func() protocols.ServiceStrategy { return &TelnetStrategy{} })
}
