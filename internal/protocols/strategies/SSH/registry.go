package SSH

import "github.com/harperaa/gideon/v3/internal/protocols"

func init() {
	protocols.RegisterStrategy("ssh", func() protocols.ServiceStrategy { return &SSHStrategy{} })
}
