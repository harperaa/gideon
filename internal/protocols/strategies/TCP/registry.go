package TCP

import "github.com/harperaa/gideon/v3/internal/protocols"

func init() {
	protocols.RegisterStrategy("tcp", func() protocols.ServiceStrategy { return &TCPStrategy{} })
}
