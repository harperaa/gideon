package HTTP

import "github.com/harperaa/gideon/v3/internal/protocols"

func init() {
	protocols.RegisterStrategy("http", func() protocols.ServiceStrategy { return &HTTPStrategy{} })
}
