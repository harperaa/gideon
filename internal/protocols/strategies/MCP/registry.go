package MCP

import "github.com/harperaa/gideon/v3/internal/protocols"

// The HTTP strategy imports this package for its mounts, so both are registered
// with either.
func init() {
	protocols.RegisterStrategy("mcp", func() protocols.ServiceStrategy { return New() })
}
