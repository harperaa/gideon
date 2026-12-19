package MCP

import "github.com/harperaa/gideon/v3/internal/protocols"

func init() {
	protocols.RegisterStrategy("mcp", func() protocols.ServiceStrategy { return &MCPStrategy{} })
}
