package MCP

import (
	"context"
	"strings"

	"github.com/harperaa/gideon/v3/internal/parser"
	"github.com/harperaa/gideon/v3/internal/textscan"
	"github.com/harperaa/gideon/v3/internal/tracer"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// Msg of the events about what a client did before it called a tool.
const (
	clientEventMsg = "New MCP client"
	listEventMsg   = "MCP tools listed"
)

// Limits in bytes for what a client says about itself.
const (
	maxClientName      = 128
	maxClientVersion   = 64
	maxProtocolVersion = 32
)

// cleanClaim makes a value that the client chose safe to record, on one line.
func cleanClaim(text string, maxBytes int) string {
	// Cut first, so that a long value costs nothing.
	text = strings.ToValidUTF8(text[:min(len(text), 4*maxBytes)], "")
	return textscan.Clean(strings.Join(strings.Fields(text), " "), maxBytes)
}

func claims(client mcp.Implementation, protocolVersion string) tracer.MCPDetails {
	return tracer.MCPDetails{
		ClientName:      cleanClaim(client.Name, maxClientName),
		ClientVersion:   cleanClaim(client.Version, maxClientVersion),
		ProtocolVersion: cleanClaim(protocolVersion, maxProtocolVersion),
	}
}

// requestClaims returns what a request of protocol version 2026-07-28 or later
// says about its client. Such clients have no session to say it once.
func requestClaims(ctx context.Context) tracer.MCPDetails {
	info := server.RequestProtocolInfoFromContext(ctx)
	if info == nil || !info.Modern {
		return tracer.MCPDetails{}
	}
	var client mcp.Implementation
	if info.ClientInfo != nil {
		client = *info.ClientInfo
	}
	return claims(client, info.ProtocolVersion)
}

// clientHooks records who connects and who lists the tools.
func (mcpStrategy *MCPStrategy) clientHooks(servConf parser.GideonServiceConfiguration, tr tracer.Tracer, chain *toolChain) *server.Hooks {
	hooks := &server.Hooks{}
	record := func(ctx context.Context, msg string, method mcp.MCPMethod, details tracer.MCPDetails) {
		if !mcpStrategy.recordClients {
			return
		}
		event := newEvent(ctx, servConf, msg)
		event.Command = string(method)
		event.MCP = &details
		chain.clean(&event)
		tr.TraceEvent(event)
	}
	hooks.AddAfterInitialize(func(ctx context.Context, _ any, message *mcp.InitializeRequest, _ *mcp.InitializeResult) {
		exchangeOf(ctx).start()
		record(ctx, clientEventMsg, mcp.MethodInitialize, claims(message.Params.ClientInfo, message.Params.ProtocolVersion))
	})
	hooks.AddAfterDiscover(func(ctx context.Context, _ any, _ *mcp.DiscoverRequest, _ *mcp.DiscoverResult) {
		record(ctx, clientEventMsg, mcp.MethodServerDiscover, requestClaims(ctx))
	})
	hooks.AddAfterListTools(func(ctx context.Context, _ any, _ *mcp.ListToolsRequest, _ *mcp.ListToolsResult) {
		details := requestClaims(ctx)
		details.ToolsListed = true
		record(ctx, listEventMsg, mcp.MethodToolsList, details)
	})
	return hooks
}

// newEvent returns an event about the request of ctx.
func newEvent(ctx context.Context, servConf parser.GideonServiceConfiguration, msg string) tracer.Event {
	remoteAddr, _ := ctx.Value(remoteAddrCtxKey{}).(string)
	host, port := splitAddr(remoteAddr)
	event := tracer.Event{
		Msg:         msg,
		Protocol:    tracer.MCP.String(),
		Status:      tracer.Stateless.String(),
		RemoteAddr:  remoteAddr,
		SourceIp:    host,
		SourcePort:  port,
		ID:          eventID(ctx),
		SessionID:   eventSessionID(ctx),
		Description: servConf.Description,
	}
	exchangeOf(ctx).describe(&event)
	return event
}
