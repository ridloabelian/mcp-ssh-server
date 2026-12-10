// Package mcpserver exposes SSH, SFTP, and fleet operations over MCP stdio and Streamable HTTP.
package mcpserver

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ridloabelian/mcp-ssh-server/internal/audit"
	"github.com/ridloabelian/mcp-ssh-server/internal/config"
	"github.com/ridloabelian/mcp-ssh-server/internal/sshpool"
)

type ctxKeyRequestID struct{}

// WithRequestID attaches an HTTP or correlation request ID to ctx.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKeyRequestID{}, id)
}

func requestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyRequestID{}).(string); ok {
		return v
	}
	return ""
}

// Dependencies holds shared runtime services for MCP tool handlers.
type Dependencies struct {
	Config    *config.Config
	Pool      *sshpool.Pool
	Audit     *audit.Logger
	Transport string
	Version   string
}

// NewServer constructs an MCP Server with all fleet, SSH, SFTP, and job tools registered.
func NewServer(deps Dependencies) *mcp.Server {
	version := deps.Version
	if version == "" {
		version = "dev"
	}
	server := mcp.NewServer(
		&mcp.Implementation{
			Name:    "mcp-ssh-server",
			Version: version,
		},
		&mcp.ServerOptions{
			Instructions: "Zero-agent multi-host SSH & SFTP MCP gateway with per-host risk tiers, Bash AST policy enforcement, strict known_hosts verification, and automatic secret redaction. Use list_hosts to discover targets before executing commands or file operations.",
		},
	)
	registerTools(server, deps)
	registerResources(server, deps)
	registerPrompts(server, deps)
	return server
}
