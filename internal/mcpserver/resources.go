package mcpserver

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type hostPolicyResource struct {
	Alias                 string   `json:"alias"`
	Host                  string   `json:"host"`
	Port                  int      `json:"port"`
	User                  string   `json:"user"`
	Tier                  string   `json:"tier"`
	Tags                  []string `json:"tags"`
	Description           string   `json:"description,omitempty"`
	ProxyJump             string   `json:"proxy_jump,omitempty"`
	Source                string   `json:"source"`
	AllowedPaths          []string `json:"allowed_paths,omitempty"`
	DeniedPaths           []string `json:"denied_paths,omitempty"`
	MaxSessions           int      `json:"max_sessions"`
	ConnectTimeoutSec     int      `json:"connect_timeout_sec"`
	CommandTimeoutSec     int      `json:"command_timeout_sec"`
	MaxOutputBytes        int      `json:"max_output_bytes"`
	InsecureIgnoreHostKey bool     `json:"insecure_ignore_host_key"`
}

func registerResources(server *mcp.Server, deps Dependencies) {
	server.AddResource(&mcp.Resource{
		URI:         "ssh://hosts",
		Name:        "fleet-hosts",
		Title:       "SSH Fleet Inventory",
		Description: "JSON inventory of configured SSH hosts, risk tiers, tags, and connection metadata (credentials omitted).",
		MIMEType:    "application/json",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		aliases, err := deps.Config.ResolveTargets(nil, "")
		if err != nil {
			return nil, err
		}
		items := make([]hostSummary, len(aliases))
		for i, alias := range aliases {
			hc := deps.Config.Hosts[alias]
			tags := hc.Tags
			if tags == nil {
				tags = []string{}
			}
			items[i] = hostSummary{
				Alias:       hc.Alias,
				Host:        hc.Host,
				Port:        hc.Port,
				User:        hc.User,
				Tier:        string(hc.Tier),
				Tags:        tags,
				Description: hc.Description,
				ProxyJump:   hc.ProxyJump,
				Source:      hc.Source,
			}
		}
		raw, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{
				{
					URI:      req.Params.URI,
					MIMEType: "application/json",
					Text:     string(raw),
				},
			},
		}, nil
	})

	server.AddResourceTemplate(&mcp.ResourceTemplate{
		URITemplate: "ssh://hosts/{alias}",
		Name:        "host-policy",
		Title:       "SSH Host Policy & Metadata",
		Description: "Non-secret host configuration and effective security policy (tier, allowed_paths, denied_paths, timeouts) for a single alias.",
		MIMEType:    "application/json",
	}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		const prefix = "ssh://hosts/"
		if !strings.HasPrefix(req.Params.URI, prefix) {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		rawAlias := strings.TrimPrefix(req.Params.URI, prefix)
		alias, err := url.PathUnescape(rawAlias)
		if err != nil || alias == "" || strings.Contains(alias, "/") {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		hc, ok := deps.Config.Hosts[alias]
		if !ok {
			return nil, mcp.ResourceNotFoundError(req.Params.URI)
		}
		tags := hc.Tags
		if tags == nil {
			tags = []string{}
		}
		detail := hostPolicyResource{
			Alias:                 hc.Alias,
			Host:                  hc.Host,
			Port:                  hc.Port,
			User:                  hc.User,
			Tier:                  string(hc.Tier),
			Tags:                  tags,
			Description:           hc.Description,
			ProxyJump:             hc.ProxyJump,
			Source:                hc.Source,
			AllowedPaths:          append([]string(nil), hc.AllowedPaths...),
			DeniedPaths:           append([]string(nil), hc.DeniedPaths...),
			MaxSessions:           hc.MaxSessions,
			ConnectTimeoutSec:     hc.ConnectTimeoutSec,
			CommandTimeoutSec:     hc.CommandTimeoutSec,
			MaxOutputBytes:        hc.MaxOutputBytes,
			InsecureIgnoreHostKey: hc.InsecureIgnoreHost,
		}
		raw, err := json.MarshalIndent(detail, "", "  ")
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{
				{
					URI:      req.Params.URI,
					MIMEType: "application/json",
					Text:     string(raw),
				},
			},
		}, nil
	})
}
