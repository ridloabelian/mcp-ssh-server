package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func registerPrompts(server *mcp.Server, _ Dependencies) {
	server.AddPrompt(&mcp.Prompt{
		Name:        "triage_host",
		Title:       "Read-Only Host Triage",
		Description: "Guided read-only incident triage workflow using host_snapshot, tail_logs, and policy-checked exec_command.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "host",
				Description: "Target host alias from list_hosts",
				Required:    true,
			},
			{
				Name:        "symptom",
				Description: "Optional observed symptom, service name, or error message",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		host := strings.TrimSpace(req.Params.Arguments["host"])
		symptom := strings.TrimSpace(req.Params.Arguments["symptom"])
		symptomLine := ""
		if symptom != "" {
			symptomLine = fmt.Sprintf("Reported symptom: %s\n\n", symptom)
		}
		text := fmt.Sprintf(`Investigate host %q using strictly read-only diagnostics unless remediation is explicitly requested.
%sFollow these steps in order:
1. Read resource ssh://hosts/%s (or call list_hosts) to confirm the host's risk tier and tags.
2. Call host_snapshot(host=%q) to collect OS, uptime/load, CPU, memory, disk usage, failed systemd units, and listening TCP ports.
3. Inspect recent logs with tail_logs (source=journald, docker, podman, pm2, or file; use since="15m" where supported) focusing on any failed units or affected services.
4. Run targeted read-only exec_command checks (with parse_structured=true for ps/df/free/uptime/JSON) to isolate root cause.
5. Summarize findings, concrete evidence (exit codes, metrics, log lines), and safe next actions.`, host, symptomLine, host, host)

		return &mcp.GetPromptResult{
			Description: fmt.Sprintf("Read-only host triage workflow for %s", host),
			Messages: []*mcp.PromptMessage{
				{
					Role: mcp.Role("user"),
					Content: &mcp.TextContent{
						Text: text,
					},
				},
			},
		}, nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "fleet_health_check",
		Title:       "Fleet Health Audit",
		Description: "Audit SSH reachability, resource pressure, and service health across the fleet or a tag group.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "tag",
				Description: "Optional tag filter (omit to check all configured hosts)",
				Required:    false,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		tag := strings.TrimSpace(req.Params.Arguments["tag"])
		scope := "all configured hosts"
		tagArg := ""
		if tag != "" {
			scope = fmt.Sprintf("hosts tagged %q", tag)
			tagArg = fmt.Sprintf(", tag=%q", tag)
		}
		text := fmt.Sprintf(`Run a parallel health audit across %s:
1. Call list_hosts(probe=true%s) to verify SSH connectivity and round-trip latency.
2. Run fleet_exec(command="uptime", parse_structured=true%s) and fleet_exec(command="df -Ph", parse_structured=true%s) on reachable hosts.
3. Highlight any unreachable hosts, high load averages, low disk space (>= 85%%), or policy differences across tiers.
4. For any degraded host, run host_snapshot on that host before recommending actions.`, scope, tagArg, tagArg, tagArg)

		return &mcp.GetPromptResult{
			Description: fmt.Sprintf("Fleet health audit for %s", scope),
			Messages: []*mcp.PromptMessage{
				{
					Role: mcp.Role("user"),
					Content: &mcp.TextContent{
						Text: text,
					},
				},
			},
		}, nil
	})

	server.AddPrompt(&mcp.Prompt{
		Name:        "safe_config_edit",
		Title:       "Safe Optimistic Config Edit",
		Description: "Read, dry-run diff, optimistically lock with SHA-256, apply, and verify a remote config change.",
		Arguments: []*mcp.PromptArgument{
			{
				Name:        "host",
				Description: "Target host alias (requires ops or dev tier)",
				Required:    true,
			},
			{
				Name:        "path",
				Description: "Absolute path of the remote configuration file",
				Required:    true,
			},
			{
				Name:        "goal",
				Description: "Desired configuration change to apply",
				Required:    true,
			},
		},
	}, func(_ context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		host := strings.TrimSpace(req.Params.Arguments["host"])
		targetPath := strings.TrimSpace(req.Params.Arguments["path"])
		goal := strings.TrimSpace(req.Params.Arguments["goal"])
		text := fmt.Sprintf(`Safely update %q on host %q.
Goal: %s

Follow this atomic optimistic-concurrency workflow:
1. Read ssh://hosts/%s to verify the host tier (ops or dev) and allowed_paths allow writing %q.
2. Call read_file(host=%q, path=%q) and record the returned sha256 digest.
3. Preview the change with patch_file(host=%q, path=%q, old_text=..., new_text=..., expected_sha256=<sha256>, dry_run=true).
4. Inspect the returned unified diff carefully; only after confirming accuracy, re-run patch_file with dry_run=false and the same expected_sha256.
5. Run the appropriate config validation check (e.g. nginx -t, sshd -t) via exec_command before reloading any service.`,
			targetPath, host, goal, host, targetPath, host, targetPath, host, targetPath)

		return &mcp.GetPromptResult{
			Description: fmt.Sprintf("Safe config edit workflow for %s:%s", host, targetPath),
			Messages: []*mcp.PromptMessage{
				{
					Role: mcp.Role("user"),
					Content: &mcp.TextContent{
						Text: text,
					},
				},
			},
		}, nil
	})
}
