package mcpserver

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ridloabelian/mcp-ssh-server/internal/audit"
	"github.com/ridloabelian/mcp-ssh-server/internal/parse"
	"github.com/ridloabelian/mcp-ssh-server/internal/policy"
	"github.com/ridloabelian/mcp-ssh-server/internal/sshpool"
)

var (
	safeIdentifierRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]*$`)
	safeSinceRe      = regexp.MustCompile(`^(?:[0-9]+[smhdw]|[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[T ][0-9]{2}:[0-9]{2}:[0-9]{2}Z?)?)$`)
)

func boolPtr(v bool) *bool { return &v }

func readOnlyAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: boolPtr(false),
		IdempotentHint:  true,
		OpenWorldHint:   boolPtr(true),
	}
}

func mutatingAnnotations() *mcp.ToolAnnotations {
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: boolPtr(true),
		IdempotentHint:  false,
		OpenWorldHint:   boolPtr(true),
	}
}

func registerTools(server *mcp.Server, deps Dependencies) {
	registerListHosts(server, deps)
	registerExecCommand(server, deps)
	registerFleetExec(server, deps)
	registerHostSnapshot(server, deps)
	registerTailLogs(server, deps)
	registerReadFile(server, deps)
	registerListDir(server, deps)
	registerWriteFile(server, deps)
	registerPatchFile(server, deps)
	registerTransferFile(server, deps)
	registerJobManage(server, deps)
}

// --- 1. list_hosts ---

type listHostsInput struct {
	Tag   string `json:"tag,omitempty" jsonschema:"Optional tag filter (e.g. prod, tailscale, ssh-config)."`
	Probe bool   `json:"probe,omitempty" jsonschema:"When true, verify SSH connectivity and measure RTT latency in parallel."`
}

type hostSummary struct {
	Alias       string               `json:"alias"`
	Host        string               `json:"host"`
	Port        int                  `json:"port"`
	User        string               `json:"user"`
	Tier        string               `json:"tier"`
	Tags        []string             `json:"tags"`
	Description string               `json:"description,omitempty"`
	ProxyJump   string               `json:"proxy_jump,omitempty"`
	Source      string               `json:"source"`
	Probe       *sshpool.ProbeResult `json:"probe,omitempty"`
}

type listHostsOutput struct {
	Count int           `json:"count"`
	Hosts []hostSummary `json:"hosts"`
}

func registerListHosts(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_hosts",
		Description: "List configured SSH hosts, risk tiers, tags, and optional live SSH reachability probes.",
		Annotations: readOnlyAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listHostsInput) (*mcp.CallToolResult, listHostsOutput, error) {
		start := time.Now()
		aliases, err := deps.Config.ResolveTargets(nil, in.Tag)
		if err != nil {
			deps.Audit.Log(audit.Entry{
				RequestID:  requestIDFromContext(ctx),
				Transport:  deps.Transport,
				Tool:       "list_hosts",
				Decision:   "error",
				Reason:     err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			})
			return nil, listHostsOutput{}, err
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

		if in.Probe && len(aliases) > 0 {
			var wg sync.WaitGroup
			sem := make(chan struct{}, 8)
			for i, alias := range aliases {
				wg.Add(1)
				go func(idx int, target string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					pr := deps.Pool.Probe(ctx, target)
					items[idx].Probe = &pr
				}(i, alias)
			}
			wg.Wait()
		}

		deps.Audit.Log(audit.Entry{
			RequestID:  requestIDFromContext(ctx),
			Transport:  deps.Transport,
			Tool:       "list_hosts",
			Decision:   "allow",
			DurationMS: time.Since(start).Milliseconds(),
		})
		return nil, listHostsOutput{Count: len(items), Hosts: items}, nil
	})
}

// --- 2. exec_command ---

type execCommandInput struct {
	Host            string `json:"host" jsonschema:"Target host alias from list_hosts."`
	Command         string `json:"command" jsonschema:"Shell command to execute (validated against the host risk tier Bash AST policy)."`
	Workdir         string `json:"workdir,omitempty" jsonschema:"Optional working directory on the remote host."`
	TimeoutSec      int    `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds."`
	MaxOutputBytes  int    `json:"max_output_bytes,omitempty" jsonschema:"Optional cap on returned output bytes."`
	ParseStructured bool   `json:"parse_structured,omitempty" jsonschema:"Attempt to parse stdout from df, free, uptime, ps, or JSON commands into structured_output."`
}

type execCommandOutput struct {
	Host             string `json:"host"`
	Tier             string `json:"tier"`
	Command          string `json:"command"`
	ExitCode         int    `json:"exit_code"`
	Stdout           string `json:"stdout"`
	Stderr           string `json:"stderr"`
	Truncated        bool   `json:"truncated"`
	OmittedBytes     int    `json:"omitted_bytes,omitempty"`
	BytesRedacted    int    `json:"bytes_redacted,omitempty"`
	DurationMS       int64  `json:"duration_ms"`
	ParserUsed       string `json:"parser_used,omitempty"`
	StructuredOutput any    `json:"structured_output,omitempty"`
}

func registerExecCommand(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "exec_command",
		Description: "Execute a policy-validated command on a remote host via SSH.",
		Annotations: mutatingAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execCommandInput) (*mcp.CallToolResult, execCommandOutput, error) {
		res, err := executeOnHost(ctx, deps, "exec_command", in.Host, in.Command, in.Workdir, in.TimeoutSec, in.MaxOutputBytes, in.ParseStructured)
		if err != nil {
			return nil, execCommandOutput{}, err
		}
		return nil, res, nil
	})
}

func executeOnHost(
	ctx context.Context,
	deps Dependencies,
	toolName, alias, command, workdir string,
	timeoutSec, maxOutputBytes int,
	parseStructured bool,
) (execCommandOutput, error) {
	start := time.Now()
	hc, err := deps.Pool.HostConfig(alias)
	if err != nil {
		deps.Audit.Log(audit.Entry{
			RequestID:  requestIDFromContext(ctx),
			Transport:  deps.Transport,
			Tool:       toolName,
			Host:       alias,
			Command:    command,
			Decision:   "error",
			Reason:     err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return execCommandOutput{}, err
	}

	if err := policy.EvaluateCommand(command, hc.Tier, hc.AllowedPaths, hc.DeniedPaths); err != nil {
		deps.Audit.Log(audit.Entry{
			RequestID:  requestIDFromContext(ctx),
			Transport:  deps.Transport,
			Tool:       toolName,
			Host:       alias,
			User:       hc.User,
			Tier:       string(hc.Tier),
			Command:    command,
			Decision:   "deny",
			Reason:     err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return execCommandOutput{}, fmt.Errorf("policy denied command on %q (%s tier): %w", alias, hc.Tier, err)
	}

	if workdir != "" {
		if err := policy.CheckPath(workdir, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, false); err != nil {
			deps.Audit.Log(audit.Entry{
				RequestID:  requestIDFromContext(ctx),
				Transport:  deps.Transport,
				Tool:       toolName,
				Host:       alias,
				User:       hc.User,
				Tier:       string(hc.Tier),
				Command:    command,
				Path:       workdir,
				Decision:   "deny",
				Reason:     err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			})
			return execCommandOutput{}, fmt.Errorf("policy denied workdir %q: %w", workdir, err)
		}
	}

	res, err := deps.Pool.Exec(ctx, alias, command, workdir, timeoutSec, maxOutputBytes)
	if err != nil {
		deps.Audit.Log(audit.Entry{
			RequestID:  requestIDFromContext(ctx),
			Transport:  deps.Transport,
			Tool:       toolName,
			Host:       alias,
			User:       hc.User,
			Tier:       string(hc.Tier),
			Command:    command,
			Path:       workdir,
			Decision:   "error",
			Reason:     err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		})
		return execCommandOutput{}, err
	}

	ec := res.ExitCode
	deps.Audit.Log(audit.Entry{
		RequestID:     requestIDFromContext(ctx),
		Transport:     deps.Transport,
		Tool:          toolName,
		Host:          alias,
		User:          hc.User,
		Tier:          string(hc.Tier),
		Command:       command,
		Path:          workdir,
		Decision:      "allow",
		ExitCode:      &ec,
		DurationMS:    res.DurationMS,
		BytesRedacted: res.BytesRedacted,
	})

	out := execCommandOutput{
		Host:          res.Host,
		Tier:          string(hc.Tier),
		Command:       res.Command,
		ExitCode:      res.ExitCode,
		Stdout:        res.Stdout,
		Stderr:        res.Stderr,
		Truncated:     res.Truncated,
		OmittedBytes:  res.OmittedBytes,
		BytesRedacted: res.BytesRedacted,
		DurationMS:    res.DurationMS,
	}
	if parseStructured && res.ExitCode == 0 {
		if parsed, parserName := parse.CommandOutput(command, res.Stdout); parserName != "" {
			out.StructuredOutput = parsed
			out.ParserUsed = parserName
		}
	}
	return out, nil
}

// --- 3. fleet_exec ---

type fleetExecInput struct {
	Command         string   `json:"command" jsonschema:"Command to run across selected hosts (validated independently per host tier)."`
	Hosts           []string `json:"hosts,omitempty" jsonschema:"Optional explicit list of host aliases. Defaults to all hosts matching tag or all configured hosts."`
	Tag             string   `json:"tag,omitempty" jsonschema:"Optional tag filter when hosts is omitted."`
	Workdir         string   `json:"workdir,omitempty" jsonschema:"Optional working directory on target hosts."`
	MaxWorkers      int      `json:"max_workers,omitempty" jsonschema:"Maximum concurrent SSH executions (1-16, default 5)."`
	TimeoutSec      int      `json:"timeout_sec,omitempty" jsonschema:"Per-host timeout in seconds."`
	MaxOutputBytes  int      `json:"max_output_bytes,omitempty" jsonschema:"Per-host output byte cap."`
	ParseStructured bool     `json:"parse_structured,omitempty" jsonschema:"Parse structured output per host."`
}

type fleetHostResult struct {
	Host             string `json:"host"`
	Tier             string `json:"tier,omitempty"`
	Success          bool   `json:"success"`
	ExitCode         int    `json:"exit_code,omitempty"`
	Stdout           string `json:"stdout,omitempty"`
	Stderr           string `json:"stderr,omitempty"`
	Error            string `json:"error,omitempty"`
	DurationMS       int64  `json:"duration_ms"`
	ParserUsed       string `json:"parser_used,omitempty"`
	StructuredOutput any    `json:"structured_output,omitempty"`
}

type fleetExecOutput struct {
	Command    string            `json:"command"`
	Total      int               `json:"total"`
	Succeeded  int               `json:"succeeded"`
	Failed     int               `json:"failed"`
	DurationMS int64             `json:"duration_ms"`
	Results    []fleetHostResult `json:"results"`
}

func registerFleetExec(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "fleet_exec",
		Description: "Execute a command in parallel across multiple SSH hosts or a tag group with per-host policy enforcement.",
		Annotations: mutatingAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in fleetExecInput) (*mcp.CallToolResult, fleetExecOutput, error) {
		start := time.Now()
		targets, err := deps.Config.ResolveTargets(in.Hosts, in.Tag)
		if err != nil {
			deps.Audit.Log(audit.Entry{
				RequestID:  requestIDFromContext(ctx),
				Transport:  deps.Transport,
				Tool:       "fleet_exec",
				Command:    in.Command,
				Path:       in.Workdir,
				Decision:   "error",
				Reason:     err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			})
			return nil, fleetExecOutput{}, err
		}
		if len(targets) == 0 {
			return nil, fleetExecOutput{}, fmt.Errorf("no target hosts matched")
		}

		workers := in.MaxWorkers
		if workers <= 0 {
			workers = 5
		}
		if workers > 16 {
			workers = 16
		}
		if workers > len(targets) {
			workers = len(targets)
		}

		results := make([]fleetHostResult, len(targets))
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup

		for i, alias := range targets {
			wg.Add(1)
			go func(idx int, target string) {
				defer wg.Done()
				tierName := ""
				if hc, hcErr := deps.Pool.HostConfig(target); hcErr == nil {
					tierName = string(hc.Tier)
				}
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					results[idx] = fleetHostResult{Host: target, Tier: tierName, Success: false, Error: ctx.Err().Error()}
					return
				}

				res, execErr := executeOnHost(ctx, deps, "fleet_exec", target, in.Command, in.Workdir, in.TimeoutSec, in.MaxOutputBytes, in.ParseStructured)
				if execErr != nil {
					results[idx] = fleetHostResult{
						Host:    target,
						Tier:    tierName,
						Success: false,
						Error:   execErr.Error(),
					}
					return
				}
				results[idx] = fleetHostResult{
					Host:             res.Host,
					Tier:             res.Tier,
					Success:          res.ExitCode == 0,
					ExitCode:         res.ExitCode,
					Stdout:           res.Stdout,
					Stderr:           res.Stderr,
					DurationMS:       res.DurationMS,
					ParserUsed:       res.ParserUsed,
					StructuredOutput: res.StructuredOutput,
				}
			}(i, alias)
		}
		wg.Wait()

		sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
		succeeded := 0
		for _, r := range results {
			if r.Success {
				succeeded++
			}
		}

		return nil, fleetExecOutput{
			Command:    in.Command,
			Total:      len(results),
			Succeeded:  succeeded,
			Failed:     len(results) - succeeded,
			DurationMS: time.Since(start).Milliseconds(),
			Results:    results,
		}, nil
	})
}

// --- 4. host_snapshot ---

type hostSnapshotInput struct {
	Host string `json:"host" jsonschema:"Target host alias."`
}

type hostSnapshotOutput struct {
	Host             string `json:"host"`
	OS               string `json:"os,omitempty"`
	Distro           string `json:"distro,omitempty"`
	Hostname         string `json:"hostname,omitempty"`
	Uptime           any    `json:"uptime,omitempty"`
	CPUCores         int    `json:"cpu_cores,omitempty"`
	Memory           any    `json:"memory,omitempty"`
	Filesystems      any    `json:"filesystems,omitempty"`
	FailedUnits      string `json:"failed_units,omitempty"`
	ListeningSockets string `json:"listening_sockets,omitempty"`
	DurationMS       int64  `json:"duration_ms"`
}

func registerHostSnapshot(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "host_snapshot",
		Description: "Collect a one-shot read-only host health snapshot (OS, uptime/load, CPU, RAM, disk, failed units, listening ports).",
		Annotations: readOnlyAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in hostSnapshotInput) (*mcp.CallToolResult, hostSnapshotOutput, error) {
		start := time.Now()
		hc, err := deps.Pool.HostConfig(in.Host)
		if err != nil {
			return nil, hostSnapshotOutput{}, err
		}

		snapshotScript := `printf '__HOST__\n'; hostname 2>/dev/null || uname -n;
printf '__OS__\n'; uname -srm;
printf '__DISTRO__\n'; if [ -r /etc/os-release ]; then ( . /etc/os-release 2>/dev/null && printf '%s\n' "${PRETTY_NAME:-}" ); fi;
printf '__CPU__\n'; nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 0;
printf '__UPTIME__\n'; uptime 2>/dev/null || true;
printf '__FREE__\n'; if command -v free >/dev/null 2>&1; then free -m 2>/dev/null || true; elif [ -r /proc/meminfo ]; then awk '/^MemTotal:/{mt=$2} /^MemFree:/{mf=$2} /^MemAvailable:/{ma=$2} /^Buffers:/{bu=$2} /^Cached:/{ca=$2} /^SwapTotal:/{st=$2} /^SwapFree:/{sf=$2} END{if (mt>0) {bc=bu+ca; if (ma==0) ma=mf+bc; mu=mt-mf-bc; if (mu<0) mu=mt-ma; printf "               total        used        free      shared  buff/cache   available\n"; printf "Mem:        %8d    %8d    %8d    %8d    %8d    %8d\n", int(mt/1024), int(mu/1024), int(mf/1024), 0, int(bc/1024), int(ma/1024); printf "Swap:       %8d    %8d    %8d\n", int(st/1024), int((st-sf)/1024), int(sf/1024);}}' /proc/meminfo 2>/dev/null || true; fi;
printf '__DF__\n'; df -Ph 2>/dev/null || df -h 2>/dev/null || true;
printf '__SYSTEMD__\n'; if command -v systemctl >/dev/null 2>&1; then systemctl --failed --no-legend --no-pager 2>/dev/null || true; fi;
printf '__SOCKETS__\n'; if command -v ss >/dev/null 2>&1; then ss -lnt 2>/dev/null | head -n 40; elif command -v netstat >/dev/null 2>&1; then netstat -lnt 2>/dev/null | head -n 40; fi`

		res, err := deps.Pool.Exec(ctx, in.Host, snapshotScript, "", 20, 131072)
		if err != nil {
			deps.Audit.Log(audit.Entry{
				RequestID:  requestIDFromContext(ctx),
				Transport:  deps.Transport,
				Tool:       "host_snapshot",
				Host:       in.Host,
				User:       hc.User,
				Tier:       string(hc.Tier),
				Decision:   "error",
				Reason:     err.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			})
			return nil, hostSnapshotOutput{}, err
		}

		sec := parseSections(res.Stdout)
		cpus, _ := strconv.Atoi(strings.TrimSpace(sec["CPU"]))
		uptimeParsed, _ := parse.CommandOutput("uptime", sec["UPTIME"])
		freeParsed, _ := parse.CommandOutput("free", sec["FREE"])
		dfParsed, _ := parse.CommandOutput("df", sec["DF"])

		deps.Audit.Log(audit.Entry{
			RequestID:  requestIDFromContext(ctx),
			Transport:  deps.Transport,
			Tool:       "host_snapshot",
			Host:       in.Host,
			User:       hc.User,
			Tier:       string(hc.Tier),
			Decision:   "allow",
			DurationMS: res.DurationMS,
		})

		return nil, hostSnapshotOutput{
			Host:             in.Host,
			Hostname:         strings.TrimSpace(sec["HOST"]),
			OS:               strings.TrimSpace(sec["OS"]),
			Distro:           strings.TrimSpace(sec["DISTRO"]),
			CPUCores:         cpus,
			Uptime:           uptimeParsed,
			Memory:           freeParsed,
			Filesystems:      dfParsed,
			FailedUnits:      strings.TrimSpace(sec["SYSTEMD"]),
			ListeningSockets: strings.TrimSpace(sec["SOCKETS"]),
			DurationMS:       res.DurationMS,
		}, nil
	})
}

func parseSections(raw string) map[string]string {
	out := make(map[string]string)
	var cur string
	var buf strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "__") && strings.HasSuffix(trim, "__") && len(trim) > 4 {
			if cur != "" {
				out[cur] = buf.String()
			}
			cur = trim[2 : len(trim)-2]
			buf.Reset()
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if cur != "" {
		out[cur] = buf.String()
	}
	return out
}

// --- 5. tail_logs ---

type tailLogsInput struct {
	Host   string `json:"host" jsonschema:"Target host alias."`
	Source string `json:"source" jsonschema:"Log source: journald, file, docker, podman, or pm2."`
	Target string `json:"target,omitempty" jsonschema:"Service/unit name, file path, container name, or pm2 app name."`
	Lines  int    `json:"lines,omitempty" jsonschema:"Number of trailing lines to fetch (1-500, default 100)."`
	Since  string `json:"since,omitempty" jsonschema:"Optional relative duration or timestamp (e.g. 15m, 1h, 2026-01-01T00:00:00Z) for journald, docker, or podman."`
	Grep   string `json:"grep,omitempty" jsonschema:"Optional literal substring filter (grep -F)."`
}

func registerTailLogs(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "tail_logs",
		Description: "Safely tail bounded logs from journald, files, docker/podman containers, or pm2 apps with secret redaction.",
		Annotations: readOnlyAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in tailLogsInput) (*mcp.CallToolResult, execCommandOutput, error) {
		start := time.Now()
		hc, err := deps.Pool.HostConfig(in.Host)
		if err != nil {
			return nil, execCommandOutput{}, err
		}

		lines := in.Lines
		if lines <= 0 {
			lines = 100
		}
		if lines > 500 {
			lines = 500
		}

		logReject := func(decision string, rejectErr error) (execCommandOutput, error) {
			deps.Audit.Log(audit.Entry{
				RequestID:  requestIDFromContext(ctx),
				Transport:  deps.Transport,
				Tool:       "tail_logs",
				Host:       in.Host,
				User:       hc.User,
				Tier:       string(hc.Tier),
				Path:       in.Target,
				Decision:   decision,
				Reason:     rejectErr.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			})
			return execCommandOutput{}, rejectErr
		}

		if in.Since != "" {
			if !safeSinceRe.MatchString(in.Since) {
				out, rErr := logReject("deny", fmt.Errorf("invalid since value %q", in.Since))
				return nil, out, rErr
			}
			if in.Source != "journald" && in.Source != "docker" && in.Source != "podman" {
				out, rErr := logReject("error", fmt.Errorf("since filter is only supported for journald, docker, or podman"))
				return nil, out, rErr
			}
		}

		var cmd string
		switch in.Source {
		case "journald":
			if in.Target != "" && !safeIdentifierRe.MatchString(in.Target) {
				out, rErr := logReject("deny", fmt.Errorf("invalid journald unit name %q", in.Target))
				return nil, out, rErr
			}
			if in.Target != "" {
				cmd = fmt.Sprintf("journalctl -u %s -n %d --no-pager", shellQuoteArg(in.Target), lines)
			} else {
				cmd = fmt.Sprintf("journalctl -n %d --no-pager", lines)
			}
			if in.Since != "" {
				cmd += fmt.Sprintf(" --since %s", shellQuoteArg(journalSinceArg(in.Since)))
			}
		case "file":
			if in.Target == "" {
				out, rErr := logReject("error", fmt.Errorf("target file path is required when source=file"))
				return nil, out, rErr
			}
			resolved, resErr := deps.Pool.ResolvePath(ctx, in.Host, in.Target, false)
			if resErr != nil {
				decision := "error"
				if strings.Contains(resErr.Error(), "denied") || strings.Contains(resErr.Error(), "policy") {
					decision = "deny"
				}
				out, rErr := logReject(decision, resErr)
				return nil, out, rErr
			}
			cmd = fmt.Sprintf("tail -n %d -- %s", lines, shellQuoteArg(resolved))
		case "docker", "podman":
			if in.Target == "" || !safeIdentifierRe.MatchString(in.Target) {
				out, rErr := logReject("deny", fmt.Errorf("valid container target is required for source=%s", in.Source))
				return nil, out, rErr
			}
			sinceFlag := ""
			if in.Since != "" {
				sinceFlag = fmt.Sprintf(" --since %s", shellQuoteArg(in.Since))
			}
			cmd = fmt.Sprintf("%s logs --tail %d%s -- %s", in.Source, lines, sinceFlag, shellQuoteArg(in.Target))
		case "pm2":
			if in.Target != "" && !safeIdentifierRe.MatchString(in.Target) {
				out, rErr := logReject("deny", fmt.Errorf("invalid pm2 target %q", in.Target))
				return nil, out, rErr
			}
			if in.Target != "" {
				cmd = fmt.Sprintf("pm2 logs %s --lines %d --nostream", shellQuoteArg(in.Target), lines)
			} else {
				cmd = fmt.Sprintf("pm2 logs --lines %d --nostream", lines)
			}
		default:
			out, rErr := logReject("error", fmt.Errorf("unsupported source %q (expected journald, file, docker, podman, or pm2)", in.Source))
			return nil, out, rErr
		}

		if in.Grep != "" {
			cmd += fmt.Sprintf(" | (grep -F -- %s; _rc=$?; [ \"$_rc\" -eq 1 ] && exit 0; exit \"$_rc\")", shellQuoteArg(in.Grep))
		}

		res, err := deps.Pool.Exec(ctx, in.Host, cmd, "", 20, hc.MaxOutputBytes)
		if err != nil {
			deps.Audit.Log(audit.Entry{
				RequestID: requestIDFromContext(ctx),
				Transport: deps.Transport,
				Tool:      "tail_logs",
				Host:      in.Host,
				User:      hc.User,
				Tier:      string(hc.Tier),
				Command:   cmd,
				Path:      in.Target,
				Decision:  "error",
				Reason:    err.Error(),
			})
			return nil, execCommandOutput{}, err
		}
		ec := res.ExitCode
		deps.Audit.Log(audit.Entry{
			RequestID:     requestIDFromContext(ctx),
			Transport:     deps.Transport,
			Tool:          "tail_logs",
			Host:          in.Host,
			User:          hc.User,
			Tier:          string(hc.Tier),
			Command:       cmd,
			Path:          in.Target,
			Decision:      "allow",
			ExitCode:      &ec,
			DurationMS:    res.DurationMS,
			BytesRedacted: res.BytesRedacted,
		})
		return nil, execCommandOutput{
			Host:          res.Host,
			Tier:          string(hc.Tier),
			Command:       res.Command,
			ExitCode:      res.ExitCode,
			Stdout:        res.Stdout,
			Stderr:        res.Stderr,
			Truncated:     res.Truncated,
			OmittedBytes:  res.OmittedBytes,
			BytesRedacted: res.BytesRedacted,
			DurationMS:    res.DurationMS,
		}, nil
	})
}

func shellQuoteArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func journalSinceArg(since string) string {
	if len(since) < 2 {
		return since
	}
	unit := since[len(since)-1]
	num := since[:len(since)-1]
	for i := 0; i < len(num); i++ {
		if num[i] < '0' || num[i] > '9' {
			return since
		}
	}
	switch unit {
	case 's':
		return num + " seconds ago"
	case 'm':
		return num + " minutes ago"
	case 'h':
		return num + " hours ago"
	case 'd':
		return num + " days ago"
	case 'w':
		return num + " weeks ago"
	default:
		return since
	}
}

// --- 6. read_file ---

type readFileInput struct {
	Host      string `json:"host" jsonschema:"Target host alias."`
	Path      string `json:"path" jsonschema:"Remote file path."`
	Offset    int64  `json:"offset,omitempty" jsonschema:"Byte offset to read from (default 0)."`
	MaxBytes  int    `json:"max_bytes,omitempty" jsonschema:"Maximum bytes to return (default 262144)."`
	StartLine int    `json:"start_line,omitempty" jsonschema:"Optional 1-indexed start line (switches to line-range mode)."`
	EndLine   int    `json:"end_line,omitempty" jsonschema:"Optional 1-indexed inclusive end line."`
}

func registerReadFile(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "read_file",
		Description: "Read a bounded UTF-8 byte range or line range from a remote file over SFTP with secret redaction.",
		Annotations: readOnlyAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in readFileInput) (*mcp.CallToolResult, *sshpool.ReadFileResult, error) {
		start := time.Now()
		res, err := deps.Pool.ReadFile(ctx, in.Host, in.Path, in.Offset, in.MaxBytes, in.StartLine, in.EndLine)
		logPathAudit(ctx, deps, "read_file", in.Host, in.Path, start, err, boolValue(res != nil, func() int { return res.BytesRedacted }))
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})
}

// --- 7. list_dir ---

type listDirInput struct {
	Host       string `json:"host" jsonschema:"Target host alias."`
	Path       string `json:"path" jsonschema:"Remote directory or file path."`
	MaxEntries int    `json:"max_entries,omitempty" jsonschema:"Maximum entries to return (default 200)."`
}

func registerListDir(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_dir",
		Description: "List directory entries and file metadata on a remote host via SFTP.",
		Annotations: readOnlyAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listDirInput) (*mcp.CallToolResult, *sshpool.ListDirResult, error) {
		start := time.Now()
		res, err := deps.Pool.ListDir(ctx, in.Host, in.Path, in.MaxEntries)
		logPathAudit(ctx, deps, "list_dir", in.Host, in.Path, start, err, 0)
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})
}

// --- 8. write_file ---

type writeFileInput struct {
	Host    string `json:"host" jsonschema:"Target host alias (requires ops or dev tier)."`
	Path    string `json:"path" jsonschema:"Remote destination file path."`
	Content string `json:"content" jsonschema:"Full UTF-8 file content to write."`
	Mode    string `json:"mode,omitempty" jsonschema:"Optional Unix permission mode in octal (e.g. 0644, 0755)."`
	DryRun  bool   `json:"dry_run,omitempty" jsonschema:"When true, compute unified diff and SHA-256 without modifying the remote file."`
}

func registerWriteFile(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "write_file",
		Description: "Atomically write a remote file via SFTP temp+PosixRename (requires ops or dev tier; supports dry_run).",
		Annotations: mutatingAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in writeFileInput) (*mcp.CallToolResult, *sshpool.WriteFileResult, error) {
		start := time.Now()
		var mode os.FileMode
		if in.Mode != "" {
			parsed, err := strconv.ParseUint(strings.TrimPrefix(in.Mode, "0o"), 8, 32)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid octal mode %q: %w", in.Mode, err)
			}
			if parsed > 0o777 {
				return nil, nil, fmt.Errorf("invalid octal mode %q: permission bits above 0777 are not allowed", in.Mode)
			}
			mode = os.FileMode(parsed)
		}
		res, err := deps.Pool.WriteFileAtomic(ctx, in.Host, in.Path, in.Content, mode, in.DryRun)
		logPathAudit(ctx, deps, "write_file", in.Host, in.Path, start, err, 0)
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})
}

// --- 9. patch_file ---

type patchFileInput struct {
	Host           string `json:"host" jsonschema:"Target host alias (requires ops or dev tier)."`
	Path           string `json:"path" jsonschema:"Remote file path to patch."`
	OldText        string `json:"old_text" jsonschema:"Exact existing substring to replace."`
	NewText        string `json:"new_text" jsonschema:"Replacement text."`
	ReplaceAll     bool   `json:"replace_all,omitempty" jsonschema:"Replace all occurrences instead of requiring a unique match."`
	ExpectedSHA256 string `json:"expected_sha256,omitempty" jsonschema:"Optional expected current SHA-256 hex digest for optimistic concurrency."`
	DryRun         bool   `json:"dry_run,omitempty" jsonschema:"Preview unified diff and hashes without writing."`
}

func registerPatchFile(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "patch_file",
		Description: "Atomically search-and-replace inside a remote file via SFTP with optional SHA-256 lock and dry-run diff preview.",
		Annotations: mutatingAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in patchFileInput) (*mcp.CallToolResult, *sshpool.PatchFileResult, error) {
		start := time.Now()
		res, err := deps.Pool.PatchFile(ctx, in.Host, in.Path, in.OldText, in.NewText, in.ReplaceAll, in.ExpectedSHA256, in.DryRun)
		logPathAudit(ctx, deps, "patch_file", in.Host, in.Path, start, err, 0)
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})
}

// --- 10. transfer_file ---

type transferFileInput struct {
	Host       string `json:"host" jsonschema:"Target host alias."`
	Direction  string `json:"direction" jsonschema:"Transfer direction: upload or download."`
	LocalPath  string `json:"local_path" jsonschema:"Path on the MCP gateway host."`
	RemotePath string `json:"remote_path" jsonschema:"Path on the remote SSH host."`
}

func registerTransferFile(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "transfer_file",
		Description: "Upload or download a file over SFTP with atomic rename and SHA-256 verification.",
		Annotations: mutatingAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in transferFileInput) (*mcp.CallToolResult, *sshpool.TransferResult, error) {
		start := time.Now()
		res, err := deps.Pool.TransferFile(ctx, in.Host, in.Direction, in.LocalPath, in.RemotePath)
		logPathAudit(ctx, deps, "transfer_file", in.Host, in.RemotePath, start, err, 0)
		if err != nil {
			return nil, nil, err
		}
		return nil, res, nil
	})
}

// --- 11. job_manage ---

type jobManageInput struct {
	Host     string `json:"host" jsonschema:"Target host alias."`
	Action   string `json:"action" jsonschema:"Job action: start, read, kill, list, or clean."`
	Command  string `json:"command,omitempty" jsonschema:"Command to execute when action=start."`
	Workdir  string `json:"workdir,omitempty" jsonschema:"Optional working directory when action=start."`
	JobID    string `json:"job_id,omitempty" jsonschema:"Job identifier returned by start when action=read, kill, or clean (optional for clean to remove all finished jobs)."`
	Cursor   int64  `json:"cursor,omitempty" jsonschema:"Byte offset cursor when action=read."`
	MaxBytes int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes when action=read."`
	Force    bool   `json:"force,omitempty" jsonschema:"Use SIGKILL instead of SIGTERM when action=kill."`
}

type jobManageOutput struct {
	Action  string              `json:"action"`
	Job     *sshpool.JobStatus  `json:"job,omitempty"`
	Jobs    []sshpool.JobStatus `json:"jobs,omitempty"`
	Cleaned int                 `json:"cleaned,omitempty"`
}

func registerJobManage(server *mcp.Server, deps Dependencies) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "job_manage",
		Description: "Start, poll incremental output, list, kill, or clean detached persistent background jobs on a remote host.",
		Annotations: mutatingAnnotations(),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in jobManageInput) (*mcp.CallToolResult, jobManageOutput, error) {
		start := time.Now()
		var out jobManageOutput
		out.Action = in.Action
		var err error

		switch in.Action {
		case "start":
			if strings.TrimSpace(in.Command) == "" {
				err = fmt.Errorf("command is required when action=start")
			} else {
				var st *sshpool.JobStatus
				st, err = deps.Pool.StartJob(ctx, in.Host, in.Command, in.Workdir)
				out.Job = st
			}
		case "read":
			if in.JobID == "" {
				err = fmt.Errorf("job_id is required when action=read")
			} else {
				var st *sshpool.JobStatus
				st, err = deps.Pool.ReadJob(ctx, in.Host, in.JobID, in.Cursor, in.MaxBytes)
				out.Job = st
			}
		case "kill":
			if in.JobID == "" {
				err = fmt.Errorf("job_id is required when action=kill")
			} else {
				var st *sshpool.JobStatus
				st, err = deps.Pool.KillJob(ctx, in.Host, in.JobID, in.Force)
				out.Job = st
			}
		case "list":
			var list []sshpool.JobStatus
			list, err = deps.Pool.ListJobs(ctx, in.Host)
			if list == nil {
				list = []sshpool.JobStatus{}
			}
			out.Jobs = list
		case "clean":
			var cleaned int
			cleaned, err = deps.Pool.CleanJobs(ctx, in.Host, in.JobID)
			out.Cleaned = cleaned
		default:
			err = fmt.Errorf("invalid action %q (expected start, read, kill, list, or clean)", in.Action)
		}

		decision := "allow"
		reason := ""
		if err != nil {
			decision = "error"
			if strings.Contains(err.Error(), "policy") {
				decision = "deny"
			}
			reason = err.Error()
		}
		var userName, tierName string
		if hc, hcErr := deps.Pool.HostConfig(in.Host); hcErr == nil {
			userName = hc.User
			tierName = string(hc.Tier)
		}
		deps.Audit.Log(audit.Entry{
			RequestID:  requestIDFromContext(ctx),
			Transport:  deps.Transport,
			Tool:       "job_manage:" + in.Action,
			Host:       in.Host,
			User:       userName,
			Tier:       tierName,
			Command:    in.Command,
			Decision:   decision,
			Reason:     reason,
			DurationMS: time.Since(start).Milliseconds(),
		})

		if err != nil {
			return nil, jobManageOutput{}, err
		}
		return nil, out, nil
	})
}

func logPathAudit(ctx context.Context, deps Dependencies, tool, host, targetPath string, start time.Time, err error, redacted int) {
	decision := "allow"
	reason := ""
	if err != nil {
		decision = "error"
		if strings.Contains(err.Error(), "denied") || strings.Contains(err.Error(), "not permitted") || strings.Contains(err.Error(), "outside allowed_paths") {
			decision = "deny"
		}
		reason = err.Error()
	}
	var userName, tierName string
	if hc, hcErr := deps.Pool.HostConfig(host); hcErr == nil {
		userName = hc.User
		tierName = string(hc.Tier)
	}
	deps.Audit.Log(audit.Entry{
		RequestID:     requestIDFromContext(ctx),
		Transport:     deps.Transport,
		Tool:          tool,
		Host:          host,
		User:          userName,
		Tier:          tierName,
		Path:          targetPath,
		Decision:      decision,
		Reason:        reason,
		DurationMS:    time.Since(start).Milliseconds(),
		BytesRedacted: redacted,
	})
}

func boolValue(ok bool, fn func() int) int {
	if !ok {
		return 0
	}
	return fn()
}
