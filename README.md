# mcp-ssh-server

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ridloabelian-mcp-ssh-server-3ada7aa8/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ridloabelian-mcp-ssh-server-3ada7aa8)

A zero-agent, single-binary **Model Context Protocol (MCP)** server in Go for managing multi-host Linux/macOS infrastructure over **SSH & SFTP** — built around real Bash AST policy enforcement, strict `known_hosts` verification, `ProxyJump` support, automatic secret redaction, and atomic SFTP file editing.

## Design Principles

- **Zero-Agent Fleet Control**: Connects directly over standard SSHv2 & SFTPv3 with persistent connection pooling, keepalive checks, and per-host concurrency semaphores — nothing to install on target hosts.
- **Bash AST Policy Engine (`mvdan.cc/sh/v3`)**: Parses every command into a full Bash syntax tree before dialing. Safe triage pipelines (`ps aux | grep nginx`, `journalctl -u ssh | tail -n 20`, `ip -j addr show`) work seamlessly in `readonly` mode, while mutating flags (`sed -i`, `sed 1s/.../e`, `sed 1r`, `find -delete/-exec`, `awk system()/@include`, `systemctl stop`, `ip addr add`), write redirects, dynamic command expansion (`$CMD`), wrapper-bypassed commands (`sudo`, `env`, `timeout`, `xargs`, `eval`), and denied file targets are rejected cleanly.
- **Per-Host Risk Tiers & Strict Config**: Assign `readonly`, `ops`, or `dev` independently to each host, plus optional `allowed_paths`, `defaults.allowed_local_paths` / `--local-root` for SFTP transfers, and default `denied_paths` (`**/.env`, `**/.env.*`, `**/*.pem`, `**/*.key`, `**/id_rsa*`, `**/id_ed25519*`, `/etc/shadow`, `/etc/gshadow`). YAML configs use strict unknown-field checking (`KnownFields`) so configuration typos fail closed.
- **Strict Host Key & Bastion Support**: Verifies remote host keys against `known_hosts` by default (opt-out only per host via `insecure_ignore_host_key: true`) and tunnels natively through single or comma-separated multi-hop `ProxyJump` chains (`bastion1,bastion2`).
- **Secret Hygiene & Bounded Context**: Credentials stay in environment variables (`${ENV:VAR_NAME}`), `ssh-agent`, or key files — never in MCP tool arguments. Command stdout/stderr, file reads, unified diff previews, background job commands, and JSONL audit logs automatically redact private keys, JWTs, Bearer/Basic headers, AWS/Google/GitHub/Slack/HF/Tailscale/API tokens, DB URLs, and `SECRET=...` / YAML / JSON assignments, with UTF-8-safe head+tail truncation.
- **Atomic SFTP & Optimistic Concurrency**: `write_file` and `patch_file` use temporary files + `PosixRename`, support `dry_run` unified diff previews, and allow optimistic `expected_sha256` locking.
- **Clean Dual Transports**: Runs over `stdio` (zero stdout log pollution; logs go strictly to `stderr`) and stateless **Streamable HTTP** (`--transport=http`, constant-time Bearer auth, loopback DNS rebinding protection, `Host` header allowlist, sanitized `X-Request-Id`, `/healthz`).

## Installation

### From Source (Go 1.27.4+)

```bash
git clone https://github.com/ridloabelian/mcp-ssh-server.git
cd mcp-ssh-server
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=v0.2.0" -o ~/.local/bin/mcp-ssh-server ./cmd/mcp-ssh-server
```

### Cross-Compile Static Binaries

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/mcp-ssh-server-linux-amd64 ./cmd/mcp-ssh-server
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/mcp-ssh-server-darwin-arm64 ./cmd/mcp-ssh-server
```

## Quick Start

1. Copy [`examples/hosts.example.yaml`](examples/hosts.example.yaml) to `~/.config/mcp-ssh-server/hosts.yaml` and configure your targets (or rely on `--ssh-config` / `--discover-tailscale` for zero-config discovery).

2. Run over `stdio` (for Claude Desktop, Antigravity CLI, Claude Code, Cursor, etc.):

```bash
mcp-ssh-server --config ~/.config/mcp-ssh-server/hosts.yaml --discover-tailscale
```

3. Or run over **Streamable HTTP** behind TLS / Tailscale / reverse proxy:

```bash
export MCP_AUTH_TOKEN="$(openssl rand -hex 32)"
mcp-ssh-server \
  --config ~/.config/mcp-ssh-server/hosts.yaml \
  --transport http \
  --listen 127.0.0.1:8080 \
  --audit-log ~/.local/state/mcp-ssh-server/audit.jsonl
```

See [`examples/mcp_config.example.json`](examples/mcp_config.example.json) for client integration snippets.

## Available MCP Tools (11)

| Tool | Read-Only | Description |
|---|---|---|
| `list_hosts` | Yes | List inventory hosts, risk tiers, tags, sources, and optional parallel SSH latency probes |
| `exec_command` | Tier-gated | Run a policy-validated shell command on one host with optional `df`/`free`/`uptime`/`ps`/JSON structured output |
| `fleet_exec` | Tier-gated | Fan out a command (with optional `workdir`) across multiple hosts or a tag in parallel with independent per-host policy evaluation |
| `host_snapshot` | Yes | Single-call health summary (OS, distro, uptime/loadavg, CPU cores, memory with `/proc/meminfo` fallback, disks, failed systemd units, listening TCP ports) |
| `tail_logs` | Yes | Bounded log reader for `journald`, `file` (symlink- & policy-checked), `docker`, `podman`, or `pm2` with optional `since` and literal `grep` filtering |
| `read_file` | Yes | UTF-8-safe SFTP byte-range or line-range file reader with SHA-256 digest and secret redaction |
| `list_dir` | Yes | SFTP directory listing and file metadata inspection |
| `write_file` | No | Atomic SFTP write (`temp` + `PosixRename`) with octal permissions (`<= 0777`) and `dry_run` unified diff preview |
| `patch_file` | No | Atomic SFTP search/replace with optimistic `expected_sha256` lock and redacted `dry_run` unified diff preview |
| `transfer_file` | Tier-gated | Atomic SFTP `upload` or `download` between gateway and remote host with local symlink/`--local-root` checks and SHA-256 verification |
| `job_manage` | Tier-gated | Start, poll incremental `cursor` output, list, kill, or `clean` detached persistent remote background jobs |

## MCP Resources & Prompts

### Resources

- `ssh://hosts` (`application/json`): Non-secret inventory of all configured hosts, tiers, tags, and connection sources.
- `ssh://hosts/{alias}` (`application/json`): Non-secret host metadata and effective security policy (`tier`, `allowed_paths`, `denied_paths`, session limits, timeouts).

### Prompts

- `triage_host` (`host`, optional `symptom`): Guided read-only triage workflow (`host_snapshot` → `tail_logs` → targeted read-only `exec_command`).
- `fleet_health_check` (optional `tag`): Parallel SSH reachability and health audit (`list_hosts(probe=true)` → `fleet_exec`).
- `safe_config_edit` (`host`, `path`, `goal`): Optimistic-concurrency edit workflow (`read_file` → `patch_file(dry_run=true, expected_sha256=...)` → review diff → apply → verify).

## Risk Tiers & Security Model

| Tier | Command Policy | SFTP Writes (`write_file` / `patch_file` / `upload`) | Denied Paths (`**/.env*`, `*.pem`, `id_*`, `/etc/shadow`) |
|---|---|---|---|
| `readonly` (default) | Strict Bash AST allowlist + flag validation; safe pipes allowed; redirects/mutators blocked | Blocked | Blocked (read & write) |
| `ops` | Service/container/package operations allowed; host lockout (`shutdown`, `reboot`, `ufw disable`, `iptables -F`) blocked | Allowed (scoped to `allowed_paths` if set) | Blocked (read & write) |
| `dev` | Full shell except catastrophic guards (`rm -rf /`, `mkfs*`, `dd of=/dev/*`, fork bombs) | Allowed (scoped to `allowed_paths` if set) | Enforced if `denied_paths` is non-empty |

> [!TIP]
> For production hosts, pair `tier: readonly` with a dedicated low-privilege SSH user (`ro-agent`) on the target OS as defense-in-depth.

## CLI Flags & Environment Variables

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--config` | `MCP_SSH_CONFIG` | `""` | Path to YAML host inventory |
| `--ssh-config` | `MCP_LOAD_SSH_CONFIG` | `true` | Import concrete aliases from `~/.ssh/config` |
| `--ssh-config-file` | `MCP_SSH_CONFIG_FILE` | `~/.ssh/config` | Custom OpenSSH config file path |
| `--discover-tailscale` | `MCP_DISCOVER_TAILSCALE` | `false` | Auto-discover online peers via `tailscale status --json` |
| `--local-root` | `MCP_LOCAL_ROOT` | `""` | Comma-separated allowed local directory roots for `transfer_file` |
| `--transport` | `MCP_TRANSPORT` | `stdio` | Transport mode (`stdio` or `http`) |
| `--listen` | `MCP_LISTEN` | `127.0.0.1:8080` | Bind address for HTTP transport |
| `--endpoint` | `MCP_ENDPOINT` | `/mcp` | Streamable HTTP endpoint path |
| `--auth-token` | `MCP_AUTH_TOKEN` | `""` | Static Bearer token (required for HTTP unless `--allow-no-auth` on loopback) |
| `--allow-no-auth` | `MCP_ALLOW_NO_AUTH` | `false` | Permit unauthenticated HTTP strictly on loopback |
| `--allowed-hosts` | `MCP_ALLOWED_HOSTS` | `""` | Comma-separated allowed HTTP `Host` headers |
| `--audit-log` | `MCP_AUDIT_LOG` | `""` | Path to JSONL audit log file (`0600`) |
| `--version` | — | — | Print version and exit |

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

The test suite spins up real in-process SSHv2 + SFTPv3 + `direct-tcpip` bastion servers (`golang.org/x/crypto/ssh` + `github.com/pkg/sftp`) to verify strict `known_hosts` enforcement, MITM key rejection, 2-hop `ProxyJump`, connection reuse, timeout cancellation, atomic SFTP patching, background jobs, secret redaction, Bash AST policy enforcement, and Streamable HTTP Bearer auth.

## License

[MIT](LICENSE)
