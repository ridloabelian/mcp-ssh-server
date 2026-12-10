package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ridloabelian/mcp-ssh-server/internal/audit"
	"github.com/ridloabelian/mcp-ssh-server/internal/config"
	"github.com/ridloabelian/mcp-ssh-server/internal/mcpserver"
	"github.com/ridloabelian/mcp-ssh-server/internal/sshpool"
)

var version = "v0.2.0"

func main() {
	var (
		configPath        = flag.String("config", os.Getenv("MCP_SSH_CONFIG"), "Path to hosts YAML config file")
		sshConfigPath     = flag.String("ssh-config-file", os.Getenv("MCP_SSH_CONFIG_FILE"), "Path to OpenSSH config file (defaults to ~/.ssh/config)")
		loadSSHConfig     = flag.Bool("ssh-config", envBool("MCP_LOAD_SSH_CONFIG", true), "Import concrete Host aliases from ~/.ssh/config")
		discoverTailscale = flag.Bool("discover-tailscale", envBool("MCP_DISCOVER_TAILSCALE", false), "Discover online Tailscale peers via tailscale status --json")
		localRootsRaw     = flag.String("local-root", os.Getenv("MCP_LOCAL_ROOT"), "Comma-separated allowed local directory roots for transfer_file")
		transport         = flag.String("transport", envOr("MCP_TRANSPORT", "stdio"), "MCP transport: stdio or http")
		listenAddr        = flag.String("listen", envOr("MCP_LISTEN", "127.0.0.1:8080"), "HTTP listen address when --transport=http")
		endpoint          = flag.String("endpoint", envOr("MCP_ENDPOINT", "/mcp"), "Streamable HTTP MCP endpoint path")
		authToken         = flag.String("auth-token", os.Getenv("MCP_AUTH_TOKEN"), "Bearer token required for HTTP transport")
		allowNoAuth       = flag.Bool("allow-no-auth", envBool("MCP_ALLOW_NO_AUTH", false), "Allow unauthenticated HTTP on loopback only")
		allowedHostsRaw   = flag.String("allowed-hosts", os.Getenv("MCP_ALLOWED_HOSTS"), "Comma-separated allowed Host header hostnames for HTTP transport")
		auditLogPath      = flag.String("audit-log", os.Getenv("MCP_AUDIT_LOG"), "Optional JSONL audit log file path")
		showVersion       = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("mcp-ssh-server %s\n", version)
		return
	}

	// Never write operational logs to os.Stdout; stdio MCP transport owns stdout exclusively.
	slogger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load(config.LoadOptions{
		ConfigPath:        *configPath,
		SSHConfigPath:     *sshConfigPath,
		LoadSSHConfig:     *loadSSHConfig,
		DiscoverTailscale: *discoverTailscale,
	})
	if err != nil {
		slogger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}
	if roots := parseLocalRoots(*localRootsRaw); len(roots) > 0 {
		seen := make(map[string]bool, len(cfg.Defaults.AllowedLocalPaths))
		for _, p := range cfg.Defaults.AllowedLocalPaths {
			seen[p] = true
		}
		for _, r := range roots {
			if !seen[r] {
				seen[r] = true
				cfg.Defaults.AllowedLocalPaths = append(cfg.Defaults.AllowedLocalPaths, r)
			}
		}
	}

	auditLogger, err := audit.NewLogger(*auditLogPath, slogger)
	if err != nil {
		slogger.Error("failed to open audit log", "err", err)
		os.Exit(1)
	}
	defer auditLogger.Close()

	pool := sshpool.New(cfg)
	defer pool.Close()

	server := mcpserver.NewServer(mcpserver.Dependencies{
		Config:    cfg,
		Pool:      pool,
		Audit:     auditLogger,
		Transport: *transport,
		Version:   version,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch strings.ToLower(strings.TrimSpace(*transport)) {
	case "stdio":
		slogger.Info("starting mcp-ssh-server", "transport", "stdio", "hosts", len(cfg.Hosts), "version", version)
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, context.Canceled) {
			slogger.Error("stdio server exited with error", "err", err)
			os.Exit(1)
		}
	case "http", "streamable-http":
		var allowedHosts []string
		for _, part := range strings.Split(*allowedHostsRaw, ",") {
			if t := strings.TrimSpace(part); t != "" {
				allowedHosts = append(allowedHosts, t)
			}
		}
		handler, err := mcpserver.NewHTTPHandler(server, mcpserver.HTTPOptions{
			ListenAddr:   *listenAddr,
			Endpoint:     *endpoint,
			AuthToken:    *authToken,
			AllowNoAuth:  *allowNoAuth,
			AllowedHosts: allowedHosts,
			Version:      version,
			HostCount:    len(cfg.Hosts),
		})
		if err != nil {
			slogger.Error("invalid http configuration", "err", err)
			os.Exit(1)
		}
		httpSrv := &http.Server{
			Addr:              *listenAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
		}

		errCh := make(chan error, 1)
		go func() {
			slogger.Info("starting mcp-ssh-server", "transport", "http", "listen", *listenAddr, "endpoint", *endpoint, "hosts", len(cfg.Hosts), "version", version)
			if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
			close(errCh)
		}()

		select {
		case err := <-errCh:
			if err != nil {
				slogger.Error("http server failed", "err", err)
				os.Exit(1)
			}
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := httpSrv.Shutdown(shutdownCtx); err != nil {
				slogger.Error("http shutdown error", "err", err)
			}
		}
	default:
		slogger.Error("unsupported transport", "transport", *transport)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func parseLocalRoots(raw string) []string {
	var out []string
	home, _ := os.UserHomeDir()
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if home != "" {
			if p == "~" {
				p = home
			} else if strings.HasPrefix(p, "~/") {
				p = filepath.Join(home, p[2:])
			}
		}
		out = append(out, filepath.Clean(p))
	}
	return out
}
