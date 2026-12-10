// Package sshpool manages multiplexed SSH connections, ProxyJump tunnels, SFTP operations, and background jobs.
package sshpool

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
	"github.com/ridloabelian/mcp-ssh-server/internal/redact"
)

const (
	keepaliveInterval   = 30 * time.Second
	keepaliveMaxMissed  = 3
	maxProxyJumpDepth   = 6
	minCaptureBufferCap = 64 * 1024
)

// ExecResult contains the bounded, redacted result of a remote command execution.
type ExecResult struct {
	Host          string `json:"host"`
	Command       string `json:"command"`
	ExitCode      int    `json:"exit_code"`
	Stdout        string `json:"stdout"`
	Stderr        string `json:"stderr"`
	Truncated     bool   `json:"truncated"`
	OmittedBytes  int    `json:"omitted_bytes,omitempty"`
	BytesRedacted int    `json:"bytes_redacted,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
}

// ProbeResult reports host connectivity and round-trip latency.
type ProbeResult struct {
	Alias     string `json:"alias"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Reachable bool   `json:"reachable"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

type hostEntry struct {
	sem      chan struct{}
	mu       sync.Mutex
	client   *ssh.Client
	stopKA   chan struct{}
	dialing  bool
	dialDone chan struct{}
}

// Pool caches persistent SSH client connections and bounds per-host concurrency.
type Pool struct {
	cfg     *config.Config
	mu      sync.Mutex
	closed  bool
	entries map[string]*hostEntry
}

// New creates a Pool backed by cfg.
func New(cfg *config.Config) *Pool {
	return &Pool{
		cfg:     cfg,
		entries: make(map[string]*hostEntry),
	}
}

// Close closes all pooled SSH connections and stops keepalive goroutines.
func (p *Pool) Close() error {
	p.mu.Lock()
	p.closed = true
	entries := make([]*hostEntry, 0, len(p.entries))
	for _, e := range p.entries {
		entries = append(entries, e)
	}
	p.entries = make(map[string]*hostEntry)
	p.mu.Unlock()

	var firstErr error
	for _, e := range entries {
		e.mu.Lock()
		if e.stopKA != nil {
			close(e.stopKA)
			e.stopKA = nil
		}
		if e.client != nil {
			if err := e.client.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
			e.client = nil
		}
		e.mu.Unlock()
	}
	return firstErr
}

func (p *Pool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// HostConfig returns the resolved HostConfig for alias.
func (p *Pool) HostConfig(alias string) (*config.HostConfig, error) {
	hc, ok := p.cfg.Hosts[alias]
	if !ok {
		return nil, fmt.Errorf("unknown host %q", alias)
	}
	return hc, nil
}

func (p *Pool) getEntry(alias string, maxSessions int) *hostEntry {
	if maxSessions <= 0 {
		maxSessions = 4
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.entries[alias]; ok {
		return e
	}
	e := &hostEntry{
		sem: make(chan struct{}, maxSessions),
	}
	p.entries[alias] = e
	return e
}

func (p *Pool) acquireSemaphore(ctx context.Context, e *hostEntry) error {
	select {
	case e.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pool) releaseSemaphore(e *hostEntry) {
	<-e.sem
}

// Probe tests SSH connectivity to alias and returns latency information.
func (p *Pool) Probe(ctx context.Context, alias string) ProbeResult {
	hc, err := p.HostConfig(alias)
	if err != nil {
		return ProbeResult{Alias: alias, Reachable: false, Error: err.Error()}
	}
	start := time.Now()
	client, _, err := p.getClient(ctx, alias, false, map[string]bool{})
	if err != nil {
		return ProbeResult{
			Alias:     alias,
			Host:      hc.Host,
			Port:      hc.Port,
			Reachable: false,
			LatencyMS: time.Since(start).Milliseconds(),
			Error:     err.Error(),
		}
	}
	if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		// Retry once with a fresh connection.
		client, _, err = p.getClient(ctx, alias, true, map[string]bool{})
		if err != nil {
			return ProbeResult{
				Alias:     alias,
				Host:      hc.Host,
				Port:      hc.Port,
				Reachable: false,
				LatencyMS: time.Since(start).Milliseconds(),
				Error:     err.Error(),
			}
		}
	}
	return ProbeResult{
		Alias:     alias,
		Host:      hc.Host,
		Port:      hc.Port,
		Reachable: true,
		LatencyMS: time.Since(start).Milliseconds(),
	}
}

// Exec executes command on alias within workdir, respecting timeoutSec and maxOutputBytes.
func (p *Pool) Exec(ctx context.Context, alias, command, workdir string, timeoutSec, maxOutputBytes int) (*ExecResult, error) {
	hc, err := p.HostConfig(alias)
	if err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = hc.CommandTimeoutSec
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = hc.MaxOutputBytes
	}

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	entry := p.getEntry(alias, hc.MaxSessions)
	if err := p.acquireSemaphore(execCtx, entry); err != nil {
		return nil, err
	}
	defer p.releaseSemaphore(entry)

	start := time.Now()
	session, err := p.openSessionWithRetry(execCtx, alias, entry)
	if err != nil {
		return nil, err
	}
	defer session.Close()

	capBytes := maxOutputBytes * 2
	if capBytes < minCaptureBufferCap {
		capBytes = minCaptureBufferCap
	}
	stdoutBuf := &limitedBuffer{max: capBytes}
	stderrBuf := &limitedBuffer{max: capBytes}
	session.Stdout = stdoutBuf
	session.Stderr = stderrBuf

	fullCmd := command
	if workdir != "" {
		fullCmd = "cd " + shellQuote(workdir) + " && " + command
	}

	if err := session.Start(fullCmd); err != nil {
		return nil, fmt.Errorf("start remote command: %w", err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- session.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		_ = session.Signal(ssh.SIGTERM)
		select {
		case waitErr = <-waitDone:
		case <-time.After(250 * time.Millisecond):
			_ = session.Signal(ssh.SIGKILL)
			_ = session.Close()
			select {
			case waitErr = <-waitDone:
			case <-time.After(250 * time.Millisecond):
			}
		}
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("command timed out after %ds", timeoutSec)
		}
		return nil, execCtx.Err()
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitStatus()
		} else {
			return nil, fmt.Errorf("remote execution error: %w", waitErr)
		}
	}

	rawOut := stdoutBuf.String()
	rawErr := stderrBuf.String()

	cleanOut, redOut := redact.Secrets(rawOut)
	cleanErr, redErr := redact.Secrets(rawErr)

	truncOut, outTrunc, outOmitted := redact.TruncateHeadTailUTF8(cleanOut, maxOutputBytes)
	truncErr, errTrunc, errOmitted := redact.TruncateHeadTailUTF8(cleanErr, maxOutputBytes/2)
	outOver, outDrop := stdoutBuf.Stats()
	errOver, errDrop := stderrBuf.Stats()

	return &ExecResult{
		Host:          alias,
		Command:       command,
		ExitCode:      exitCode,
		Stdout:        truncOut,
		Stderr:        truncErr,
		Truncated:     outTrunc || errTrunc || outOver || errOver,
		OmittedBytes:  outOmitted + errOmitted + outDrop + errDrop,
		BytesRedacted: redOut + redErr,
		DurationMS:    time.Since(start).Milliseconds(),
	}, nil
}

func (p *Pool) openSessionWithRetry(ctx context.Context, alias string, entry *hostEntry) (*ssh.Session, error) {
	client, _, err := p.getClient(ctx, alias, false, map[string]bool{})
	if err != nil {
		return nil, err
	}
	sess, err := client.NewSession()
	if err == nil {
		return sess, nil
	}
	// Connection may have gone stale; force reconnect once.
	client, _, recErr := p.getClient(ctx, alias, true, map[string]bool{})
	if recErr != nil {
		return nil, fmt.Errorf("open session failed (%v); reconnect failed: %w", err, recErr)
	}
	sess, err = client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open session after reconnect: %w", err)
	}
	return sess, nil
}

func (p *Pool) getClient(ctx context.Context, alias string, forceReconnect bool, visited map[string]bool) (*ssh.Client, *hostEntry, error) {
	hc, ok := p.cfg.Hosts[alias]
	if !ok {
		return nil, nil, fmt.Errorf("unknown host %q", alias)
	}
	return p.getClientWithConfig(ctx, alias, hc, forceReconnect, visited)
}

func (p *Pool) getClientWithConfig(ctx context.Context, key string, hc *config.HostConfig, forceReconnect bool, visited map[string]bool) (*ssh.Client, *hostEntry, error) {
	if p.isClosed() {
		return nil, nil, fmt.Errorf("ssh pool is closed")
	}
	if visited[key] {
		return nil, nil, fmt.Errorf("proxy_jump cycle detected involving %q", key)
	}
	if len(visited) >= maxProxyJumpDepth {
		return nil, nil, fmt.Errorf("proxy_jump depth exceeded (max %d)", maxProxyJumpDepth)
	}

	entry := p.getEntry(key, hc.MaxSessions)

	for {
		entry.mu.Lock()
		if !forceReconnect && entry.client != nil {
			c := entry.client
			entry.mu.Unlock()
			return c, entry, nil
		}
		if entry.dialing {
			ch := entry.dialDone
			entry.mu.Unlock()
			select {
			case <-ch:
				forceReconnect = false
				continue
			case <-ctx.Done():
				return nil, entry, ctx.Err()
			}
		}

		entry.dialing = true
		entry.dialDone = make(chan struct{})
		if entry.stopKA != nil {
			close(entry.stopKA)
			entry.stopKA = nil
		}
		if entry.client != nil {
			_ = entry.client.Close()
			entry.client = nil
		}
		entry.mu.Unlock()

		nextVisited := make(map[string]bool, len(visited)+1)
		for k, v := range visited {
			nextVisited[k] = v
		}
		nextVisited[key] = true

		client, err := p.dialHost(ctx, hc, nextVisited)

		entry.mu.Lock()
		entry.dialing = false
		if entry.dialDone != nil {
			close(entry.dialDone)
			entry.dialDone = nil
		}
		if err != nil {
			entry.mu.Unlock()
			return nil, entry, err
		}
		if p.isClosed() {
			entry.mu.Unlock()
			_ = client.Close()
			return nil, entry, fmt.Errorf("ssh pool is closed")
		}
		stopKA := make(chan struct{})
		entry.client = client
		entry.stopKA = stopKA
		go keepaliveLoop(entry, client, stopKA)
		entry.mu.Unlock()

		return client, entry, nil
	}
}

func (p *Pool) dialHost(ctx context.Context, hc *config.HostConfig, visited map[string]bool) (*ssh.Client, error) {
	hostKeyCb, err := buildHostKeyCallback(hc)
	if err != nil {
		return nil, err
	}
	authMethods, cleanupAuth, err := buildAuthMethods(hc)
	if err != nil {
		return nil, err
	}
	defer cleanupAuth()

	if len(authMethods) == 0 {
		return nil, fmt.Errorf("no SSH authentication methods available for %q (configure identity_file, ssh-agent, or password)", hc.Alias)
	}

	timeout := time.Duration(hc.ConnectTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	sshCfg := &ssh.ClientConfig{
		User:            hc.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCb,
		Timeout:         timeout,
	}

	addr := net.JoinHostPort(hc.Host, strconv.Itoa(hc.Port))
	if hc.ProxyJump == "" {
		dialer := &net.Dialer{Timeout: timeout}
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("dial %s: %w", addr, err)
		}
		return handshakeSSH(ctx, rawConn, addr, sshCfg)
	}

	jumpClient, err := p.resolveJumpClient(ctx, hc.ProxyJump, hc, false, visited)
	if err != nil {
		return nil, fmt.Errorf("proxy_jump %q: %w", hc.ProxyJump, err)
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tunnelConn, err := jumpClient.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		// Jump connection may have gone stale; force reconnect jump once and retry.
		jumpClient, recErr := p.resolveJumpClient(ctx, hc.ProxyJump, hc, true, visited)
		if recErr != nil {
			return nil, fmt.Errorf("tunnel via %q to %s: %w", hc.ProxyJump, addr, err)
		}
		dialCtx2, cancel2 := context.WithTimeout(ctx, timeout)
		defer cancel2()
		tunnelConn, err = jumpClient.DialContext(dialCtx2, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("tunnel via %q to %s: %w", hc.ProxyJump, addr, err)
		}
	}
	return handshakeSSH(ctx, tunnelConn, addr, sshCfg)
}

func (p *Pool) resolveJumpClient(ctx context.Context, jumpSpec string, child *config.HostConfig, forceReconnect bool, visited map[string]bool) (*ssh.Client, error) {
	parts := strings.Split(jumpSpec, ",")
	hops := make([]string, 0, len(parts))
	for _, part := range parts {
		if t := strings.TrimSpace(part); t != "" {
			hops = append(hops, t)
		}
	}
	if len(hops) == 0 {
		return nil, fmt.Errorf("empty proxy_jump specification")
	}

	if len(hops) == 1 {
		hop := hops[0]
		if _, exists := p.cfg.Hosts[hop]; exists {
			client, _, err := p.getClient(ctx, hop, forceReconnect, visited)
			return client, err
		}
		// Ad-hoc [user@]host[:port] jump specification cached inside Pool so it is reused and closed cleanly.
		jumpCfg := parseJumpSpec(hop, child, p.cfg.Defaults)
		jumpKey := fmt.Sprintf("__jump:%s@%s:%d|id=%s|kh=%s|insec=%t",
			jumpCfg.User, jumpCfg.Host, jumpCfg.Port,
			jumpCfg.IdentityFile, jumpCfg.KnownHostsFile, jumpCfg.InsecureIgnoreHost,
		)
		client, _, err := p.getClientWithConfig(ctx, jumpKey, jumpCfg, forceReconnect, visited)
		return client, err
	}

	prefix := strings.Join(hops[:len(hops)-1], ",")
	lastHop := hops[len(hops)-1]
	var lastCfg *config.HostConfig
	if existing, exists := p.cfg.Hosts[lastHop]; exists {
		cp := *existing
		if cp.ProxyJump == "" {
			cp.ProxyJump = prefix
		} else {
			cp.ProxyJump = prefix + "," + cp.ProxyJump
		}
		lastCfg = &cp
	} else {
		lastCfg = parseJumpSpec(lastHop, child, p.cfg.Defaults)
		lastCfg.ProxyJump = prefix
	}
	jumpKey := fmt.Sprintf("__jump_chain:%s@%s:%d|via=%s|id=%s|kh=%s|insec=%t",
		lastCfg.User, lastCfg.Host, lastCfg.Port, lastCfg.ProxyJump,
		lastCfg.IdentityFile, lastCfg.KnownHostsFile, lastCfg.InsecureIgnoreHost,
	)
	client, _, err := p.getClientWithConfig(ctx, jumpKey, lastCfg, forceReconnect, visited)
	return client, err
}

func parseJumpSpec(spec string, child *config.HostConfig, def config.DefaultsConfig) *config.HostConfig {
	userName := def.User
	hostPort := spec
	if at := strings.IndexByte(spec, '@'); at > 0 {
		userName = spec[:at]
		hostPort = spec[at+1:]
	}
	host := hostPort
	port := 22
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		host = h
		if pVal, convErr := strconv.Atoi(pStr); convErr == nil && pVal > 0 && pVal <= 65535 {
			port = pVal
		}
	}
	return &config.HostConfig{
		Alias:              "jump:" + spec,
		Host:               host,
		Port:               port,
		User:               userName,
		IdentityFile:       child.IdentityFile,
		KnownHostsFile:     child.KnownHostsFile,
		InsecureIgnoreHost: child.InsecureIgnoreHost,
		ConnectTimeoutSec:  child.ConnectTimeoutSec,
	}
}

func handshakeSSH(ctx context.Context, conn net.Conn, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	if cfg.Timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	close(done)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func buildHostKeyCallback(hc *config.HostConfig) (ssh.HostKeyCallback, error) {
	if hc.InsecureIgnoreHost {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	khPath := hc.KnownHostsFile
	if khPath == "" {
		return nil, fmt.Errorf("known_hosts_file is not configured and insecure_ignore_host_key is false")
	}
	cb, err := knownhosts.New(khPath)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts %q: %w (populate known_hosts or set insecure_ignore_host_key: true for dev)", khPath, err)
	}
	return cb, nil
}

func buildAuthMethods(hc *config.HostConfig) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	var cleanups []func()
	cleanup := func() {
		for _, fn := range cleanups {
			fn()
		}
	}

	seenKeys := make(map[string]bool)
	tryLoadKey := func(path string, passphrase string, required bool) error {
		if path == "" || seenKeys[path] {
			return nil
		}
		seenKeys[path] = true
		keyBytes, err := os.ReadFile(path)
		if err != nil {
			if required {
				return fmt.Errorf("read identity_file %q: %w", path, err)
			}
			return nil
		}
		var signer ssh.Signer
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			if required {
				return fmt.Errorf("parse identity_file %q: %w", path, err)
			}
			return nil
		}
		methods = append(methods, ssh.PublicKeys(signer))
		return nil
	}

	if hc.IdentityFile != "" {
		// Require parse success only if no password fallback is configured.
		if err := tryLoadKey(hc.IdentityFile, hc.KeyPassphrase, hc.Password == ""); err != nil {
			cleanup()
			return nil, func() {}, err
		}
	}

	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if conn, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
			cleanups = append(cleanups, func() { _ = conn.Close() })
			ag := agent.NewClient(conn)
			methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			_ = tryLoadKey(filepath.Join(home, ".ssh", name), hc.KeyPassphrase, false)
		}
	}

	if hc.Password != "" {
		methods = append(methods, ssh.Password(hc.Password))
		methods = append(methods, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range questions {
				answers[i] = hc.Password
			}
			return answers, nil
		}))
	}

	return methods, cleanup, nil
}

func keepaliveLoop(entry *hostEntry, client *ssh.Client, stop <-chan struct{}) {
	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	missed := 0
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			errCh := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				errCh <- err
			}()
			select {
			case <-stop:
				return
			case err := <-errCh:
				if err != nil {
					missed++
					if missed >= keepaliveMaxMissed {
						entry.mu.Lock()
						if entry.client == client {
							_ = entry.client.Close()
							entry.client = nil
						}
						entry.mu.Unlock()
						return
					}
				} else {
					missed = 0
				}
			case <-time.After(10 * time.Second):
				missed++
				if missed >= keepaliveMaxMissed {
					entry.mu.Lock()
					if entry.client == client {
						_ = entry.client.Close()
						entry.client = nil
					}
					entry.mu.Unlock()
					return
				}
			}
		}
	}
}

type limitedBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	max      int
	overflow bool
	dropped  int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.max <= 0 {
		return b.buf.Write(p)
	}
	remain := b.max - b.buf.Len()
	if remain > 0 {
		n := len(p)
		if n > remain {
			n = remain
			b.overflow = true
			b.dropped += len(p) - remain
		}
		_, _ = b.buf.Write(p[:n])
	} else {
		b.overflow = true
		b.dropped += len(p)
	}
	// Report full len(p) so io.Copy / ssh session does not treat cap as a write error.
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *limitedBuffer) Stats() (bool, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.overflow, b.dropped
}

// shellQuote single-quotes s safely for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
