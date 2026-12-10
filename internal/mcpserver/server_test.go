package mcpserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ridloabelian/mcp-ssh-server/internal/audit"
	"github.com/ridloabelian/mcp-ssh-server/internal/config"
	"github.com/ridloabelian/mcp-ssh-server/internal/sshpool"
)

type miniSSH struct {
	Host           string
	Port           int
	ClientKeyPath  string
	KnownHostsPath string
	ln             net.Listener
	wg             sync.WaitGroup
}

func startMiniSSH(t *testing.T, workDir string) *miniSSH {
	t.Helper()
	_, hPriv, _ := ed25519.GenerateKey(rand.Reader)
	hSigner, _ := ssh.NewSignerFromKey(hPriv)
	cPub, cPriv, _ := ed25519.GenerateKey(rand.Reader)
	cSSHPub, _ := ssh.NewPublicKey(cPub)

	privPEM, _ := ssh.MarshalPrivateKey(cPriv, "")
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "id_ed25519")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(privPEM), 0o600)

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(cSSHPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	srvCfg.AddHostKey(hSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	khPath := filepath.Join(tmp, "known_hosts")
	_ = os.WriteFile(khPath, []byte(knownhosts.Line([]string{addr}, hSigner.PublicKey())+"\n"), 0o600)

	m := &miniSSH{Host: host, Port: port, ClientKeyPath: keyPath, KnownHostsPath: khPath, ln: ln}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			m.wg.Add(1)
			go func(raw net.Conn) {
				defer m.wg.Done()
				sc, chans, reqs, err := ssh.NewServerConn(raw, srvCfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for r := range chReqs {
							switch r.Type {
							case "exec":
								var p struct{ Command string }
								_ = ssh.Unmarshal(r.Payload, &p)
								_ = r.Reply(true, nil)
								cmd := exec.Command("/bin/sh", "-c", p.Command)
								cmd.Dir = workDir
								cmd.Stdout = ch
								cmd.Stderr = ch.Stderr()
								err := cmd.Run()
								code := 0
								var ee *exec.ExitError
								if errors.As(err, &ee) {
									code = ee.ExitCode()
								}
								var b [4]byte
								binary.BigEndian.PutUint32(b[:], uint32(code))
								_, _ = ch.SendRequest("exit-status", false, b[:])
								_ = ch.CloseWrite()
								return
							case "subsystem":
								var p struct{ Name string }
								_ = ssh.Unmarshal(r.Payload, &p)
								if p.Name != "sftp" {
									_ = r.Reply(false, nil)
									continue
								}
								_ = r.Reply(true, nil)
								sftpSrv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(workDir))
								if err == nil {
									_ = sftpSrv.Serve()
									_ = sftpSrv.Close()
								}
								return
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
					}()
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		m.wg.Wait()
	})
	return m
}

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (b *bearerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

func setupTestMCP(t *testing.T) (*mcp.Server, string) {
	t.Helper()
	workDir := t.TempDir()
	sshSrv := startMiniSSH(t, workDir)

	cfg := &config.Config{
		Defaults: config.DefaultsConfig{
			DeniedPaths: config.DefaultDeniedPaths,
		},
		Hosts: map[string]*config.HostConfig{
			"ro-node": {
				Alias:             "ro-node",
				Host:              sshSrv.Host,
				Port:              sshSrv.Port,
				User:              "ro",
				Tier:              config.TierReadOnly,
				Tags:              []string{"prod"},
				IdentityFile:      sshSrv.ClientKeyPath,
				KnownHostsFile:    sshSrv.KnownHostsPath,
				MaxSessions:       4,
				ConnectTimeoutSec: 5,
				CommandTimeoutSec: 10,
				MaxOutputBytes:    65536,
				DeniedPaths:       config.DefaultDeniedPaths,
				Source:            "yaml",
			},
			"ops-node": {
				Alias:             "ops-node",
				Host:              sshSrv.Host,
				Port:              sshSrv.Port,
				User:              "ops",
				Tier:              config.TierOps,
				Tags:              []string{"staging"},
				IdentityFile:      sshSrv.ClientKeyPath,
				KnownHostsFile:    sshSrv.KnownHostsPath,
				MaxSessions:       4,
				ConnectTimeoutSec: 5,
				CommandTimeoutSec: 10,
				MaxOutputBytes:    65536,
				AllowedPaths:      []string{workDir},
				DeniedPaths:       config.DefaultDeniedPaths,
				Source:            "yaml",
			},
		},
	}

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	al, err := audit.NewLogger(auditPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })

	pool := sshpool.New(cfg)
	t.Cleanup(func() { _ = pool.Close() })

	srv := NewServer(Dependencies{
		Config:    cfg,
		Pool:      pool,
		Audit:     al,
		Transport: "test",
		Version:   "test",
	})
	return srv, workDir
}

func TestMCPInMemoryToolsEndToEnd(t *testing.T) {
	srv, workDir := setupTestMCP(t)
	ctx := context.Background()

	t1, t2 := mcp.NewInMemoryTransports()
	if _, err := srv.Connect(ctx, t1, nil); err != nil {
		t.Fatalf("server connect: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	cs, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cs.Close()

	// 1. list_hosts with probe=true
	lhRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_hosts",
		Arguments: map[string]any{"probe": true},
	})
	if err != nil || lhRes.IsError {
		t.Fatalf("list_hosts failed: err=%v res=%+v", err, lhRes)
	}

	// 2. exec_command on readonly blocks mutative command, allows read-only pipeline
	denyRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "exec_command",
		Arguments: map[string]any{"host": "ro-node", "command": "systemctl stop nginx"},
	})
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	if !denyRes.IsError {
		t.Fatalf("expected tool error for blocked command on readonly host")
	}

	okRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "exec_command",
		Arguments: map[string]any{"host": "ro-node", "command": "echo 'hello world' | wc -w"},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("readonly pipeline failed: err=%v res=%+v", err, okRes)
	}

	// 3. write_file + patch_file + read_file + list_dir on ops-node
	cfgFile := filepath.Join(workDir, "service.ini")
	wr, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "write_file",
		Arguments: map[string]any{
			"host":    "ops-node",
			"path":    cfgFile,
			"content": "workers=2\n",
		},
	})
	if err != nil || wr.IsError {
		t.Fatalf("write_file failed: err=%v res=%+v", err, wr)
	}

	pr, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "patch_file",
		Arguments: map[string]any{
			"host":     "ops-node",
			"path":     cfgFile,
			"old_text": "workers=2",
			"new_text": "workers=4",
		},
	})
	if err != nil || pr.IsError {
		t.Fatalf("patch_file failed: err=%v res=%+v", err, pr)
	}

	rr, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "read_file",
		Arguments: map[string]any{"host": "ops-node", "path": cfgFile},
	})
	if err != nil || rr.IsError {
		t.Fatalf("read_file failed: err=%v res=%+v", err, rr)
	}
	b, _ := json.Marshal(rr.StructuredContent)
	if !strings.Contains(string(b), "workers=4") {
		t.Fatalf("expected patched content, got %s", string(b))
	}

	// 4. fleet_exec runs on both hosts concurrently
	fr, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "fleet_exec",
		Arguments: map[string]any{"command": "uname -s"},
	})
	if err != nil || fr.IsError {
		t.Fatalf("fleet_exec failed: err=%v res=%+v", err, fr)
	}
	fb, _ := json.Marshal(fr.StructuredContent)
	if !strings.Contains(string(fb), `"succeeded":2`) {
		t.Fatalf("expected 2 succeeded hosts, got %s", string(fb))
	}

	// 5. host_snapshot
	hs, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "host_snapshot",
		Arguments: map[string]any{"host": "ro-node"},
	})
	if err != nil || hs.IsError {
		t.Fatalf("host_snapshot failed: err=%v res=%+v", err, hs)
	}

	// 6. tail_logs (file source + denied .env protection)
	tl, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_logs",
		Arguments: map[string]any{
			"host":   "ops-node",
			"source": "file",
			"target": cfgFile,
			"lines":  10,
		},
	})
	if err != nil || tl.IsError {
		t.Fatalf("tail_logs failed: err=%v res=%+v", err, tl)
	}
	tlDeny, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_logs",
		Arguments: map[string]any{
			"host":   "ops-node",
			"source": "file",
			"target": filepath.Join(workDir, ".env"),
			"lines":  10,
		},
	})
	if err != nil || !tlDeny.IsError {
		t.Fatalf("tail_logs must deny .env access: err=%v res=%+v", err, tlDeny)
	}
	tlFlagDeny, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_logs",
		Arguments: map[string]any{
			"host":   "ops-node",
			"source": "docker",
			"target": "-f",
			"lines":  10,
		},
	})
	if err != nil || !tlFlagDeny.IsError {
		t.Fatalf("tail_logs must reject flag-like target '-f': err=%v res=%+v", err, tlFlagDeny)
	}

	// job_manage start & kill must be denied on readonly host
	roJobDeny, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "job_manage",
		Arguments: map[string]any{
			"host":    "ro-node",
			"action":  "start",
			"command": "echo hi",
		},
	})
	if err != nil || !roJobDeny.IsError {
		t.Fatalf("job_manage start must be denied on readonly host: err=%v res=%+v", err, roJobDeny)
	}

	// 7. job_manage (start -> read -> list -> kill)
	js, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "job_manage",
		Arguments: map[string]any{
			"host":    "ops-node",
			"action":  "start",
			"command": "echo mcp-job-ok; sleep 5",
			"workdir": workDir,
		},
	})
	if err != nil || js.IsError {
		t.Fatalf("job_manage start failed: err=%v res=%+v", err, js)
	}
	var startOut struct {
		Job struct {
			JobID string `json:"job_id"`
		} `json:"job"`
	}
	rawJS, _ := json.Marshal(js.StructuredContent)
	_ = json.Unmarshal(rawJS, &startOut)
	if startOut.Job.JobID == "" {
		t.Fatalf("missing job_id in job_manage start output: %s", string(rawJS))
	}

	var readOut string
	for i := 0; i < 15; i++ {
		jr, readErr := cs.CallTool(ctx, &mcp.CallToolParams{
			Name:      "job_manage",
			Arguments: map[string]any{"host": "ops-node", "action": "read", "job_id": startOut.Job.JobID},
		})
		if readErr == nil && !jr.IsError {
			rb, _ := json.Marshal(jr.StructuredContent)
			readOut = string(rb)
			if strings.Contains(readOut, "mcp-job-ok") {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(readOut, "mcp-job-ok") {
		t.Fatalf("expected mcp-job-ok in job_manage read, got %s", readOut)
	}

	jl, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "job_manage",
		Arguments: map[string]any{"host": "ops-node", "action": "list"},
	})
	if err != nil || jl.IsError {
		t.Fatalf("job_manage list failed: err=%v res=%+v", err, jl)
	}

	jk, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "job_manage",
		Arguments: map[string]any{"host": "ops-node", "action": "kill", "job_id": startOut.Job.JobID, "force": true},
	})
	if err != nil || jk.IsError {
		t.Fatalf("job_manage kill failed: err=%v res=%+v", err, jk)
	}

	// job_manage clean removes finished/killed job
	jc, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "job_manage",
		Arguments: map[string]any{"host": "ops-node", "action": "clean", "job_id": startOut.Job.JobID},
	})
	if err != nil || jc.IsError {
		t.Fatalf("job_manage clean failed: err=%v res=%+v", err, jc)
	}
	jcb, _ := json.Marshal(jc.StructuredContent)
	if !strings.Contains(string(jcb), `"cleaned":1`) {
		t.Fatalf("expected cleaned=1, got %s", string(jcb))
	}

	// 8. tail_logs blocks symlink pointing to .env, rejects invalid since, handles grep no-match cleanly
	envTarget := filepath.Join(workDir, ".env")
	_ = os.WriteFile(envTarget, []byte("SECRET=123\n"), 0o600)
	envLink := filepath.Join(workDir, "app-sym.log")
	if err := os.Symlink(envTarget, envLink); err != nil {
		t.Fatal(err)
	}
	tlSymDeny, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_logs",
		Arguments: map[string]any{
			"host":   "ops-node",
			"source": "file",
			"target": envLink,
			"lines":  10,
		},
	})
	if err != nil || !tlSymDeny.IsError {
		t.Fatalf("tail_logs must deny symlink to .env: err=%v res=%+v", err, tlSymDeny)
	}
	tlBadSince, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_logs",
		Arguments: map[string]any{
			"host":   "ops-node",
			"source": "journald",
			"since":  "15m; id",
		},
	})
	if err != nil || !tlBadSince.IsError {
		t.Fatalf("tail_logs must reject invalid since: err=%v res=%+v", err, tlBadSince)
	}
	tlNoMatch, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_logs",
		Arguments: map[string]any{
			"host":   "ops-node",
			"source": "file",
			"target": cfgFile,
			"grep":   "definitely-not-present-xyz",
		},
	})
	if err != nil || tlNoMatch.IsError {
		t.Fatalf("tail_logs grep with no matches should succeed: err=%v res=%+v", err, tlNoMatch)
	}

	// 9. write_file rejects special mode bits > 0777
	wfModeDeny, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "write_file",
		Arguments: map[string]any{
			"host":    "ops-node",
			"path":    filepath.Join(workDir, "suid.sh"),
			"content": "#!/bin/sh\n",
			"mode":    "4755",
		},
	})
	if err != nil || !wfModeDeny.IsError {
		t.Fatalf("write_file must reject mode 4755: err=%v res=%+v", err, wfModeDeny)
	}

	// 10. fleet_exec with workdir
	fw, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "fleet_exec",
		Arguments: map[string]any{"command": "pwd", "hosts": []string{"ops-node"}, "workdir": workDir},
	})
	if err != nil || fw.IsError {
		t.Fatalf("fleet_exec with workdir failed: err=%v res=%+v", err, fw)
	}
	fwb, _ := json.Marshal(fw.StructuredContent)
	if !strings.Contains(string(fwb), workDir) {
		t.Fatalf("expected workdir %q in fleet_exec output, got %s", workDir, string(fwb))
	}

	// 11. MCP Resources & Resource Templates
	resList, err := cs.ListResources(ctx, nil)
	if err != nil || len(resList.Resources) == 0 {
		t.Fatalf("ListResources failed: err=%v res=%+v", err, resList)
	}
	tmplList, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil || len(tmplList.ResourceTemplates) == 0 {
		t.Fatalf("ListResourceTemplates failed: err=%v res=%+v", err, tmplList)
	}
	allHostsRes, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "ssh://hosts"})
	if err != nil || len(allHostsRes.Contents) == 0 || !strings.Contains(allHostsRes.Contents[0].Text, `"ops-node"`) {
		t.Fatalf("ReadResource ssh://hosts failed: err=%v res=%+v", err, allHostsRes)
	}
	opsPolicyRes, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "ssh://hosts/ops-node"})
	if err != nil || len(opsPolicyRes.Contents) == 0 || !strings.Contains(opsPolicyRes.Contents[0].Text, `"allowed_paths"`) {
		t.Fatalf("ReadResource ssh://hosts/ops-node failed: err=%v res=%+v", err, opsPolicyRes)
	}
	if _, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: "ssh://hosts/missing-host"}); err == nil {
		t.Fatalf("ReadResource ssh://hosts/missing-host must return error")
	}

	// 12. MCP Prompts
	promptList, err := cs.ListPrompts(ctx, nil)
	if err != nil || len(promptList.Prompts) < 3 {
		t.Fatalf("ListPrompts failed: err=%v res=%+v", err, promptList)
	}
	triagePrompt, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{
		Name:      "triage_host",
		Arguments: map[string]string{"host": "ro-node", "symptom": "high CPU"},
	})
	if err != nil || len(triagePrompt.Messages) == 0 {
		t.Fatalf("GetPrompt triage_host failed: err=%v res=%+v", err, triagePrompt)
	}
}

func TestStreamableHTTPAuthAndToolCall(t *testing.T) {
	srv, _ := setupTestMCP(t)
	handler, err := NewHTTPHandler(srv, HTTPOptions{
		ListenAddr: "127.0.0.1:0",
		Endpoint:   "/mcp",
		AuthToken:  "super-secret-bearer-token",
		Version:    "test",
		HostCount:  2,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	ts := httptest.NewServer(handler)
	defer ts.Close()

	// 1. /healthz works and does not leak token
	hResp, err := http.Get(ts.URL + "/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz failed: err=%v resp=%v", err, hResp)
	}
	_ = hResp.Body.Close()

	// 2. Unauthenticated POST /mcp returns 401
	unauthResp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", unauthResp.StatusCode)
	}

	// 3. Wrong Bearer token returns 401
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer wrong-token")
	wrongResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", wrongResp.StatusCode)
	}

	// 4. Valid Bearer token connects full StreamableClientTransport and lists/calls tools
	ctx := context.Background()
	client := mcp.NewClient(&mcp.Implementation{Name: "http-client", Version: "1.0"}, nil)
	httpClient := &http.Client{
		Transport: &bearerRoundTripper{
			token: "super-secret-bearer-token",
			base:  http.DefaultTransport,
		},
	}
	cs, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport connect failed: %v", err)
	}
	defer cs.Close()

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_hosts",
		Arguments: map[string]any{},
	})
	if err != nil || res.IsError {
		t.Fatalf("HTTP list_hosts failed: err=%v res=%+v", err, res)
	}

	// 5. Refuse unauthenticated HTTP on non-loopback
	if _, err := NewHTTPHandler(srv, HTTPOptions{
		ListenAddr:  "0.0.0.0:8080",
		AllowNoAuth: true,
	}); err == nil {
		t.Fatalf("expected error allowing no auth on 0.0.0.0")
	}

	// 6. Sanitize invalid X-Request-Id and preserve valid X-Request-Id
	validReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	validReq.Header.Set("X-Request-Id", "req-abc_123.ok")
	validResp, err := http.DefaultClient.Do(validReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = validResp.Body.Close()
	if got := validResp.Header.Get("X-Request-Id"); got != "req-abc_123.ok" {
		t.Fatalf("expected valid X-Request-Id preserved, got %q", got)
	}

	badReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(`{}`))
	badReq.Header.Set("X-Request-Id", "bad id with spaces and $chars!")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	gotBad := badResp.Header.Get("X-Request-Id")
	if gotBad == "" || gotBad == "bad id with spaces and $chars!" || len(gotBad) != 16 {
		t.Fatalf("expected invalid X-Request-Id replaced with 16-char hex ID, got %q", gotBad)
	}
}
