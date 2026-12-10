package sshpool

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
)

func TestPoolStrictKnownHostsAndMITMRejection(t *testing.T) {
	workDir := t.TempDir()
	srv := startTestSSHServer(t, workDir)

	cfg := &config.Config{
		Defaults: config.DefaultsConfig{
			User:               "tester",
			ConnectTimeoutSec:  5,
			CommandTimeoutSec:  10,
			MaxOutputBytes:     65536,
			MaxSessionsPerHost: 2,
			DeniedPaths:        config.DefaultDeniedPaths,
		},
		Hosts: map[string]*config.HostConfig{
			"good": {
				Alias:             "good",
				Host:              srv.Host,
				Port:              srv.Port,
				User:              "tester",
				Tier:              config.TierOps,
				IdentityFile:      srv.ClientKeyPath,
				KnownHostsFile:    srv.KnownHostsPath,
				MaxSessions:       2,
				ConnectTimeoutSec: 5,
				CommandTimeoutSec: 10,
				MaxOutputBytes:    65536,
				DeniedPaths:       config.DefaultDeniedPaths,
			},
		},
	}

	pool := New(cfg)
	defer pool.Close()

	// 1. Valid known_hosts succeeds and pools connection across multiple exec calls.
	for i := 0; i < 3; i++ {
		res, err := pool.Exec(context.Background(), "good", "echo ok", "", 5, 4096)
		if err != nil {
			t.Fatalf("exec %d failed: %v", i, err)
		}
		if strings.TrimSpace(res.Stdout) != "ok" {
			t.Fatalf("unexpected stdout: %q", res.Stdout)
		}
	}
	if srv.ConnCount.Load() != 1 {
		t.Fatalf("expected 1 pooled SSH connection, got %d", srv.ConnCount.Load())
	}

	// 2. Mismatched host key in known_hosts must reject (MITM protection).
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	rogueSigner, _ := ssh.NewSignerFromKey(roguePriv)
	badKH := filepath.Join(t.TempDir(), "bad_known_hosts")
	_ = os.WriteFile(badKH, []byte(knownhosts.Line([]string{srv.Addr}, rogueSigner.PublicKey())+"\n"), 0o600)

	cfg.Hosts["mitm"] = &config.HostConfig{
		Alias:             "mitm",
		Host:              srv.Host,
		Port:              srv.Port,
		User:              "tester",
		Tier:              config.TierReadOnly,
		IdentityFile:      srv.ClientKeyPath,
		KnownHostsFile:    badKH,
		MaxSessions:       1,
		ConnectTimeoutSec: 5,
		CommandTimeoutSec: 5,
		MaxOutputBytes:    4096,
	}
	if _, err := pool.Exec(context.Background(), "mitm", "echo nope", "", 5, 4096); err == nil {
		t.Fatalf("expected MITM host key mismatch error, got nil")
	}
}

func TestPoolProxyJumpAndTimeoutAndRedaction(t *testing.T) {
	bastion := startTestSSHServer(t, t.TempDir())
	target := startTestSSHServer(t, t.TempDir())

	cfg := &config.Config{
		Defaults: config.DefaultsConfig{
			User:               "tester",
			ConnectTimeoutSec:  5,
			CommandTimeoutSec:  10,
			MaxOutputBytes:     65536,
			MaxSessionsPerHost: 2,
		},
		Hosts: map[string]*config.HostConfig{
			"bastion": {
				Alias:             "bastion",
				Host:              bastion.Host,
				Port:              bastion.Port,
				User:              "jump",
				Tier:              config.TierReadOnly,
				IdentityFile:      bastion.ClientKeyPath,
				KnownHostsFile:    bastion.KnownHostsPath,
				MaxSessions:       2,
				ConnectTimeoutSec: 5,
				CommandTimeoutSec: 10,
				MaxOutputBytes:    65536,
			},
			"target": {
				Alias:             "target",
				Host:              target.Host,
				Port:              target.Port,
				User:              "deploy",
				Tier:              config.TierOps,
				ProxyJump:         "bastion",
				IdentityFile:      target.ClientKeyPath,
				KnownHostsFile:    target.KnownHostsPath,
				MaxSessions:       2,
				ConnectTimeoutSec: 5,
				CommandTimeoutSec: 10,
				MaxOutputBytes:    65536,
			},
		},
	}

	pool := New(cfg)
	defer pool.Close()

	// Verify 2-hop ProxyJump execution + secret redaction.
	res, err := pool.Exec(context.Background(), "target", "echo TOKEN=sk-proj-abcdefghijklmnopqrstuvwxyz123456", "", 5, 4096)
	if err != nil {
		t.Fatalf("proxy_jump exec failed: %v", err)
	}
	if strings.Contains(res.Stdout, "abcdefghijklmnopqrstuvwxyz123456") || res.BytesRedacted == 0 {
		t.Fatalf("expected secret redaction in stdout, got %+v", res)
	}
	if target.ConnCount.Load() != 1 || bastion.ConnCount.Load() != 1 {
		t.Fatalf("expected 1 conn each on bastion & target, got bastion=%d target=%d", bastion.ConnCount.Load(), target.ConnCount.Load())
	}

	// Verify parallel semaphore works without race under load.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := pool.Exec(context.Background(), "target", "echo hi", "", 5, 4096)
			if e != nil || strings.TrimSpace(r.Stdout) != "hi" {
				t.Errorf("parallel exec failed: %v / %+v", e, r)
			}
		}()
	}
	wg.Wait()

	// Verify timeout cancels long-running remote command.
	start := time.Now()
	_, err = pool.Exec(context.Background(), "target", "sleep 10", "", 1, 4096)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("timeout took too long to cancel: %v", elapsed)
	}

	// Verify ad-hoc ProxyJump (not in cfg.Hosts) pools its jump connection and closes cleanly.
	bastion.AllowKey(target.ClientPub)
	bKH, _ := os.ReadFile(bastion.KnownHostsPath)
	tKH, _ := os.ReadFile(target.KnownHostsPath)
	combinedKH := filepath.Join(t.TempDir(), "known_hosts")
	_ = os.WriteFile(combinedKH, append(bKH, tKH...), 0o600)

	cfg.Hosts["adhoc-target"] = &config.HostConfig{
		Alias:             "adhoc-target",
		Host:              target.Host,
		Port:              target.Port,
		User:              "deploy",
		Tier:              config.TierReadOnly,
		ProxyJump:         "jump@" + bastion.Addr,
		IdentityFile:      target.ClientKeyPath,
		KnownHostsFile:    combinedKH,
		MaxSessions:       2,
		ConnectTimeoutSec: 5,
		CommandTimeoutSec: 10,
		MaxOutputBytes:    65536,
	}
	beforeBastionConns := bastion.ConnCount.Load()
	for i := 0; i < 2; i++ {
		r, err := pool.Exec(context.Background(), "adhoc-target", "echo jump-ok", "", 5, 4096)
		if err != nil || strings.TrimSpace(r.Stdout) != "jump-ok" {
			t.Fatalf("adhoc proxy_jump exec %d failed: %v %+v", i, err, r)
		}
	}
	if bastion.ConnCount.Load() != beforeBastionConns+1 {
		t.Fatalf("expected 1 pooled ad-hoc bastion connection, got delta=%d", bastion.ConnCount.Load()-beforeBastionConns)
	}

	// Verify 3-hop comma-separated ProxyJump (bastion -> bastion2 -> target).
	bastion2 := startTestSSHServer(t, t.TempDir())
	cfg.Hosts["bastion2"] = &config.HostConfig{
		Alias:             "bastion2",
		Host:              bastion2.Host,
		Port:              bastion2.Port,
		User:              "jump2",
		Tier:              config.TierReadOnly,
		IdentityFile:      bastion2.ClientKeyPath,
		KnownHostsFile:    bastion2.KnownHostsPath,
		MaxSessions:       2,
		ConnectTimeoutSec: 5,
		CommandTimeoutSec: 10,
		MaxOutputBytes:    65536,
	}
	cfg.Hosts["target-3hop"] = &config.HostConfig{
		Alias:             "target-3hop",
		Host:              target.Host,
		Port:              target.Port,
		User:              "deploy",
		Tier:              config.TierReadOnly,
		ProxyJump:         "bastion,bastion2",
		IdentityFile:      target.ClientKeyPath,
		KnownHostsFile:    target.KnownHostsPath,
		MaxSessions:       2,
		ConnectTimeoutSec: 5,
		CommandTimeoutSec: 10,
		MaxOutputBytes:    65536,
	}
	beforeTargetConns := target.ConnCount.Load()
	beforeB2Conns := bastion2.ConnCount.Load()
	res3, err := pool.Exec(context.Background(), "target-3hop", "echo three-hop-ok", "", 5, 4096)
	if err != nil || strings.TrimSpace(res3.Stdout) != "three-hop-ok" {
		t.Fatalf("3-hop proxy_jump failed: %v %+v", err, res3)
	}
	if bastion2.ConnCount.Load() != beforeB2Conns+1 || target.ConnCount.Load() != beforeTargetConns+1 {
		t.Fatalf("expected +1 conn on bastion2 and target, got b2=%d target=%d",
			bastion2.ConnCount.Load()-beforeB2Conns, target.ConnCount.Load()-beforeTargetConns)
	}
}

func TestPoolSFTPAndJobs(t *testing.T) {
	remoteDir := t.TempDir()
	srv := startTestSSHServer(t, remoteDir)

	cfg := &config.Config{
		Defaults: config.DefaultsConfig{
			DeniedPaths: config.DefaultDeniedPaths,
		},
		Hosts: map[string]*config.HostConfig{
			"node": {
				Alias:             "node",
				Host:              srv.Host,
				Port:              srv.Port,
				User:              "deploy",
				Tier:              config.TierOps,
				IdentityFile:      srv.ClientKeyPath,
				KnownHostsFile:    srv.KnownHostsPath,
				MaxSessions:       4,
				ConnectTimeoutSec: 5,
				CommandTimeoutSec: 10,
				MaxOutputBytes:    65536,
				AllowedPaths:      []string{remoteDir},
				DeniedPaths:       config.DefaultDeniedPaths,
			},
		},
	}

	pool := New(cfg)
	defer pool.Close()
	ctx := context.Background()

	targetFile := filepath.Join(remoteDir, "app.conf")

	// Dry-run write should NOT create file.
	dryWrite, err := pool.WriteFileAtomic(ctx, "node", targetFile, "port=8080\nmode=dev\n", 0o640, true)
	if err != nil || !dryWrite.DryRun {
		t.Fatalf("dry write failed: %v %+v", err, dryWrite)
	}
	if _, statErr := os.Stat(targetFile); statErr == nil {
		t.Fatalf("dry-run write must not create file")
	}

	// Real atomic write.
	wRes, err := pool.WriteFileAtomic(ctx, "node", targetFile, "port=8080\nmode=dev\n", 0o640, false)
	if err != nil || wRes.Existed {
		t.Fatalf("real write failed: %v %+v", err, wRes)
	}

	// Read line range + verify SHA256.
	rRes, err := pool.ReadFile(ctx, "node", targetFile, 0, 4096, 1, 2)
	if err != nil || rRes.SHA256 != wRes.SHA256 || !strings.Contains(rRes.Content, "port=8080") {
		t.Fatalf("read failed: %v %+v", err, rRes)
	}

	// Patch with wrong SHA256 must fail.
	if _, err := pool.PatchFile(ctx, "node", targetFile, "mode=dev", "mode=prod", false, "0000deadbeef", false); err == nil {
		t.Fatalf("expected sha256 mismatch failure")
	}

	// Patch with matching SHA256 succeeds.
	pRes, err := pool.PatchFile(ctx, "node", targetFile, "mode=dev", "mode=prod", false, wRes.SHA256, false)
	if err != nil || pRes.Replacements != 1 || !strings.Contains(pRes.Diff, "+mode=prod") {
		t.Fatalf("patch failed: %v %+v", err, pRes)
	}

	// Denied .env file blocked even on ops tier.
	envFile := filepath.Join(remoteDir, ".env")
	_ = os.WriteFile(envFile, []byte("SECRET=123\n"), 0o600)
	if _, err := pool.ReadFile(ctx, "node", envFile, 0, 1024, 0, 0); err == nil {
		t.Fatalf("expected denied path error for .env")
	}

	// Symlink traversal into outside directory or denied file must be blocked.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "outside.txt")
	_ = os.WriteFile(outsideFile, []byte("secret-outside\n"), 0o600)
	fileLink := filepath.Join(remoteDir, "leak_link")
	if err := os.Symlink(outsideFile, fileLink); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.WriteFileAtomic(ctx, "node", fileLink, "pwn", 0o644, false); err == nil {
		t.Fatalf("write through file symlink outside allowed_paths must fail")
	}
	dirLink := filepath.Join(remoteDir, "dirlink")
	if err := os.Symlink(outsideDir, dirLink); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.WriteFileAtomic(ctx, "node", filepath.Join(dirLink, "new.txt"), "pwn", 0o644, false); err == nil {
		t.Fatalf("write through directory symlink outside allowed_paths must fail")
	}
	secretLink := filepath.Join(remoteDir, "env_link")
	_ = os.Symlink(envFile, secretLink)
	if _, err := pool.ReadFile(ctx, "node", secretLink, 0, 1024, 0, 0); err == nil {
		t.Fatalf("read through symlink to .env must fail")
	}

	// Readonly tier must reject StartJob and KillJob.
	cfg.Hosts["ro-node"] = &config.HostConfig{
		Alias:             "ro-node",
		Host:              srv.Host,
		Port:              srv.Port,
		User:              "ro",
		Tier:              config.TierReadOnly,
		IdentityFile:      srv.ClientKeyPath,
		KnownHostsFile:    srv.KnownHostsPath,
		MaxSessions:       2,
		ConnectTimeoutSec: 5,
		CommandTimeoutSec: 10,
		MaxOutputBytes:    65536,
		DeniedPaths:       config.DefaultDeniedPaths,
	}
	if _, err := pool.StartJob(ctx, "ro-node", "echo hi", ""); err == nil {
		t.Fatalf("StartJob on readonly host must fail")
	}
	if _, err := pool.KillJob(ctx, "ro-node", "job-1234", false); err == nil {
		t.Fatalf("KillJob on readonly host must fail")
	}

	// Upload & download round-trip with SHA-256 verification.
	localSrc := filepath.Join(t.TempDir(), "bundle.txt")
	_ = os.WriteFile(localSrc, []byte("hello-transfer-sha256"), 0o644)
	remoteUpload := filepath.Join(remoteDir, "uploaded.txt")
	upRes, err := pool.TransferFile(ctx, "node", "upload", localSrc, remoteUpload)
	if err != nil || upRes.BytesTransferred != 21 {
		t.Fatalf("upload failed: %v %+v", err, upRes)
	}
	localDst := filepath.Join(t.TempDir(), "downloaded.txt")
	downRes, err := pool.TransferFile(ctx, "node", "download", localDst, remoteUpload)
	if err != nil || downRes.SHA256 != upRes.SHA256 {
		t.Fatalf("download failed or sha mismatch: %v %+v", err, downRes)
	}

	// Background job lifecycle: start -> read -> kill.
	job, err := pool.StartJob(ctx, "node", "echo job-line-1; sleep 5", remoteDir)
	if err != nil || job.JobID == "" {
		t.Fatalf("StartJob failed: %v %+v", err, job)
	}

	var readJob *JobStatus
	for i := 0; i < 15; i++ {
		readJob, err = pool.ReadJob(ctx, "node", job.JobID, 0, 4096)
		if err == nil && strings.Contains(readJob.Output, "job-line-1") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil || readJob == nil || !strings.Contains(readJob.Output, "job-line-1") {
		t.Fatalf("ReadJob did not capture job output: err=%v job=%+v", err, readJob)
	}

	jobs, err := pool.ListJobs(ctx, "node")
	if err != nil || len(jobs) == 0 {
		t.Fatalf("ListJobs failed: err=%v jobs=%+v", err, jobs)
	}

	killed, err := pool.KillJob(ctx, "node", job.JobID, true)
	if err != nil {
		t.Fatalf("KillJob failed: %v", err)
	}
	if killed.JobID != job.JobID {
		t.Fatalf("unexpected kill response: %+v", killed)
	}

	// PatchFile diff must redact secrets in surrounding context lines.
	secretCfg := filepath.Join(remoteDir, "app-secrets.conf")
	secretBody := "API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\nworkers=2\n"
	if _, err := pool.WriteFileAtomic(ctx, "node", secretCfg, secretBody, 0o600, false); err != nil {
		t.Fatalf("write secretCfg: %v", err)
	}
	patchRes, err := pool.PatchFile(ctx, "node", secretCfg, "workers=2", "workers=4", false, "", true)
	if err != nil {
		t.Fatalf("patch secretCfg dry-run: %v", err)
	}
	if strings.Contains(patchRes.Diff, "abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("secret leaked in PatchFile diff: %s", patchRes.Diff)
	}

	// TransferFile rejects local symlink pointing to .env and enforces AllowedLocalPaths.
	localDir := t.TempDir()
	localEnv := filepath.Join(localDir, ".env")
	_ = os.WriteFile(localEnv, []byte("SECRET=topsecret\n"), 0o600)
	localEnvLink := filepath.Join(localDir, "upload-link.txt")
	if err := os.Symlink(localEnv, localEnvLink); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.TransferFile(ctx, "node", "upload", localEnvLink, filepath.Join(remoteDir, "should-fail.txt")); err == nil {
		t.Fatalf("TransferFile upload through local symlink to .env must fail")
	}

	allowedLocalDir := t.TempDir()
	outsideLocalFile := filepath.Join(localDir, "outside.txt")
	_ = os.WriteFile(outsideLocalFile, []byte("outside-data"), 0o644)
	cfg.Defaults.AllowedLocalPaths = []string{allowedLocalDir}
	if _, err := pool.TransferFile(ctx, "node", "upload", outsideLocalFile, filepath.Join(remoteDir, "blocked.txt")); err == nil {
		t.Fatalf("TransferFile upload outside AllowedLocalPaths must fail")
	}
	insideLocalFile := filepath.Join(allowedLocalDir, "inside.txt")
	_ = os.WriteFile(insideLocalFile, []byte("inside-data"), 0o644)
	if _, err := pool.TransferFile(ctx, "node", "upload", insideLocalFile, filepath.Join(remoteDir, "allowed.txt")); err != nil {
		t.Fatalf("TransferFile upload inside AllowedLocalPaths failed: %v", err)
	}
	cfg.Defaults.AllowedLocalPaths = nil

	// CleanJobs refuses running job, redacts Command preview, and cleans finished job.
	secretJob, err := pool.StartJob(ctx, "node", "TOKEN=sk-proj-abcdefghijklmnopqrstuvwxyz123456 sleep 5", remoteDir)
	if err != nil {
		t.Fatalf("StartJob secretJob: %v", err)
	}
	if strings.Contains(secretJob.Command, "abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("secret leaked in StartJob.Command: %s", secretJob.Command)
	}
	if _, err := pool.CleanJobs(ctx, "node", secretJob.JobID); err == nil {
		t.Fatalf("CleanJobs must refuse to clean running job")
	}
	if _, err := pool.KillJob(ctx, "node", secretJob.JobID, true); err != nil {
		t.Fatalf("KillJob secretJob: %v", err)
	}
	readKilled, err := pool.ReadJob(ctx, "node", secretJob.JobID, 0, 1024)
	if err != nil {
		t.Fatalf("ReadJob secretJob: %v", err)
	}
	if strings.Contains(readKilled.Command, "abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("secret leaked in ReadJob.Command: %s", readKilled.Command)
	}
	cleanedCount, err := pool.CleanJobs(ctx, "node", secretJob.JobID)
	if err != nil || cleanedCount != 1 {
		t.Fatalf("CleanJobs finished secretJob failed: count=%d err=%v", cleanedCount, err)
	}
	if _, err := pool.CleanJobs(ctx, "node", job.JobID); err != nil {
		t.Fatalf("CleanJobs killed job failed: %v", err)
	}
}
