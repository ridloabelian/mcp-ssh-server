package config

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYAMLSSHConfigAndTailscale(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TEST_SSH_PASS", "super-secret-pass")

	yamlPath := filepath.Join(dir, "hosts.yaml")
	yamlBody := `
defaults:
  user: default-user
  tier: readonly
hosts:
  prod-web:
    host: 192.0.2.10
    port: 2222
    user: deploy
    tier: ops
    tags: [prod, web]
    password: "${ENV:TEST_SSH_PASS}"
`
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	sshCfgPath := filepath.Join(dir, "ssh_config")
	sshCfgBody := `
Host bastion prod-web
  HostName 192.0.2.50
  User jump
  Port 2202

Host *
  User fallback-user
`
	if err := os.WriteFile(sshCfgPath, []byte(sshCfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	tsRunner := func(_ context.Context) ([]byte, error) {
		return []byte(`{
			"Peer": {
				"node1": {
					"HostName": "mesh-box",
					"DNSName": "mesh-box.tailnet.ts.net.",
					"TailscaleIPs": ["100.64.0.10"],
					"Online": true,
					"OS": "linux"
				},
				"node2": {
					"HostName": "offline-box",
					"DNSName": "offline-box.tailnet.ts.net.",
					"TailscaleIPs": ["100.64.0.11"],
					"Online": false,
					"OS": "linux"
				}
			}
		}`), nil
	}

	cfg, err := Load(LoadOptions{
		ConfigPath:        yamlPath,
		SSHConfigPath:     sshCfgPath,
		LoadSSHConfig:     true,
		DiscoverTailscale: true,
		TailscaleRunner:   tsRunner,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	// YAML entry should not be overwritten by ssh_config.
	prod := cfg.Hosts["prod-web"]
	if prod == nil || prod.Host != "192.0.2.10" || prod.Password != "super-secret-pass" || prod.Tier != TierOps {
		t.Fatalf("unexpected prod-web host: %+v", prod)
	}

	// ssh_config wildcard '*' should be skipped, concrete 'bastion' imported.
	if _, hasWild := cfg.Hosts["*"]; hasWild {
		t.Fatalf("wildcard host '*' must not be imported")
	}
	bastion := cfg.Hosts["bastion"]
	if bastion == nil || bastion.Host != "192.0.2.50" || bastion.Port != 2202 || bastion.User != "jump" {
		t.Fatalf("unexpected bastion host: %+v", bastion)
	}

	// Online Tailscale peer imported, offline skipped.
	mesh := cfg.Hosts["mesh-box"]
	if mesh == nil || mesh.Host != "100.64.0.10" || mesh.Source != "tailscale" {
		t.Fatalf("unexpected mesh-box host: %+v", mesh)
	}
	if _, hasOffline := cfg.Hosts["offline-box"]; hasOffline {
		t.Fatalf("offline tailscale peer must not be imported")
	}

	targets, err := cfg.ResolveTargets(nil, "tailscale")
	if err != nil || len(targets) != 1 || targets[0] != "mesh-box" {
		t.Fatalf("ResolveTargets(tailscale) = %v, %v", targets, err)
	}
}

func TestMissingEnvFailsClosed(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "hosts.yaml")
	if err := os.WriteFile(yamlPath, []byte("hosts:\n  a:\n    host: 192.0.2.1\n    password: \"${ENV:DEFINITELY_MISSING_VAR_XYZ}\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(LoadOptions{ConfigPath: yamlPath}); err == nil {
		t.Fatalf("expected error for unset env placeholder")
	}
}
