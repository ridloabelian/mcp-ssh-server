// Package config loads host inventories from YAML, ~/.ssh/config, and Tailscale.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kevinburke/ssh_config"
	"gopkg.in/yaml.v3"
)

// Tier controls what commands and filesystem actions are allowed on a host.
type Tier string

const (
	TierReadOnly Tier = "readonly"
	TierOps      Tier = "ops"
	TierDev      Tier = "dev"
)

// Valid reports whether t is a recognized risk tier.
func (t Tier) Valid() bool {
	return t == TierReadOnly || t == TierOps || t == TierDev
}

// DefaultDeniedPaths blocks reading or mutating common credential files by default.
var DefaultDeniedPaths = []string{
	"**/.env",
	"**/.env.*",
	"**/*.pem",
	"**/*.key",
	"**/id_rsa*",
	"**/id_ed25519*",
	"/etc/shadow",
	"/etc/gshadow",
}

// DefaultsConfig holds default host settings applied when per-host values are omitted.
type DefaultsConfig struct {
	User               string   `yaml:"user"`
	Port               int      `yaml:"port"`
	IdentityFile       string   `yaml:"identity_file"`
	KnownHostsFile     string   `yaml:"known_hosts_file"`
	Tier               Tier     `yaml:"tier"`
	ConnectTimeoutSec  int      `yaml:"connect_timeout_sec"`
	CommandTimeoutSec  int      `yaml:"command_timeout_sec"`
	MaxOutputBytes     int      `yaml:"max_output_bytes"`
	MaxSessionsPerHost int      `yaml:"max_sessions_per_host"`
	DeniedPaths        []string `yaml:"denied_paths"`
	AllowedLocalPaths  []string `yaml:"allowed_local_paths"`
	InsecureIgnoreHost bool     `yaml:"insecure_ignore_host_key"`
}

type rawHostConfig struct {
	Host               string   `yaml:"host"`
	Port               int      `yaml:"port"`
	User               string   `yaml:"user"`
	Tier               Tier     `yaml:"tier"`
	Tags               []string `yaml:"tags"`
	Description        string   `yaml:"description"`
	IdentityFile       string   `yaml:"identity_file"`
	KeyPassphrase      string   `yaml:"key_passphrase"`
	Password           string   `yaml:"password"`
	ProxyJump          string   `yaml:"proxy_jump"`
	KnownHostsFile     string   `yaml:"known_hosts_file"`
	InsecureIgnoreHost *bool    `yaml:"insecure_ignore_host_key"`
	AllowedPaths       []string `yaml:"allowed_paths"`
	DeniedPaths        []string `yaml:"denied_paths"`
	MaxSessions        int      `yaml:"max_sessions"`
	ConnectTimeoutSec  int      `yaml:"connect_timeout_sec"`
	CommandTimeoutSec  int      `yaml:"command_timeout_sec"`
	MaxOutputBytes     int      `yaml:"max_output_bytes"`
}

type rawConfig struct {
	Defaults DefaultsConfig            `yaml:"defaults"`
	Hosts    map[string]*rawHostConfig `yaml:"hosts"`
}

// HostConfig defines connection and security policy settings for a single SSH target.
type HostConfig struct {
	Alias              string   `yaml:"-" json:"alias"`
	Host               string   `yaml:"host" json:"host"`
	Port               int      `yaml:"port" json:"port"`
	User               string   `yaml:"user" json:"user"`
	Tier               Tier     `yaml:"tier" json:"tier"`
	Tags               []string `yaml:"tags" json:"tags"`
	Description        string   `yaml:"description" json:"description,omitempty"`
	IdentityFile       string   `yaml:"identity_file" json:"-"`
	KeyPassphrase      string   `yaml:"key_passphrase" json:"-"`
	Password           string   `yaml:"password" json:"-"`
	ProxyJump          string   `yaml:"proxy_jump" json:"proxy_jump,omitempty"`
	KnownHostsFile     string   `yaml:"known_hosts_file" json:"-"`
	InsecureIgnoreHost bool     `yaml:"insecure_ignore_host_key" json:"insecure_ignore_host_key"`
	AllowedPaths       []string `yaml:"allowed_paths" json:"allowed_paths,omitempty"`
	DeniedPaths        []string `yaml:"denied_paths" json:"denied_paths,omitempty"`
	MaxSessions        int      `yaml:"max_sessions" json:"max_sessions"`
	ConnectTimeoutSec  int      `yaml:"connect_timeout_sec" json:"-"`
	CommandTimeoutSec  int      `yaml:"command_timeout_sec" json:"-"`
	MaxOutputBytes     int      `yaml:"max_output_bytes" json:"-"`
	Source             string   `yaml:"-" json:"source"`
}

// Config is the resolved fleet inventory and defaults.
type Config struct {
	Defaults DefaultsConfig         `yaml:"defaults"`
	Hosts    map[string]*HostConfig `yaml:"hosts"`
}

// LoadOptions controls how Config is constructed from disk and discovery sources.
type LoadOptions struct {
	ConfigPath        string
	SSHConfigPath     string
	LoadSSHConfig     bool
	DiscoverTailscale bool
	TailscaleRunner   func(ctx context.Context) ([]byte, error)
}

var envPlaceholderRe = regexp.MustCompile(`\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}`)

// Load constructs a Config from YAML, ~/.ssh/config, and optional Tailscale discovery.
func Load(opts LoadOptions) (*Config, error) {
	cfg := &Config{
		Defaults: defaultSettings(),
		Hosts:    make(map[string]*HostConfig),
	}

	if opts.ConfigPath != "" {
		raw, err := os.ReadFile(opts.ConfigPath)
		if err != nil {
			return nil, fmt.Errorf("read config %s: %w", opts.ConfigPath, err)
		}
		rc := rawConfig{Defaults: cfg.Defaults}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&rc); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("parse YAML config %s: %w", opts.ConfigPath, err)
		}
		cfg.Defaults = rc.Defaults
		for alias, rhc := range rc.Hosts {
			if rhc == nil {
				return nil, fmt.Errorf("host %q has empty config", alias)
			}
			hc := &HostConfig{
				Alias:             alias,
				Host:              rhc.Host,
				Port:              rhc.Port,
				User:              rhc.User,
				Tier:              rhc.Tier,
				Tags:              rhc.Tags,
				Description:       rhc.Description,
				IdentityFile:      rhc.IdentityFile,
				KeyPassphrase:     rhc.KeyPassphrase,
				Password:          rhc.Password,
				ProxyJump:         rhc.ProxyJump,
				KnownHostsFile:    rhc.KnownHostsFile,
				AllowedPaths:      rhc.AllowedPaths,
				DeniedPaths:       rhc.DeniedPaths,
				MaxSessions:       rhc.MaxSessions,
				ConnectTimeoutSec: rhc.ConnectTimeoutSec,
				CommandTimeoutSec: rhc.CommandTimeoutSec,
				MaxOutputBytes:    rhc.MaxOutputBytes,
				Source:            "yaml",
			}
			if hc.Host == "" {
				hc.Host = alias
			}
			if rhc.InsecureIgnoreHost != nil {
				hc.InsecureIgnoreHost = *rhc.InsecureIgnoreHost
			}
			cfg.Hosts[alias] = hc
		}
		if err := normalizeDefaults(&cfg.Defaults); err != nil {
			return nil, err
		}
		for alias, hc := range cfg.Hosts {
			var explicitInsecure *bool
			if rhc := rc.Hosts[alias]; rhc != nil {
				explicitInsecure = rhc.InsecureIgnoreHost
			}
			if err := normalizeHost(hc, cfg.Defaults, explicitInsecure); err != nil {
				return nil, fmt.Errorf("host %q: %w", alias, err)
			}
		}
	} else if err := normalizeDefaults(&cfg.Defaults); err != nil {
		return nil, err
	}

	if opts.LoadSSHConfig {
		sshCfgPath := opts.SSHConfigPath
		if sshCfgPath == "" {
			sshCfgPath = expandHome("~/.ssh/config")
		}
		if err := mergeSSHConfig(cfg, sshCfgPath); err != nil {
			return nil, err
		}
	}

	if opts.DiscoverTailscale {
		runner := opts.TailscaleRunner
		if runner == nil {
			runner = defaultTailscaleRunner
		}
		if err := mergeTailscalePeers(cfg, runner); err != nil {
			return nil, err
		}
	}

	return cfg, nil
}

func defaultSettings() DefaultsConfig {
	return DefaultsConfig{
		User:               currentUser(),
		Port:               22,
		KnownHostsFile:     expandHome("~/.ssh/known_hosts"),
		Tier:               TierReadOnly,
		ConnectTimeoutSec:  15,
		CommandTimeoutSec:  30,
		MaxOutputBytes:     262144,
		MaxSessionsPerHost: 4,
		DeniedPaths:        append([]string(nil), DefaultDeniedPaths...),
	}
}

func normalizeDefaults(d *DefaultsConfig) error {
	if d.User == "" {
		d.User = currentUser()
	}
	if d.Port == 0 {
		d.Port = 22
	}
	if d.Port < 1 || d.Port > 65535 {
		return fmt.Errorf("defaults.port %d out of range", d.Port)
	}
	if d.KnownHostsFile == "" {
		d.KnownHostsFile = "~/.ssh/known_hosts"
	}
	d.KnownHostsFile = expandHome(expandEnvValue(d.KnownHostsFile))
	if d.IdentityFile != "" {
		d.IdentityFile = expandHome(expandEnvValue(d.IdentityFile))
	}
	if d.Tier == "" {
		d.Tier = TierReadOnly
	}
	if !d.Tier.Valid() {
		return fmt.Errorf("invalid defaults.tier %q (must be readonly, ops, or dev)", d.Tier)
	}
	if d.ConnectTimeoutSec <= 0 {
		d.ConnectTimeoutSec = 15
	}
	if d.CommandTimeoutSec <= 0 {
		d.CommandTimeoutSec = 30
	}
	if d.MaxOutputBytes <= 0 {
		d.MaxOutputBytes = 262144
	}
	if d.MaxSessionsPerHost <= 0 {
		d.MaxSessionsPerHost = 4
	}
	if d.DeniedPaths == nil {
		d.DeniedPaths = append([]string(nil), DefaultDeniedPaths...)
	}
	if len(d.AllowedLocalPaths) > 0 {
		cleaned := make([]string, 0, len(d.AllowedLocalPaths))
		for _, p := range d.AllowedLocalPaths {
			trimmed := strings.TrimSpace(p)
			if trimmed == "" {
				continue
			}
			cleaned = append(cleaned, filepath.Clean(expandHome(expandEnvValue(trimmed))))
		}
		d.AllowedLocalPaths = cleaned
	}
	return nil
}

func normalizeHost(hc *HostConfig, def DefaultsConfig, explicitInsecure *bool) error {
	var err error
	hc.Password, err = resolveEnvStrict(hc.Password)
	if err != nil {
		return err
	}
	hc.KeyPassphrase, err = resolveEnvStrict(hc.KeyPassphrase)
	if err != nil {
		return err
	}
	hc.IdentityFile, err = resolveEnvStrict(hc.IdentityFile)
	if err != nil {
		return err
	}

	if hc.User == "" {
		hc.User = def.User
	}
	if hc.Port == 0 {
		hc.Port = def.Port
	}
	if hc.Port < 1 || hc.Port > 65535 {
		return fmt.Errorf("port %d out of range", hc.Port)
	}
	if hc.IdentityFile == "" {
		hc.IdentityFile = def.IdentityFile
	} else {
		hc.IdentityFile = expandHome(hc.IdentityFile)
	}
	if hc.KnownHostsFile == "" {
		hc.KnownHostsFile = def.KnownHostsFile
	} else {
		hc.KnownHostsFile = expandHome(expandEnvValue(hc.KnownHostsFile))
	}
	if explicitInsecure != nil {
		hc.InsecureIgnoreHost = *explicitInsecure
	} else if !hc.InsecureIgnoreHost {
		hc.InsecureIgnoreHost = def.InsecureIgnoreHost
	}
	if hc.Tier == "" {
		hc.Tier = def.Tier
	}
	if !hc.Tier.Valid() {
		return fmt.Errorf("invalid tier %q", hc.Tier)
	}
	if hc.MaxSessions <= 0 {
		hc.MaxSessions = def.MaxSessionsPerHost
	}
	if hc.ConnectTimeoutSec <= 0 {
		hc.ConnectTimeoutSec = def.ConnectTimeoutSec
	}
	if hc.CommandTimeoutSec <= 0 {
		hc.CommandTimeoutSec = def.CommandTimeoutSec
	}
	if hc.MaxOutputBytes <= 0 {
		hc.MaxOutputBytes = def.MaxOutputBytes
	}
	if hc.DeniedPaths == nil {
		hc.DeniedPaths = append([]string(nil), def.DeniedPaths...)
	}
	if hc.Tags == nil {
		hc.Tags = []string{}
	}
	return nil
}

func mergeSSHConfig(cfg *Config, path string) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open ssh config %s: %w", path, err)
	}
	defer f.Close()

	parsed, err := ssh_config.Decode(f)
	if err != nil {
		return fmt.Errorf("parse ssh config %s: %w", path, err)
	}

	for _, hostBlock := range parsed.Hosts {
		for _, pat := range hostBlock.Patterns {
			alias := pat.String()
			if alias == "" || strings.ContainsAny(alias, "*?!") {
				continue
			}
			if _, exists := cfg.Hosts[alias]; exists {
				continue
			}
			hostname, _ := parsed.Get(alias, "HostName")
			if hostname == "" {
				hostname = alias
			}
			userVal, _ := parsed.Get(alias, "User")
			portStr, _ := parsed.Get(alias, "Port")
			port := cfg.Defaults.Port
			if portStr != "" {
				if p, convErr := strconv.Atoi(portStr); convErr == nil && p >= 1 && p <= 65535 {
					port = p
				}
			}
			idFiles, _ := parsed.GetAll(alias, "IdentityFile")
			idFile := ""
			for _, candidate := range idFiles {
				expanded := expandHome(candidate)
				if expanded == "" {
					continue
				}
				if idFile == "" {
					idFile = expanded
				}
				if _, statErr := os.Stat(expanded); statErr == nil {
					idFile = expanded
					break
				}
			}
			proxyJump, _ := parsed.Get(alias, "ProxyJump")
			if strings.EqualFold(proxyJump, "none") {
				proxyJump = ""
			}
			knownHosts, _ := parsed.Get(alias, "UserKnownHostsFile")
			if knownHosts != "" {
				// UserKnownHostsFile can list space-separated paths; take the first.
				fields := strings.Fields(knownHosts)
				if len(fields) > 0 {
					knownHosts = expandHome(fields[0])
				}
			}

			hc := &HostConfig{
				Alias:          alias,
				Host:           hostname,
				Port:           port,
				User:           userVal,
				Tier:           cfg.Defaults.Tier,
				Tags:           []string{"ssh-config"},
				IdentityFile:   idFile,
				ProxyJump:      proxyJump,
				KnownHostsFile: knownHosts,
				Source:         "ssh-config",
			}
			if err := normalizeHost(hc, cfg.Defaults, nil); err != nil {
				return fmt.Errorf("ssh-config host %q: %w", alias, err)
			}
			cfg.Hosts[alias] = hc
		}
	}
	return nil
}

type tailscaleStatus struct {
	Peer map[string]struct {
		HostName     string   `json:"HostName"`
		DNSName      string   `json:"DNSName"`
		TailscaleIPs []string `json:"TailscaleIPs"`
		Online       bool     `json:"Online"`
		OS           string   `json:"OS"`
	} `json:"Peer"`
}

func defaultTailscaleRunner(ctx context.Context) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "tailscale", "status", "--json")
	return cmd.Output()
}

func mergeTailscalePeers(cfg *Config, runner func(context.Context) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	raw, err := runner(ctx)
	if err != nil {
		// Discovery is best-effort if tailscale daemon is stopped or not present.
		return nil
	}

	var st tailscaleStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil
	}

	for _, peer := range st.Peer {
		if !peer.Online || len(peer.TailscaleIPs) == 0 {
			continue
		}
		alias := tailscaleAlias(peer.DNSName, peer.HostName)
		if alias == "" {
			continue
		}
		if _, exists := cfg.Hosts[alias]; exists {
			continue
		}
		targetIP := peer.TailscaleIPs[0]
		for _, ip := range peer.TailscaleIPs {
			if strings.Contains(ip, ".") {
				targetIP = ip
				break
			}
		}
		hc := &HostConfig{
			Alias:       alias,
			Host:        targetIP,
			Port:        cfg.Defaults.Port,
			User:        cfg.Defaults.User,
			Tier:        cfg.Defaults.Tier,
			Tags:        []string{"tailscale"},
			Description: strings.TrimSpace("Tailscale peer (" + peer.OS + ")"),
			Source:      "tailscale",
		}
		if err := normalizeHost(hc, cfg.Defaults, nil); err != nil {
			continue
		}
		cfg.Hosts[alias] = hc
	}
	return nil
}

func tailscaleAlias(dnsName, hostName string) string {
	dns := strings.TrimSuffix(strings.TrimSpace(dnsName), ".")
	if dns != "" {
		if idx := strings.IndexByte(dns, '.'); idx > 0 {
			return dns[:idx]
		}
		return dns
	}
	return strings.TrimSpace(hostName)
}

// ResolveTargets returns sorted matching host aliases given explicit host names and/or a tag.
// If both hosts and tag are empty, all configured hosts are returned.
func (c *Config) ResolveTargets(hosts []string, tag string) ([]string, error) {
	if len(hosts) > 0 {
		seen := make(map[string]struct{}, len(hosts))
		out := make([]string, 0, len(hosts))
		for _, h := range hosts {
			if _, ok := c.Hosts[h]; !ok {
				return nil, fmt.Errorf("unknown host %q", h)
			}
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
		return out, nil
	}

	out := make([]string, 0, len(c.Hosts))
	for alias, hc := range c.Hosts {
		if tag == "" || hasTag(hc.Tags, tag) {
			out = append(out, alias)
		}
	}
	sort.Strings(out)
	if len(out) == 0 && tag != "" {
		return nil, fmt.Errorf("no hosts found with tag %q", tag)
	}
	return out, nil
}

func hasTag(tags []string, target string) bool {
	for _, t := range tags {
		if strings.EqualFold(t, target) {
			return true
		}
	}
	return false
}

func resolveEnvStrict(val string) (string, error) {
	if val == "" {
		return "", nil
	}
	var missing []string
	resolved := envPlaceholderRe.ReplaceAllStringFunc(val, func(match string) string {
		sub := envPlaceholderRe.FindStringSubmatch(match)
		if len(sub) != 2 {
			return match
		}
		envVal, ok := os.LookupEnv(sub[1])
		if !ok || envVal == "" {
			missing = append(missing, sub[1])
			return ""
		}
		return envVal
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("environment variable %s is not set", strings.Join(missing, ", "))
	}
	return resolved, nil
}

func expandEnvValue(val string) string {
	resolved, err := resolveEnvStrict(val)
	if err != nil {
		return val
	}
	return resolved
}

func expandHome(p string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err == nil && home != "" {
			if p == "~" {
				return home
			}
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if envUser := os.Getenv("USER"); envUser != "" {
		return envUser
	}
	return "root"
}
