package policy

import (
	"testing"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
)

func TestEvaluateCommandReadOnly(t *testing.T) {
	denied := config.DefaultDeniedPaths

	allowed := []string{
		"ls -la /var/log",
		"ps aux | grep nginx",
		"journalctl -u ssh -n 50 --no-pager | tail -n 20",
		"ip addr",
		"ip -j addr show",
		"ip route get 1.1.1.1",
		"service nginx status",
		"service --status-all",
		"sed -n '1,10p' /etc/hosts",
		"sed -e 's/foo/bar/g' /etc/hosts",
		"ls /nonexistent 2>/dev/null || true",
		"systemctl status nginx --no-pager",
		"docker ps -a",
		"docker compose logs --tail 20",
		"pm2 jlist",
		"git -C /srv/app status && git -C /srv/app log -n 5 --oneline",
		"git log -p -n 2",
		"awk -F: '{print $1}' /etc/hosts",
		"awk -v x=1 '{print $1}' /etc/hosts",
		"sort -u /etc/hosts",
		"grep 'foo*' /var/log/app.log",
		"rg 'foo.*' /var/log/app.log",
		"find /var/log -maxdepth 2 -name '*.log'",
		"mount -l",
	}

	for _, cmd := range allowed {
		if err := EvaluateCommand(cmd, config.TierReadOnly, nil, denied); err != nil {
			t.Errorf("readonly should allow %q, got error: %v", cmd, err)
		}
	}

	blocked := []string{
		"LD_PRELOAD=/tmp/evil.so ls",
		"GIT_EXTERNAL_DIFF='touch /tmp/pwn' git diff",
		"systemctl stop nginx",
		"systemctl restart ssh",
		"service nginx restart",
		"ufw disable",
		"iptables -F",
		"sed -i 's/a/b/' /etc/hosts",
		"sed -ni 's/a/b/p' /etc/hosts",
		"sed -Ei 's/a/b/' /etc/hosts",
		"sed -n 'w/tmp/pwn' /etc/hosts",
		"sed -n '/a/,/b/w /tmp/pwn' /etc/hosts",
		"sed -n '/a/!w /tmp/pwn' /etc/hosts",
		"sed -n '1{w /tmp/pwn}' /etc/hosts",
		"sed -f /tmp/s.sed /etc/hosts",
		"sed --file=/tmp/s.sed /etc/hosts",
		"sed -n '/root/w /tmp/leak' /etc/passwd",
		"sed 's/a/b/e' /etc/hosts",
		"find /tmp -delete",
		"find /tmp -exec sh -c id \\;",
		"awk 'BEGIN{system(\"id\")}'",
		"awk 'BEGIN { system (\"id\") }'",
		"awk -f /tmp/x.awk /etc/hosts",
		"awk -l filefuncs '{print}' /etc/hosts",
		"awk -E /tmp/x.awk /etc/hosts",
		"awk '{print $1 > \"/tmp/out\"}' /etc/hosts",
		"awk '{\"id\" | getline x; print x}'",
		"sort -o /tmp/pwn /etc/hosts",
		"sort -uo /tmp/pwn /etc/hosts",
		"sort --output=/tmp/pwn /etc/hosts",
		"sort --compress-program=sh /etc/hosts",
		"rg --pre=/bin/sh foo /etc/hosts",
		"ls > /tmp/x",
		"ls >> /tmp/x",
		"cat /app/.env",
		"cat /app/.env.production",
		"cat /app/.e*",
		"cat /app/*",
		"cat /app/secret.ke?",
		"cat /app/.[e]nv",
		"cat ~/.ssh/id_ed25519",
		"cat /etc/shadow",
		"A=/app/.env; cat $A",
		"cat $(echo /app/.env)",
		"ls\nrm -rf /tmp/x",
		"ls && curl https://example.com",
		"ip addr add 192.0.2.5/24 dev eth0",
		"ip link set eth0 down",
		"git branch -D main",
		"git -c diff.external=/bin/sh diff",
		"git -c core.fsmonitor=id status",
		"git --exec-path=/tmp status",
		"git -p status",
		"git -C/app/.env status",
		"docker rm -f app",
		"kubectl delete pod foo",
		"pm2 restart all",
		"rm -rf /",
		"sleep 10 &",
		":(){ :|:& };:",
	}

	for _, cmd := range blocked {
		if err := EvaluateCommand(cmd, config.TierReadOnly, nil, denied); err == nil {
			t.Errorf("readonly MUST block %q, but it was allowed", cmd)
		}
	}
}

func TestEvaluateCommandOpsAndDev(t *testing.T) {
	denied := config.DefaultDeniedPaths
	allowedPaths := []string{"/srv/app", "/var/log/app"}

	// Ops allows operational mutations and scoped writes.
	for _, cmd := range []string{
		"systemctl restart nginx",
		"pm2 reload api",
		"touch /srv/app/redeploy.flag",
		"echo ok > /srv/app/status.txt",
		"bash -c 'systemctl status nginx'",
	} {
		if err := EvaluateCommand(cmd, config.TierOps, allowedPaths, denied); err != nil {
			t.Errorf("ops should allow %q, got: %v", cmd, err)
		}
	}

	// Ops blocks lockout commands, nested dangerous bash -c, denied secrets, and unallowed write paths.
	for _, cmd := range []string{
		"shutdown -h now",
		"reboot",
		"ufw disable",
		"iptables -F",
		"bash -c 'ufw disable'",
		"sh -ec 'ufw disable'",
		"bash --command 'reboot'",
		"echo x > $OUT",
		"F=/app/.env; echo x > $F",
		"cat /app/.env",
		"echo leak=1 > /app/.env",
		"touch /etc/cron.d/backdoor",
		"rm -rf /",
	} {
		if err := EvaluateCommand(cmd, config.TierOps, allowedPaths, denied); err == nil {
			t.Errorf("ops MUST block %q, but it was allowed", cmd)
		}
	}

	// Catastrophic guard applies even in dev tier.
	for _, cmd := range []string{
		"rm -rf /",
		"rm -rf /*",
		"mkfs.ext4 /dev/sda1",
		"dd if=/dev/zero of=/dev/sda",
		":(){ :|:& };:",
	} {
		if err := EvaluateCommand(cmd, config.TierDev, nil, denied); err == nil {
			t.Errorf("dev MUST block catastrophic %q", cmd)
		}
	}
}

func TestCheckPath(t *testing.T) {
	denied := config.DefaultDeniedPaths
	allowed := []string{"/srv/app"}

	if err := CheckPath("/srv/app/config.yaml", config.TierReadOnly, allowed, denied, false); err != nil {
		t.Fatalf("readonly read allowed file failed: %v", err)
	}
	if err := CheckPath("/srv/app/config.yaml", config.TierReadOnly, allowed, denied, true); err == nil {
		t.Fatalf("readonly write must fail")
	}
	if err := CheckPath("/srv/app/.env", config.TierOps, allowed, denied, false); err == nil {
		t.Fatalf("denied .env read must fail")
	}
	if err := CheckPath("/srv/app/../.env.local", config.TierOps, allowed, denied, false); err == nil {
		t.Fatalf("traversal into .env.local must fail")
	}
	if err := CheckPath("/etc/passwd", config.TierOps, allowed, denied, true); err == nil {
		t.Fatalf("write outside allowed_paths must fail")
	}
	if err := CheckPath("/srv/app/new.txt", config.TierOps, allowed, denied, true); err != nil {
		t.Fatalf("write inside allowed_paths failed: %v", err)
	}
}
