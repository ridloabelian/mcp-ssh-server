package parse

import "testing"

func TestCommandOutputParsers(t *testing.T) {
	t.Run("df", func(t *testing.T) {
		out := "Filesystem     Size  Used Avail Use% Mounted on\n/dev/vda1       40G   12G   28G  30% /\n"
		v, used := CommandOutput("df -h", out)
		if used != "df" {
			t.Fatalf("expected df parser, got %q", used)
		}
		rows := v.([]map[string]string)
		if len(rows) != 1 || rows[0]["mounted_on"] != "/" || rows[0]["use_percent"] != "30%" {
			t.Fatalf("unexpected df rows: %+v", rows)
		}
	})

	t.Run("free", func(t *testing.T) {
		out := "               total        used        free      shared  buff/cache   available\nMem:            7577        1600        1024           2        5100        5900\nSwap:           1945         651        1294\n"
		v, used := CommandOutput("free -m", out)
		if used != "free" {
			t.Fatalf("expected free parser, got %q", used)
		}
		m := v.(map[string]map[string]string)
		if m["mem"]["available"] != "5900" || m["swap"]["used"] != "651" {
			t.Fatalf("unexpected free output: %+v", m)
		}
	})

	t.Run("uptime", func(t *testing.T) {
		out := " 22:15:01 up 14 days,  3:22,  2 users,  load average: 0.12, 0.34, 0.56\n"
		v, used := CommandOutput("uptime", out)
		if used != "uptime" {
			t.Fatalf("expected uptime parser, got %q", used)
		}
		m := v.(map[string]any)
		if m["users"] != 2 || m["load_1m"] != 0.12 {
			t.Fatalf("unexpected uptime output: %+v", m)
		}
	})

	t.Run("ps", func(t *testing.T) {
		out := "USER       PID %CPU %MEM COMMAND\nroot         1  0.0  0.1 /sbin/init --splash\n"
		v, used := CommandOutput("ps aux", out)
		if used != "ps" {
			t.Fatalf("expected ps parser, got %q", used)
		}
		rows := v.([]map[string]string)
		if len(rows) != 1 || rows[0]["command"] != "/sbin/init --splash" {
			t.Fatalf("unexpected ps rows: %+v", rows)
		}
	})

	t.Run("json", func(t *testing.T) {
		v, used := CommandOutput("ip -j addr", `[{"ifname":"lo"}]`)
		if used != "json" || v == nil {
			t.Fatalf("expected json parser, got %q", used)
		}
	})

	t.Run("piped_ps_skipped", func(t *testing.T) {
		out := "USER       PID %CPU %MEM COMMAND\nroot         1  0.0  0.1 /sbin/init\n"
		if v, used := CommandOutput("ps aux | grep init", out); used != "" || v != nil {
			t.Fatalf("expected piped command to skip table parser, got used=%q v=%v", used, v)
		}
	})

	t.Run("piped_json_still_parsed", func(t *testing.T) {
		v, used := CommandOutput("ip -j addr | jq .", `[{"ifname":"eth0"}]`)
		if used != "json" || v == nil {
			t.Fatalf("expected piped JSON output to still parse as json, got %q", used)
		}
	})

	t.Run("df_Th", func(t *testing.T) {
		out := "Filesystem     Type  Size  Used Avail Use% Mounted on\n/dev/vda1      ext4   40G   12G   28G  30% /\n"
		v, used := CommandOutput("df -Th", out)
		if used != "df" {
			t.Fatalf("expected df parser, got %q", used)
		}
		rows := v.([]map[string]string)
		if len(rows) != 1 || rows[0]["type"] != "ext4" || rows[0]["use_percent"] != "30%" || rows[0]["mounted_on"] != "/" {
			t.Fatalf("unexpected df -Th rows: %+v", rows)
		}
	})

	t.Run("df_macos", func(t *testing.T) {
		out := "Filesystem        Size    Used   Avail Capacity iused ifree %iused  Mounted on\n/dev/disk3s1s1   228Gi   10Gi   120Gi     8%    400k  1.2G    0%   /\n"
		v, used := CommandOutput("df -h", out)
		if used != "df" {
			t.Fatalf("expected df parser, got %q", used)
		}
		rows := v.([]map[string]string)
		if len(rows) != 1 || rows[0]["use_percent"] != "8%" || rows[0]["mounted_on"] != "/" {
			t.Fatalf("unexpected macos df rows: %+v", rows)
		}
	})

	t.Run("uptime_busybox", func(t *testing.T) {
		out := " 23:38:26 up 10:05,  load average: 0.01, 0.02, 0.03\n"
		v, used := CommandOutput("uptime", out)
		if used != "uptime" {
			t.Fatalf("expected uptime parser, got %q", used)
		}
		m := v.(map[string]any)
		if m["uptime"] != "10:05" || m["load_1m"] != 0.01 {
			t.Fatalf("unexpected busybox uptime output: %+v", m)
		}
	})
}
