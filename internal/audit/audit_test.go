package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerWritesSanitizedJSONL(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "sub", "audit.jsonl")

	l, err := NewLogger(logPath, nil)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	defer l.Close()

	code := 0
	l.Log(Entry{
		RequestID:     "req-1",
		Transport:     "http",
		Tool:          "exec_command",
		Host:          "prod-web",
		User:          "ro-agent",
		Tier:          "readonly",
		Command:       "API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456 ls",
		Decision:      "allow",
		ExitCode:      &code,
		DurationMS:    12,
		BytesRedacted: 1,
	})
	_ = l.Close()

	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat log: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 log file perm, got %04o", perm)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if strings.Contains(string(raw), "abcdefghijklmnopqrstuvwxyz123456") {
		t.Fatalf("secret leaked into audit log: %s", string(raw))
	}

	var parsed Entry
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if parsed.Tool != "exec_command" || parsed.Host != "prod-web" || parsed.Decision != "allow" {
		t.Fatalf("unexpected parsed audit entry: %+v", parsed)
	}
}
