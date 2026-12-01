// Package audit writes structured JSONL audit records for MCP SSH operations.
package audit

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ridloabelian/mcp-ssh-server/internal/redact"
)

// Entry captures one auditable MCP SSH or SFTP action.
type Entry struct {
	Timestamp     string `json:"ts"`
	RequestID     string `json:"request_id,omitempty"`
	Transport     string `json:"transport"`
	Tool          string `json:"tool"`
	Host          string `json:"host,omitempty"`
	User          string `json:"user,omitempty"`
	Tier          string `json:"tier,omitempty"`
	Command       string `json:"command,omitempty"`
	Path          string `json:"path,omitempty"`
	Decision      string `json:"decision"`
	Reason        string `json:"reason,omitempty"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	DurationMS    int64  `json:"duration_ms"`
	BytesRedacted int    `json:"bytes_redacted,omitempty"`
}

// Logger persists structured audit events to a file and/or slog handler.
type Logger struct {
	mu      sync.Mutex
	file    *os.File
	slogger *slog.Logger
}

// NewLogger creates an audit logger. If auditPath is non-empty, events are appended
// with 0600 permissions. slogger may be nil.
func NewLogger(auditPath string, slogger *slog.Logger) (*Logger, error) {
	l := &Logger{slogger: slogger}
	if auditPath != "" {
		dir := filepath.Dir(auditPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		l.file = f
	}
	return l, nil
}

// Log records an entry, sanitizing secrets from command and reason fields.
func (l *Logger) Log(entry Entry) {
	if l == nil {
		return
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if entry.Command != "" {
		sanitized, _ := redact.Secrets(entry.Command)
		sanitized, _, _ = redact.TruncateHeadTailUTF8(sanitized, 1024)
		entry.Command = sanitized
	}
	if entry.Reason != "" {
		sanitized, _ := redact.Secrets(entry.Reason)
		sanitized, _, _ = redact.TruncateHeadTailUTF8(sanitized, 512)
		entry.Reason = sanitized
	}

	if l.slogger != nil {
		l.slogger.Info("audit",
			"tool", entry.Tool,
			"host", entry.Host,
			"tier", entry.Tier,
			"decision", entry.Decision,
			"duration_ms", entry.DurationMS,
			"request_id", entry.RequestID,
		)
	}

	if l.file == nil {
		return
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.file.Write(append(line, '\n'))
}

// Close closes the underlying audit file if open.
func (l *Logger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.file.Close()
	l.file = nil
	return err
}
