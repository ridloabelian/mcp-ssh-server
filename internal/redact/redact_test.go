package redact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSecrets(t *testing.T) {
	input := strings.Join([]string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\ndef456\n-----END OPENSSH PRIVATE KEY-----",
		"OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"GH=ghp_1234567890abcdefghijklmnop",
		"SLACK=xoxb-1234567890-abcdef",
		"AWS=AKIAIOSFODNN7EXAMPLE",
		"Authorization: Bearer super_secret_token_12345",
		"DB=postgres://admin:s3cr3tp4ss@db.example.com:5432/prod",
		"MY_PASSWORD=\"correct horse battery\"",
	}, "\n")

	got, count := Secrets(input)
	if count < 7 {
		t.Fatalf("expected at least 7 redactions, got %d; out=%s", count, got)
	}
	for _, leak := range []string{"abc123", "abcdefghijklmnopqrstuvwxyz123456", "ghp_123456", "xoxb-123456", "AKIAIOSFODNN7EXAMPLE", "super_secret_token_12345", "s3cr3tp4ss", "correct horse battery"} {
		if strings.Contains(got, leak) {
			t.Errorf("secret %q leaked in output: %s", leak, got)
		}
	}

	extra := strings.Join([]string{
		"JWT=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"GOOGLE=AIzaSyDummyKeyValue1234567890abcdefghij",
		"AWS_TEMP=ASIAIOSFODNN7EXAMPLE",
		"HF=hf_abcdefghijklmnopqrstuvwxyz123456",
		"TS=tskey-auth-k1234567890CNTRL-abcdefghijklmnop",
		"Authorization: Basic dXNlcjpzZWNyZXRwYXNz",
		`{"password": "hunter2_json", "api_key": "raw_json_secret_val", "bytes_redacted": 0}`,
		"db_password: yaml_secret_password\nauth_token: 'yaml_quoted_token'",
	}, "\n")
	extraGot, extraCount := Secrets(extra)
	if extraCount < 9 {
		t.Fatalf("expected at least 9 redactions in extra input, got %d; out=%s", extraCount, extraGot)
	}
	for _, leak := range []string{
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"AIzaSyDummyKeyValue1234567890abcdefghij",
		"ASIAIOSFODNN7EXAMPLE",
		"hf_abcdefghijklmnopqrstuvwxyz123456",
		"tskey-auth-k1234567890CNTRL-abcdefghijklmnop",
		"dXNlcjpzZWNyZXRwYXNz",
		"hunter2_json",
		"raw_json_secret_val",
		"yaml_secret_password",
		"yaml_quoted_token",
	} {
		if strings.Contains(extraGot, leak) {
			t.Errorf("extra secret %q leaked in output: %s", leak, extraGot)
		}
	}
	if !strings.Contains(extraGot, `"bytes_redacted": 0`) {
		t.Fatalf("non-secret JSON field was altered: %s", extraGot)
	}
}

func TestTruncateHeadTailUTF8(t *testing.T) {
	// Mix 4-byte emoji, 3-byte CJK, and 2-byte Arabic runes.
	unit := "🚀日本語العربية-"
	big := strings.Repeat(unit, 100)

	for _, budget := range []int{30, 80, 150, 400} {
		out, truncated, omitted := TruncateHeadTailUTF8(big, budget)
		if !truncated {
			t.Fatalf("budget=%d: expected truncation", budget)
		}
		if omitted <= 0 {
			t.Fatalf("budget=%d: expected omitted > 0, got %d", budget, omitted)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("budget=%d: truncated output is invalid UTF-8", budget)
		}
		if len(out) > budget {
			t.Fatalf("budget=%d: output len %d exceeded budget", budget, len(out))
		}
	}

	unchanged, truncated, omitted := TruncateHeadTailUTF8("hello", 100)
	if truncated || omitted != 0 || unchanged != "hello" {
		t.Fatalf("unexpected short input result: %q %v %d", unchanged, truncated, omitted)
	}
}
