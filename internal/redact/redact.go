// Package redact provides secret redaction and UTF-8-safe head+tail truncation.
package redact

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

type rule struct {
	re          *regexp.Regexp
	replacement string
}

var secretRules = []rule{
	{
		re:          regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		replacement: "[REDACTED_PRIVATE_KEY]",
	},
	{
		re:          regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b`),
		replacement: "[REDACTED_TOKEN]",
	},
	{
		re:          regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		replacement: "[REDACTED_GH_TOKEN]",
	},
	{
		re:          regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),
		replacement: "[REDACTED_SLACK_TOKEN]",
	},
	{
		re:          regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		replacement: "[REDACTED_AWS_KEY]",
	},
	{
		re:          regexp.MustCompile(`\bASIA[0-9A-Z]{16}\b`),
		replacement: "[REDACTED_AWS_KEY]",
	},
	{
		re:          regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		replacement: "[REDACTED_GOOGLE_KEY]",
	},
	{
		re:          regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		replacement: "[REDACTED_JWT]",
	},
	{
		re:          regexp.MustCompile(`\b(?:hf_[A-Za-z0-9]{20,}|tskey-[A-Za-z0-9-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,})\b`),
		replacement: "[REDACTED_TOKEN]",
	},
	{
		re:          regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*`),
		replacement: "Bearer [REDACTED]",
	},
	{
		re:          regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}`),
		replacement: "Basic [REDACTED]",
	},
	{
		re:          regexp.MustCompile(`(?i)\b(https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqps?|ssh)://[^\s:/@]+:[^\s/@]+@`),
		replacement: "$1://[REDACTED]@",
	},
	{
		re:          regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s"']+|"[^"]*"|'[^']*')`),
		replacement: "$1=[REDACTED]",
	},
	{
		re:          regexp.MustCompile(`(?i)(["']?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY)[A-Z0-9_]*["']?\s*:\s*)(?:"[^"\r\n\[\]]{4,}"|'[^'\r\n\[\]]{4,}'|[A-Za-z0-9._~/+=-]{6,})`),
		replacement: `${1}"[REDACTED]"`,
	},
}

// Secrets replaces known credential, key, and token patterns with redaction placeholders.
// It returns the sanitized string and the number of redaction matches applied.
func Secrets(input string) (string, int) {
	if input == "" {
		return "", 0
	}
	total := 0
	out := input
	for _, r := range secretRules {
		matches := r.re.FindAllStringIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		total += len(matches)
		out = r.re.ReplaceAllString(out, r.replacement)
	}
	return out, total
}

// TruncateHeadTailUTF8 bounds input to maxBytes without splitting multibyte UTF-8 runes.
// When truncation is required, it keeps a 65% head and 35% tail separated by an omission marker.
func TruncateHeadTailUTF8(input string, maxBytes int) (out string, truncated bool, omittedBytes int) {
	if maxBytes <= 0 || len(input) <= maxBytes {
		return input, false, 0
	}

	// Very small budgets cannot fit a descriptive marker; return a valid UTF-8 prefix.
	if maxBytes < 64 {
		end := validPrefixEnd(input, maxBytes)
		return input[:end], true, len(input) - end
	}

	// Reserve space for the longest reasonable marker first, then compute exact omitted bytes.
	const worstMarkerLen = 48
	budget := maxBytes - worstMarkerLen
	if budget < 16 {
		end := validPrefixEnd(input, maxBytes)
		return input[:end], true, len(input) - end
	}

	headBudget := (budget * 65) / 100
	tailBudget := budget - headBudget

	headEnd := validPrefixEnd(input, headBudget)
	tailStart := validSuffixStart(input, len(input)-tailBudget)
	if tailStart < headEnd {
		tailStart = headEnd
	}

	omitted := tailStart - headEnd
	if omitted <= 0 {
		return input, false, 0
	}

	marker := fmt.Sprintf("\n... [truncated %d bytes] ...\n", omitted)
	var b strings.Builder
	b.Grow(headEnd + len(marker) + (len(input) - tailStart))
	b.WriteString(input[:headEnd])
	b.WriteString(marker)
	b.WriteString(input[tailStart:])
	return b.String(), true, omitted
}

func validPrefixEnd(s string, limit int) int {
	if limit >= len(s) {
		return len(s)
	}
	if limit <= 0 {
		return 0
	}
	i := limit
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return i
}

func validSuffixStart(s string, offset int) int {
	if offset <= 0 {
		return 0
	}
	if offset >= len(s) {
		return len(s)
	}
	i := offset
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return i
}
