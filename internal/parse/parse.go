// Package parse converts common Linux diagnostic CLI output into structured Go values.
package parse

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"
)

var (
	uptimeLoadRe        = regexp.MustCompile(`load averages?:\s*([0-9.]+),?\s+([0-9.]+),?\s+([0-9.]+)`)
	uptimeUserRe        = regexp.MustCompile(`(\d+)\s+users?`)
	uptimeSpanRe        = regexp.MustCompile(`up\s+(.+?),\s+\d+\s+users?`)
	uptimeSpanNoUsersRe = regexp.MustCompile(`up\s+(.+?),\s+load averages?:`)
	uptimeTimeRe        = regexp.MustCompile(`^\s*(\d{1,2}:\d{2}(?::\d{2})?)`)
)

// CommandOutput attempts to parse stdout from recognized commands into structured JSON-ready values.
// Returns (nil, "") if no matching parser applies or the output does not match expected structure.
func CommandOutput(command, stdout string) (any, string) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, ""
	}

	if (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) && json.Valid([]byte(trimmed)) {
		var v any
		if err := json.Unmarshal([]byte(trimmed), &v); err == nil {
			return v, "json"
		}
	}
	if ndjson := tryParseNDJSON(trimmed); ndjson != nil {
		return ndjson, "ndjson"
	}

	if hasShellPipelineOrChain(command) {
		return nil, ""
	}

	base := baseCommand(command)
	switch base {
	case "df":
		if rows := parseDF(trimmed); len(rows) > 0 {
			return rows, "df"
		}
	case "free":
		if m := parseFree(trimmed); len(m) > 0 {
			return m, "free"
		}
	case "uptime":
		if u := parseUptime(trimmed); len(u) > 0 {
			return u, "uptime"
		}
	case "ps":
		if rows := parsePS(trimmed); len(rows) > 0 {
			return rows, "ps"
		}
	}
	return nil, ""
}

func hasShellPipelineOrChain(cmd string) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			inDouble = !inDouble
			continue
		}
		if inDouble {
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '|' || ch == ';' || ch == '&' {
			return true
		}
	}
	return false
}

func baseCommand(command string) string {
	// If piped, inspect the first stage only when there is a single command, or final stage if simple.
	fields := strings.Fields(command)
	for _, f := range fields {
		if strings.Contains(f, "=") && !strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "/") {
			continue
		}
		return path.Base(f)
	}
	return ""
}

func tryParseNDJSON(s string) []any {
	lines := strings.Split(s, "\n")
	if len(lines) < 2 {
		return nil
	}
	items := make([]any, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			return nil
		}
		dec := json.NewDecoder(bytes.NewBufferString(line))
		dec.UseNumber()
		var item any
		if err := dec.Decode(&item); err != nil {
			return nil
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		return nil
	}
	return items
}

func parseDF(s string) []map[string]string {
	lines := strings.Split(s, "\n")
	if len(lines) < 2 {
		return nil
	}
	header := strings.Fields(lines[0])
	if len(header) < 6 || !strings.EqualFold(header[0], "Filesystem") {
		return nil
	}

	hasType := len(header) >= 7 && strings.EqualFold(header[1], "Type")
	isMacOS := len(header) >= 9 && strings.EqualFold(header[4], "Capacity") && strings.EqualFold(header[5], "iused")

	rows := make([]map[string]string, 0, len(lines)-1)
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		switch {
		case isMacOS:
			if len(fields) < 9 {
				continue
			}
			rows = append(rows, map[string]string{
				"filesystem":  fields[0],
				"size":        fields[1],
				"used":        fields[2],
				"available":   fields[3],
				"use_percent": fields[4],
				"mounted_on":  strings.Join(fields[8:], " "),
			})
		case hasType:
			if len(fields) < 7 {
				continue
			}
			rows = append(rows, map[string]string{
				"filesystem":  fields[0],
				"type":        fields[1],
				"size":        fields[2],
				"used":        fields[3],
				"available":   fields[4],
				"use_percent": fields[5],
				"mounted_on":  strings.Join(fields[6:], " "),
			})
		default:
			if len(fields) < 6 {
				continue
			}
			// Mounted on can theoretically contain spaces; join remaining columns.
			rows = append(rows, map[string]string{
				"filesystem":  fields[0],
				"size":        fields[1],
				"used":        fields[2],
				"available":   fields[3],
				"use_percent": fields[4],
				"mounted_on":  strings.Join(fields[5:], " "),
			})
		}
	}
	return rows
}

func parseFree(s string) map[string]map[string]string {
	lines := strings.Split(s, "\n")
	if len(lines) < 2 {
		return nil
	}
	headers := strings.Fields(lines[0])
	if len(headers) < 3 {
		return nil
	}
	out := make(map[string]map[string]string)
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		rowName := strings.ToLower(strings.TrimSuffix(fields[0], ":"))
		if rowName != "mem" && rowName != "swap" {
			continue
		}
		vals := make(map[string]string)
		for i, col := range headers {
			if i+1 < len(fields) {
				key := strings.ReplaceAll(strings.ToLower(col), "/", "_")
				vals[key] = fields[i+1]
			}
		}
		out[rowName] = vals
	}
	return out
}

func parseUptime(s string) map[string]any {
	if !strings.Contains(s, "load average") {
		return nil
	}
	out := make(map[string]any)
	if m := uptimeTimeRe.FindStringSubmatch(s); len(m) == 2 {
		out["time"] = m[1]
	}
	if m := uptimeSpanRe.FindStringSubmatch(s); len(m) == 2 {
		out["uptime"] = strings.TrimSpace(m[1])
	} else if m := uptimeSpanNoUsersRe.FindStringSubmatch(s); len(m) == 2 {
		out["uptime"] = strings.TrimSpace(m[1])
	}
	if m := uptimeUserRe.FindStringSubmatch(s); len(m) == 2 {
		if users, err := strconv.Atoi(m[1]); err == nil {
			out["users"] = users
		}
	}
	if m := uptimeLoadRe.FindStringSubmatch(s); len(m) == 4 {
		l1, err1 := strconv.ParseFloat(m[1], 64)
		l5, err5 := strconv.ParseFloat(m[2], 64)
		l15, err15 := strconv.ParseFloat(m[3], 64)
		if err1 == nil && err5 == nil && err15 == nil {
			out["load_1m"] = l1
			out["load_5m"] = l5
			out["load_15m"] = l15
		}
	}
	return out
}

func parsePS(s string) []map[string]string {
	lines := strings.Split(s, "\n")
	if len(lines) < 2 {
		return nil
	}
	headers := strings.Fields(lines[0])
	if len(headers) < 4 {
		return nil
	}
	lastIdx := len(headers) - 1
	rows := make([]map[string]string, 0, len(lines)-1)
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := splitNFields(line, len(headers))
		if len(fields) != len(headers) {
			continue
		}
		row := make(map[string]string, len(headers))
		for i, h := range headers {
			key := strings.TrimPrefix(strings.ToLower(h), "%")
			if i == lastIdx {
				row[key] = fields[i]
			} else {
				row[key] = fields[i]
			}
		}
		rows = append(rows, row)
	}
	return rows
}

func splitNFields(s string, n int) []string {
	if n <= 1 {
		return []string{strings.TrimSpace(s)}
	}
	res := make([]string, 0, n)
	i := 0
	for len(res) < n-1 && i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		start := i
		for i < len(s) && s[i] != ' ' && s[i] != '\t' {
			i++
		}
		res = append(res, s[start:i])
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i < len(s) {
		res = append(res, s[i:])
	}
	return res
}
