// Package policy enforces tier-based path restrictions and Bash AST command validation.
package policy

import (
	"fmt"
	"path"
	"strings"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
)

// CheckPath verifies whether targetPath may be accessed or modified under tier,
// allowedPaths, and deniedPaths rules.
func CheckPath(targetPath string, tier config.Tier, allowedPaths, deniedPaths []string, isWrite bool) error {
	if targetPath == "" {
		return fmt.Errorf("path cannot be empty")
	}
	if strings.ContainsRune(targetPath, '\x00') {
		return fmt.Errorf("path contains null byte")
	}

	norm := normalizePath(targetPath)

	for _, pattern := range deniedPaths {
		if matchDeniedPattern(norm, pattern) {
			return fmt.Errorf("access to %q is denied by path policy (%s)", targetPath, pattern)
		}
	}

	if isWrite && tier == config.TierReadOnly {
		return fmt.Errorf("write operations are not permitted in %q tier", tier)
	}

	if isWrite && len(allowedPaths) > 0 {
		if !path.IsAbs(norm) {
			return fmt.Errorf("write path %q must be absolute when allowed_paths is configured", targetPath)
		}
		if !inAllowedRoots(norm, allowedPaths) {
			return fmt.Errorf("write path %q is outside allowed_paths", targetPath)
		}
	}

	return nil
}

// CheckAllowedRoots verifies that targetPath falls inside one of allowedPaths when configured.
func CheckAllowedRoots(targetPath string, allowedPaths []string) error {
	if targetPath == "" {
		return fmt.Errorf("path cannot be empty")
	}
	if strings.ContainsRune(targetPath, '\x00') {
		return fmt.Errorf("path contains null byte")
	}
	if len(allowedPaths) == 0 {
		return nil
	}
	norm := normalizePath(targetPath)
	if !path.IsAbs(norm) {
		return fmt.Errorf("path %q must be absolute when allowed roots are configured", targetPath)
	}
	if !inAllowedRoots(norm, allowedPaths) {
		return fmt.Errorf("path %q is outside allowed roots", targetPath)
	}
	return nil
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if p == "~" {
		return "~"
	}
	if strings.HasPrefix(p, "~/") {
		rest := path.Clean("/" + p[2:])
		if rest == "/" {
			return "~"
		}
		return "~" + rest
	}
	return path.Clean(p)
}

func inAllowedRoots(normPath string, allowed []string) bool {
	for _, root := range allowed {
		cleanRoot := normalizePath(root)
		if cleanRoot == "/" {
			return true
		}
		if normPath == cleanRoot || strings.HasPrefix(normPath, cleanRoot+"/") {
			return true
		}
	}
	return false
}

func matchDeniedPattern(normPath, pattern string) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}
	pat = strings.ReplaceAll(pat, "\\", "/")
	base := path.Base(normPath)

	// Recursive wildcard prefix like "**/.env" or "**/*.pem"
	if strings.HasPrefix(pat, "**/") {
		sub := pat[3:]
		if !strings.Contains(sub, "/") {
			if ok, _ := path.Match(sub, base); ok {
				return true
			}
		}
		if normPath == sub || strings.HasSuffix(normPath, "/"+sub) {
			return true
		}
		// Check matching every slash-delimited trailing suffix against sub.
		if strings.Contains(sub, "/") {
			suffix := strings.TrimPrefix(normPath, "/")
			for suffix != "" {
				if ok, _ := path.Match(sub, suffix); ok {
					return true
				}
				idx := strings.IndexByte(suffix, '/')
				if idx < 0 {
					break
				}
				suffix = suffix[idx+1:]
			}
		}
		return false
	}

	// Directory prefix pattern like "/etc/shadow" or "/root/.ssh/**"
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		prefix = normalizePath(prefix)
		return normPath == prefix || strings.HasPrefix(normPath, prefix+"/")
	}

	cleanPat := normalizePath(pat)
	if normPath == cleanPat {
		return true
	}
	if ok, _ := path.Match(cleanPat, normPath); ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		if ok, _ := path.Match(pat, base); ok {
			return true
		}
	}
	return false
}
