package sshpool

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pkg/sftp"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
	"github.com/ridloabelian/mcp-ssh-server/internal/policy"
	"github.com/ridloabelian/mcp-ssh-server/internal/redact"
)

const (
	defaultMaxReadBytes = 256 * 1024
	maxEditFileSize     = 16 * 1024 * 1024
	maxHashFileSize     = 16 * 1024 * 1024
)

// ReadFileResult holds a bounded, UTF-8-safe, secret-redacted file read response.
type ReadFileResult struct {
	Host          string `json:"host"`
	Path          string `json:"path"`
	Size          int64  `json:"size"`
	Offset        int64  `json:"offset"`
	NextOffset    int64  `json:"next_offset"`
	EOF           bool   `json:"eof"`
	StartLine     int    `json:"start_line,omitempty"`
	EndLine       int    `json:"end_line,omitempty"`
	TotalLines    int    `json:"total_lines,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Content       string `json:"content"`
	BytesRedacted int    `json:"bytes_redacted,omitempty"`
}

// DirEntry describes one file or directory returned by ListDir.
type DirEntry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Mode       string `json:"mode"`
	ModifiedAt string `json:"modified_at"`
}

// ListDirResult contains directory listing metadata.
type ListDirResult struct {
	Host      string     `json:"host"`
	Path      string     `json:"path"`
	Entries   []DirEntry `json:"entries"`
	Truncated bool       `json:"truncated"`
}

// WriteFileResult describes an atomic write or dry-run preview.
type WriteFileResult struct {
	Host    string `json:"host"`
	Path    string `json:"path"`
	DryRun  bool   `json:"dry_run"`
	Existed bool   `json:"existed"`
	Bytes   int    `json:"bytes"`
	SHA256  string `json:"sha256"`
	Diff    string `json:"diff,omitempty"`
}

// PatchFileResult describes an atomic search/replace patch or dry-run preview.
type PatchFileResult struct {
	Host         string `json:"host"`
	Path         string `json:"path"`
	DryRun       bool   `json:"dry_run"`
	Replacements int    `json:"replacements"`
	BeforeSHA256 string `json:"before_sha256"`
	AfterSHA256  string `json:"after_sha256"`
	Diff         string `json:"diff"`
}

// TransferResult describes a verified SFTP file upload or download.
type TransferResult struct {
	Host             string `json:"host"`
	Direction        string `json:"direction"`
	LocalPath        string `json:"local_path"`
	RemotePath       string `json:"remote_path"`
	BytesTransferred int64  `json:"bytes_transferred"`
	SHA256           string `json:"sha256"`
}

func (p *Pool) withSFTP(ctx context.Context, alias string, fn func(*config.HostConfig, *sftp.Client) error) error {
	hc, err := p.HostConfig(alias)
	if err != nil {
		return err
	}
	entry := p.getEntry(alias, hc.MaxSessions)
	if err := p.acquireSemaphore(ctx, entry); err != nil {
		return err
	}
	defer p.releaseSemaphore(entry)

	client, _, err := p.getClient(ctx, alias, false, map[string]bool{})
	if err != nil {
		return err
	}
	sc, err := sftp.NewClient(client)
	if err != nil {
		client, _, recErr := p.getClient(ctx, alias, true, map[string]bool{})
		if recErr != nil {
			return fmt.Errorf("open sftp failed (%v); reconnect failed: %w", err, recErr)
		}
		sc, err = sftp.NewClient(client)
		if err != nil {
			return fmt.Errorf("open sftp after reconnect: %w", err)
		}
	}
	defer sc.Close()
	return fn(hc, sc)
}

func resolveRemotePath(sc *sftp.Client, p string, isWrite bool) (string, error) {
	if p == "" {
		return "", fmt.Errorf("path cannot be empty")
	}
	var lexical string
	if p == "~" || strings.HasPrefix(p, "~/") {
		wd, err := sc.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve remote home directory: %w", err)
		}
		if p == "~" {
			lexical = path.Clean(wd)
		} else {
			lexical = path.Clean(path.Join(wd, p[2:]))
		}
	} else if !path.IsAbs(p) {
		wd, err := sc.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve remote working directory: %w", err)
		}
		lexical = path.Clean(path.Join(wd, p))
	} else {
		lexical = path.Clean(p)
	}

	resolved, err := resolveRemoteSymlinks(sc, lexical, isWrite)
	if err != nil {
		return "", err
	}
	if realP, rerr := sc.RealPath(resolved); rerr == nil && path.IsAbs(realP) {
		// On OpenSSH sftp-server, RealPath resolves additional host symlinks on existing files;
		// preserve resolved when RealPath points to an equivalent or canonicalized path.
		if _, statErr := sc.Lstat(resolved); statErr == nil {
			cleanReal := path.Clean(realP)
			if cleanReal != resolved {
				resolved = cleanReal
			}
		}
	}
	return resolved, nil
}

func resolveRemoteSymlinks(sc *sftp.Client, absPath string, isWrite bool) (string, error) {
	const maxSymlinkHops = 16
	curPath := path.Clean(absPath)

	for hop := 0; hop < maxSymlinkHops; hop++ {
		trimmed := strings.TrimPrefix(curPath, "/")
		if trimmed == "" {
			return "/", nil
		}
		parts := strings.Split(trimmed, "/")
		prefix := "/"
		restarted := false

		for idx, part := range parts {
			if part == "" || part == "." {
				continue
			}
			candidate := path.Join(prefix, part)
			info, err := sc.Lstat(candidate)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					// Remaining tail does not exist on disk yet.
					rest := append([]string{prefix}, parts[idx:]...)
					return path.Clean(path.Join(rest...)), nil
				}
				return path.Clean(curPath), nil
			}
			if info.Mode()&os.ModeSymlink != 0 {
				isFinal := idx == len(parts)-1
				if isWrite && isFinal {
					return "", fmt.Errorf("refusing write through symbolic link %q", candidate)
				}
				linkTarget, rerr := sc.ReadLink(candidate)
				if rerr != nil {
					return "", fmt.Errorf("readlink %q: %w", candidate, rerr)
				}
				var nextBase string
				if path.IsAbs(linkTarget) {
					nextBase = path.Clean(linkTarget)
				} else {
					nextBase = path.Clean(path.Join(prefix, linkTarget))
				}
				rest := append([]string{nextBase}, parts[idx+1:]...)
				curPath = path.Clean(path.Join(rest...))
				restarted = true
				break
			}
			prefix = candidate
		}

		if !restarted {
			return path.Clean(prefix), nil
		}
	}
	return "", fmt.Errorf("too many symbolic link levels resolving %q", absPath)
}

// ResolvePath validates remotePath against policy, resolves remote symlinks,
// and re-validates the resolved path against policy.
func (p *Pool) ResolvePath(ctx context.Context, alias, remotePath string, isWrite bool) (string, error) {
	var resolved string
	err := p.withSFTP(ctx, alias, func(hc *config.HostConfig, sc *sftp.Client) error {
		if err := policy.CheckPath(remotePath, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, isWrite); err != nil {
			return err
		}
		r, err := resolveRemotePath(sc, remotePath, isWrite)
		if err != nil {
			return err
		}
		if err := policy.CheckPath(r, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, isWrite); err != nil {
			return err
		}
		resolved = r
		return nil
	})
	return resolved, err
}

// ReadFile reads a bounded UTF-8 byte range or line range from a remote file via SFTP.
func (p *Pool) ReadFile(ctx context.Context, alias, remotePath string, offset int64, maxBytes, startLine, endLine int) (*ReadFileResult, error) {
	if offset < 0 {
		return nil, fmt.Errorf("offset must be >= 0")
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxReadBytes
	}

	var res *ReadFileResult
	err := p.withSFTP(ctx, alias, func(hc *config.HostConfig, sc *sftp.Client) error {
		if err := policy.CheckPath(remotePath, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, false); err != nil {
			return err
		}
		resolved, err := resolveRemotePath(sc, remotePath, false)
		if err != nil {
			return err
		}
		if err := policy.CheckPath(resolved, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, false); err != nil {
			return err
		}

		info, err := sc.Stat(resolved)
		if err != nil {
			return fmt.Errorf("stat %q: %w", resolved, err)
		}
		if info.IsDir() {
			return fmt.Errorf("%q is a directory (use list_dir)", resolved)
		}

		f, err := sc.Open(resolved)
		if err != nil {
			return fmt.Errorf("open %q: %w", resolved, err)
		}
		defer f.Close()

		if startLine > 0 || endLine > 0 {
			if info.Size() > maxEditFileSize {
				return fmt.Errorf("file size %d exceeds line-range read limit %d (use byte offset/max_bytes)", info.Size(), maxEditFileSize)
			}
			raw, err := io.ReadAll(io.LimitReader(f, maxEditFileSize+1))
			if err != nil {
				return fmt.Errorf("read %q: %w", resolved, err)
			}
			if int64(len(raw)) > maxEditFileSize {
				return fmt.Errorf("file size exceeds line-range read limit %d (use byte offset/max_bytes)", maxEditFileSize)
			}
			sum := sha256.Sum256(raw)
			fileHash := hex.EncodeToString(sum[:])

			lines := strings.Split(string(raw), "\n")
			total := len(lines)
			sLine := startLine
			if sLine <= 0 {
				sLine = 1
			}
			eLine := endLine
			if eLine <= 0 || eLine > total {
				eLine = total
			}
			if sLine > total {
				res = &ReadFileResult{
					Host:       alias,
					Path:       resolved,
					Size:       info.Size(),
					StartLine:  sLine,
					EndLine:    eLine,
					TotalLines: total,
					SHA256:     fileHash,
					EOF:        true,
					Content:    "",
				}
				return nil
			}
			selected := strings.Join(lines[sLine-1:eLine], "\n")
			sanitized, redCount := redact.Secrets(selected)
			bounded, truncated, _ := redact.TruncateHeadTailUTF8(sanitized, maxBytes)
			res = &ReadFileResult{
				Host:          alias,
				Path:          resolved,
				Size:          info.Size(),
				StartLine:     sLine,
				EndLine:       eLine,
				TotalLines:    total,
				SHA256:        fileHash,
				EOF:           eLine >= total && !truncated,
				Content:       bounded,
				BytesRedacted: redCount,
			}
			return nil
		}

		var fileHash string
		if info.Size() <= maxHashFileSize {
			h := sha256.New()
			if _, copyErr := io.Copy(h, f); copyErr == nil {
				fileHash = hex.EncodeToString(h.Sum(nil))
			}
			if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
				return fmt.Errorf("rewind %q: %w", resolved, seekErr)
			}
		}

		if offset > 0 {
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				return fmt.Errorf("seek %q to %d: %w", resolved, offset, err)
			}
		}
		buf := make([]byte, maxBytes)
		n, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("read %q: %w", resolved, err)
		}
		chunk := buf[:n]
		if n == maxBytes {
			chunk = trimPartialTrailingUTF8(chunk)
		}
		nextOffset := offset + int64(len(chunk))
		sanitized, redCount := redact.Secrets(string(chunk))
		res = &ReadFileResult{
			Host:          alias,
			Path:          resolved,
			Size:          info.Size(),
			Offset:        offset,
			NextOffset:    nextOffset,
			EOF:           nextOffset >= info.Size(),
			SHA256:        fileHash,
			Content:       sanitized,
			BytesRedacted: redCount,
		}
		return nil
	})
	return res, err
}

func trimPartialTrailingUTF8(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	// Walk back at most 3 bytes to locate the start of the trailing rune.
	lastStart := len(b) - 1
	for i := 0; i < 3 && lastStart > 0 && !utf8.RuneStart(b[lastStart]); i++ {
		lastStart--
	}
	if !utf8.FullRune(b[lastStart:]) && lastStart > 0 {
		return b[:lastStart]
	}
	return b
}

// ListDir lists directory entries or inspects a single path via SFTP.
func (p *Pool) ListDir(ctx context.Context, alias, remotePath string, maxEntries int) (*ListDirResult, error) {
	if maxEntries <= 0 {
		maxEntries = 200
	}
	if maxEntries > 5000 {
		maxEntries = 5000
	}

	var res *ListDirResult
	err := p.withSFTP(ctx, alias, func(hc *config.HostConfig, sc *sftp.Client) error {
		if err := policy.CheckPath(remotePath, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, false); err != nil {
			return err
		}
		resolved, err := resolveRemotePath(sc, remotePath, false)
		if err != nil {
			return err
		}
		if err := policy.CheckPath(resolved, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, false); err != nil {
			return err
		}

		info, err := sc.Stat(resolved)
		if err != nil {
			return fmt.Errorf("stat %q: %w", resolved, err)
		}

		if !info.IsDir() {
			res = &ListDirResult{
				Host:    alias,
				Path:    resolved,
				Entries: []DirEntry{toDirEntry(resolved, info)},
			}
			return nil
		}

		infos, err := sc.ReadDir(resolved)
		if err != nil {
			return fmt.Errorf("readdir %q: %w", resolved, err)
		}
		sort.Slice(infos, func(i, j int) bool { return infos[i].Name() < infos[j].Name() })

		truncated := false
		if len(infos) > maxEntries {
			infos = infos[:maxEntries]
			truncated = true
		}

		entries := make([]DirEntry, 0, len(infos))
		for _, item := range infos {
			entries = append(entries, toDirEntry(path.Join(resolved, item.Name()), item))
		}
		res = &ListDirResult{
			Host:      alias,
			Path:      resolved,
			Entries:   entries,
			Truncated: truncated,
		}
		return nil
	})
	return res, err
}

func toDirEntry(fullPath string, info os.FileInfo) DirEntry {
	typ := "file"
	if info.IsDir() {
		typ = "directory"
	} else if info.Mode()&os.ModeSymlink != 0 {
		typ = "symlink"
	}
	return DirEntry{
		Name:       info.Name(),
		Path:       fullPath,
		Type:       typ,
		Size:       info.Size(),
		Mode:       fmt.Sprintf("%04o", info.Mode().Perm()),
		ModifiedAt: info.ModTime().UTC().Format(time.RFC3339),
	}
}

// WriteFileAtomic writes content atomically using a temporary file and PosixRename.
func (p *Pool) WriteFileAtomic(ctx context.Context, alias, remotePath, content string, mode os.FileMode, dryRun bool) (*WriteFileResult, error) {
	if len(content) > maxEditFileSize {
		return nil, fmt.Errorf("content size %d exceeds max write size %d", len(content), maxEditFileSize)
	}
	if mode == 0 {
		mode = 0o644
	}

	var res *WriteFileResult
	err := p.withSFTP(ctx, alias, func(hc *config.HostConfig, sc *sftp.Client) error {
		if err := policy.CheckPath(remotePath, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, true); err != nil {
			return err
		}
		resolved, err := resolveRemotePath(sc, remotePath, true)
		if err != nil {
			return err
		}
		if err := policy.CheckPath(resolved, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, true); err != nil {
			return err
		}

		sum := sha256.Sum256([]byte(content))
		newHash := hex.EncodeToString(sum[:])

		existed := false
		oldText := ""
		if info, statErr := sc.Stat(resolved); statErr == nil {
			if info.IsDir() {
				return fmt.Errorf("%q is a directory", resolved)
			}
			existed = true
			if dryRun && info.Size() <= 2*1024*1024 {
				if f, openErr := sc.Open(resolved); openErr == nil {
					if raw, readErr := io.ReadAll(io.LimitReader(f, 2*1024*1024)); readErr == nil {
						oldText = string(raw)
					}
					_ = f.Close()
				}
			}
		}

		diff := ""
		if dryRun {
			diff = unifiedDiff(resolved, oldText, content)
			diff, _ = redact.Secrets(diff)
			diff, _, _ = redact.TruncateHeadTailUTF8(diff, 64*1024)
			res = &WriteFileResult{
				Host:    alias,
				Path:    resolved,
				DryRun:  true,
				Existed: existed,
				Bytes:   len(content),
				SHA256:  newHash,
				Diff:    diff,
			}
			return nil
		}

		if err := writeAtomicSFTP(sc, resolved, []byte(content), mode); err != nil {
			return err
		}

		res = &WriteFileResult{
			Host:    alias,
			Path:    resolved,
			DryRun:  false,
			Existed: existed,
			Bytes:   len(content),
			SHA256:  newHash,
		}
		return nil
	})
	return res, err
}

// PatchFile performs an atomic search/replace edit with optional optimistic SHA-256 verification.
func (p *Pool) PatchFile(ctx context.Context, alias, remotePath, oldText, newText string, replaceAll bool, expectedSHA256 string, dryRun bool) (*PatchFileResult, error) {
	if oldText == "" {
		return nil, fmt.Errorf("old_text cannot be empty")
	}

	var res *PatchFileResult
	err := p.withSFTP(ctx, alias, func(hc *config.HostConfig, sc *sftp.Client) error {
		if err := policy.CheckPath(remotePath, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, true); err != nil {
			return err
		}
		resolved, err := resolveRemotePath(sc, remotePath, true)
		if err != nil {
			return err
		}
		if err := policy.CheckPath(resolved, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, true); err != nil {
			return err
		}

		info, err := sc.Stat(resolved)
		if err != nil {
			return fmt.Errorf("stat %q: %w", resolved, err)
		}
		if info.IsDir() {
			return fmt.Errorf("%q is a directory", resolved)
		}
		if info.Size() > maxEditFileSize {
			return fmt.Errorf("file size %d exceeds max edit size %d", info.Size(), maxEditFileSize)
		}

		f, err := sc.Open(resolved)
		if err != nil {
			return fmt.Errorf("open %q: %w", resolved, err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(f, maxEditFileSize+1))
		_ = f.Close()
		if readErr != nil {
			return fmt.Errorf("read %q: %w", resolved, readErr)
		}
		if int64(len(raw)) > maxEditFileSize {
			return fmt.Errorf("file size exceeds max edit size %d", maxEditFileSize)
		}

		beforeSum := sha256.Sum256(raw)
		beforeHash := hex.EncodeToString(beforeSum[:])
		if expectedSHA256 != "" && !strings.EqualFold(beforeHash, strings.TrimSpace(expectedSHA256)) {
			return fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedSHA256, beforeHash)
		}

		orig := string(raw)
		count := strings.Count(orig, oldText)
		if count == 0 {
			return fmt.Errorf("old_text not found in %q", resolved)
		}
		if count > 1 && !replaceAll {
			return fmt.Errorf("old_text matched %d times in %q (set replace_all=true or provide more context)", count, resolved)
		}

		var updated string
		replacements := 1
		if replaceAll {
			updated = strings.ReplaceAll(orig, oldText, newText)
			replacements = count
		} else {
			updated = strings.Replace(orig, oldText, newText, 1)
		}

		afterSum := sha256.Sum256([]byte(updated))
		afterHash := hex.EncodeToString(afterSum[:])
		diff := unifiedDiff(resolved, orig, updated)
		diff, _ = redact.Secrets(diff)
		diff, _, _ = redact.TruncateHeadTailUTF8(diff, 64*1024)

		if !dryRun && updated != orig {
			mode := info.Mode().Perm()
			if mode == 0 {
				mode = 0o644
			}
			if err := writeAtomicSFTP(sc, resolved, []byte(updated), mode); err != nil {
				return err
			}
		}

		res = &PatchFileResult{
			Host:         alias,
			Path:         resolved,
			DryRun:       dryRun,
			Replacements: replacements,
			BeforeSHA256: beforeHash,
			AfterSHA256:  afterHash,
			Diff:         diff,
		}
		return nil
	})
	return res, err
}

// TransferFile copies a file between the local gateway and a remote host via SFTP with SHA-256 verification.
func (p *Pool) TransferFile(ctx context.Context, alias, direction, localPath, remotePath string) (*TransferResult, error) {
	if direction != "upload" && direction != "download" {
		return nil, fmt.Errorf("invalid direction %q (must be upload or download)", direction)
	}
	if localPath == "" {
		return nil, fmt.Errorf("local_path cannot be empty")
	}
	absLocal, err := filepath.Abs(localPath)
	if err != nil {
		return nil, fmt.Errorf("resolve local_path: %w", err)
	}

	var res *TransferResult
	err = p.withSFTP(ctx, alias, func(hc *config.HostConfig, sc *sftp.Client) error {
		isUpload := direction == "upload"
		if err := policy.CheckPath(remotePath, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, isUpload); err != nil {
			return err
		}
		if err := policy.CheckPath(absLocal, config.TierOps, nil, hc.DeniedPaths, !isUpload); err != nil {
			return fmt.Errorf("local path blocked by policy: %w", err)
		}

		resolvedLocal, err := resolveLocalPath(absLocal, !isUpload)
		if err != nil {
			return fmt.Errorf("local path blocked by policy: %w", err)
		}
		if err := policy.CheckPath(resolvedLocal, config.TierOps, nil, hc.DeniedPaths, !isUpload); err != nil {
			return fmt.Errorf("local path blocked by policy: %w", err)
		}
		if len(p.cfg.Defaults.AllowedLocalPaths) > 0 {
			if err := policy.CheckAllowedRoots(resolvedLocal, p.cfg.Defaults.AllowedLocalPaths); err != nil {
				return fmt.Errorf("local path blocked by policy: %w", err)
			}
		}

		resolvedRemote, err := resolveRemotePath(sc, remotePath, isUpload)
		if err != nil {
			return err
		}
		if err := policy.CheckPath(resolvedRemote, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, isUpload); err != nil {
			return err
		}

		if isUpload {
			n, hashHex, err := uploadAtomic(sc, resolvedLocal, resolvedRemote)
			if err != nil {
				return err
			}
			res = &TransferResult{
				Host:             alias,
				Direction:        direction,
				LocalPath:        resolvedLocal,
				RemotePath:       resolvedRemote,
				BytesTransferred: n,
				SHA256:           hashHex,
			}
			return nil
		}

		n, hashHex, err := downloadAtomic(sc, resolvedRemote, resolvedLocal)
		if err != nil {
			return err
		}
		res = &TransferResult{
			Host:             alias,
			Direction:        direction,
			LocalPath:        resolvedLocal,
			RemotePath:       resolvedRemote,
			BytesTransferred: n,
			SHA256:           hashHex,
		}
		return nil
	})
	return res, err
}

func resolveLocalPath(absLocal string, isWrite bool) (string, error) {
	if !isWrite {
		resolved, err := filepath.EvalSymlinks(absLocal)
		if err != nil {
			return "", fmt.Errorf("resolve local path %q: %w", absLocal, err)
		}
		return filepath.Clean(resolved), nil
	}

	if info, err := os.Lstat(absLocal); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing local write through symbolic link %q", absLocal)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat local path %q: %w", absLocal, err)
	}

	cur := absLocal
	var tail []string
	for {
		_, err := os.Lstat(cur)
		if err == nil {
			realBase, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", fmt.Errorf("resolve local path %q: %w", absLocal, evalErr)
			}
			for i := len(tail) - 1; i >= 0; i-- {
				realBase = filepath.Join(realBase, tail[i])
			}
			return filepath.Clean(realBase), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("stat local path %q: %w", absLocal, err)
		}
		tail = append(tail, filepath.Base(cur))
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return filepath.Clean(absLocal), nil
}

func writeAtomicSFTP(sc *sftp.Client, targetPath string, data []byte, mode os.FileMode) error {
	parent := path.Dir(targetPath)
	if err := sc.MkdirAll(parent); err != nil {
		return fmt.Errorf("mkdir %q: %w", parent, err)
	}
	tmpPath := path.Join(parent, ".mcp-ssh-tmp-"+randomHex(6))
	tf, err := sc.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("create temp %q: %w", tmpPath, err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = tf.Close()
			_ = sc.Remove(tmpPath)
		}
	}()

	if _, err := tf.Write(data); err != nil {
		return fmt.Errorf("write temp %q: %w", tmpPath, err)
	}
	if err := tf.Chmod(mode); err != nil {
		return fmt.Errorf("chmod temp %q: %w", tmpPath, err)
	}
	if err := tf.Close(); err != nil {
		return fmt.Errorf("close temp %q: %w", tmpPath, err)
	}
	if err := sc.PosixRename(tmpPath, targetPath); err != nil {
		return fmt.Errorf("rename %q -> %q: %w", tmpPath, targetPath, err)
	}
	cleanup = false
	return nil
}

func uploadAtomic(sc *sftp.Client, localPath, remotePath string) (int64, string, error) {
	info, err := os.Stat(localPath)
	if err != nil {
		return 0, "", fmt.Errorf("stat local %q: %w", localPath, err)
	}
	if info.IsDir() {
		return 0, "", fmt.Errorf("local path %q is a directory", localPath)
	}
	lf, err := os.Open(localPath)
	if err != nil {
		return 0, "", fmt.Errorf("open local %q: %w", localPath, err)
	}
	defer lf.Close()

	parent := path.Dir(remotePath)
	if err := sc.MkdirAll(parent); err != nil {
		return 0, "", fmt.Errorf("mkdir remote %q: %w", parent, err)
	}
	tmpRemote := path.Join(parent, ".mcp-ssh-tmp-"+randomHex(6))
	rf, err := sc.OpenFile(tmpRemote, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return 0, "", fmt.Errorf("create remote temp %q: %w", tmpRemote, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = rf.Close()
			_ = sc.Remove(tmpRemote)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(rf, io.TeeReader(lf, h))
	if err != nil {
		return 0, "", fmt.Errorf("upload copy: %w", err)
	}
	if perm := info.Mode().Perm(); perm != 0 {
		_ = rf.Chmod(perm)
	}
	if err := rf.Close(); err != nil {
		return 0, "", fmt.Errorf("close remote temp: %w", err)
	}
	if err := sc.PosixRename(tmpRemote, remotePath); err != nil {
		return 0, "", fmt.Errorf("rename remote %q -> %q: %w", tmpRemote, remotePath, err)
	}
	cleanup = false
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func downloadAtomic(sc *sftp.Client, remotePath, localPath string) (int64, string, error) {
	info, err := sc.Stat(remotePath)
	if err != nil {
		return 0, "", fmt.Errorf("stat remote %q: %w", remotePath, err)
	}
	if info.IsDir() {
		return 0, "", fmt.Errorf("remote path %q is a directory", remotePath)
	}
	rf, err := sc.Open(remotePath)
	if err != nil {
		return 0, "", fmt.Errorf("open remote %q: %w", remotePath, err)
	}
	defer rf.Close()

	localDir := filepath.Dir(localPath)
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		return 0, "", fmt.Errorf("mkdir local %q: %w", localDir, err)
	}
	tmpFile, err := os.CreateTemp(localDir, ".mcp-ssh-dl-*")
	if err != nil {
		return 0, "", fmt.Errorf("create local temp: %w", err)
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmpFile.Close()
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(tmpFile, io.TeeReader(rf, h))
	if err != nil {
		return 0, "", fmt.Errorf("download copy: %w", err)
	}
	if perm := info.Mode().Perm(); perm != 0 {
		_ = tmpFile.Chmod(perm)
	}
	if err := tmpFile.Close(); err != nil {
		return 0, "", fmt.Errorf("close local temp: %w", err)
	}
	if err := os.Rename(tmpName, localPath); err != nil {
		return 0, "", fmt.Errorf("rename local %q -> %q: %w", tmpName, localPath, err)
	}
	cleanup = false
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func unifiedDiff(filePath, before, after string) string {
	if before == after {
		return "(no changes)"
	}
	aLines := strings.Split(before, "\n")
	bLines := strings.Split(after, "\n")

	prefix := 0
	for prefix < len(aLines) && prefix < len(bLines) && aLines[prefix] == bLines[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(aLines)-prefix && suffix < len(bLines)-prefix &&
		aLines[len(aLines)-1-suffix] == bLines[len(bLines)-1-suffix] {
		suffix++
	}

	var b strings.Builder
	fmt.Fprintf(&b, "--- a%s\n+++ b%s\n", filePath, filePath)
	ctxStart := prefix - 2
	if ctxStart < 0 {
		ctxStart = 0
	}
	aEnd := len(aLines) - suffix
	bEnd := len(bLines) - suffix
	ctxEndA := aEnd + 2
	if ctxEndA > len(aLines) {
		ctxEndA = len(aLines)
	}
	ctxEndB := bEnd + 2
	if ctxEndB > len(bLines) {
		ctxEndB = len(bLines)
	}

	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", ctxStart+1, ctxEndA-ctxStart, ctxStart+1, ctxEndB-ctxStart)
	for i := ctxStart; i < prefix; i++ {
		b.WriteString(" " + aLines[i] + "\n")
	}
	for i := prefix; i < aEnd; i++ {
		b.WriteString("-" + aLines[i] + "\n")
	}
	for i := prefix; i < bEnd; i++ {
		b.WriteString("+" + bLines[i] + "\n")
	}
	for i := aEnd; i < ctxEndA; i++ {
		b.WriteString(" " + aLines[i] + "\n")
	}
	return b.String()
}
