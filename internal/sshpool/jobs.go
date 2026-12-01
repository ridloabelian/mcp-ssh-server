package sshpool

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pkg/sftp"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
	"github.com/ridloabelian/mcp-ssh-server/internal/policy"
	"github.com/ridloabelian/mcp-ssh-server/internal/redact"
)

var validJobIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{4,64}$`)

// JobStatus describes the state and incremental output of a remote background job.
type JobStatus struct {
	Host          string `json:"host"`
	JobID         string `json:"job_id"`
	PID           int    `json:"pid,omitempty"`
	Running       bool   `json:"running"`
	ExitCode      *int   `json:"exit_code,omitempty"`
	Cursor        int64  `json:"cursor"`
	NextCursor    int64  `json:"next_cursor"`
	Output        string `json:"output,omitempty"`
	BytesRedacted int    `json:"bytes_redacted,omitempty"`
}

// StartJob starts a detached POSIX background job on alias after running policy checks.
func (p *Pool) StartJob(ctx context.Context, alias, command, workdir string) (*JobStatus, error) {
	hc, err := p.HostConfig(alias)
	if err != nil {
		return nil, err
	}
	if hc.Tier == config.TierReadOnly {
		return nil, fmt.Errorf("policy denied: starting background jobs is not allowed in %q tier", hc.Tier)
	}
	if err := policy.EvaluateCommand(command, hc.Tier, hc.AllowedPaths, hc.DeniedPaths); err != nil {
		return nil, fmt.Errorf("policy rejected background job: %w", err)
	}
	if workdir != "" {
		if err := policy.CheckPath(workdir, hc.Tier, hc.AllowedPaths, hc.DeniedPaths, false); err != nil {
			return nil, fmt.Errorf("invalid workdir: %w", err)
		}
	}

	fullCmd := command
	if workdir != "" {
		fullCmd = "cd " + shellQuote(workdir) + " && " + command
	}
	jobID := "job-" + randomHex(6)
	encoded := base64.StdEncoding.EncodeToString([]byte(fullCmd))

	launchScript := fmt.Sprintf(`set -eu
BASE="/tmp/.mcp-ssh-jobs-$(id -u)"
DIR="$BASE/%s"
mkdir -p "$DIR"
chmod 700 "$BASE" "$DIR"
printf '%%s' %s | (base64 -d 2>/dev/null || base64 -D) > "$DIR/cmd.sh"
chmod 700 "$DIR/cmd.sh"
if command -v setsid >/dev/null 2>&1; then
  nohup setsid sh -c 'sh "$1" >"$2" 2>&1; printf "%%s\n" "$?" >"$3"' _ "$DIR/cmd.sh" "$DIR/out.log" "$DIR/exit_code" </dev/null >/dev/null 2>&1 &
else
  nohup sh -c 'sh "$1" >"$2" 2>&1; printf "%%s\n" "$?" >"$3"' _ "$DIR/cmd.sh" "$DIR/out.log" "$DIR/exit_code" </dev/null >/dev/null 2>&1 &
fi
printf '%%s\n' "$!" > "$DIR/pid"
printf '%%s\n' "$!"`, jobID, shellQuote(encoded))

	res, err := p.Exec(ctx, alias, launchScript, "", 15, 8192)
	if err != nil {
		return nil, fmt.Errorf("launch background job: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("launch background job exited %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(res.Stdout))

	return &JobStatus{
		Host:    alias,
		JobID:   jobID,
		PID:     pid,
		Running: true,
		Cursor:  0,
	}, nil
}

// ReadJob reads incremental output from a background job starting at cursor byte offset.
func (p *Pool) ReadJob(ctx context.Context, alias, jobID string, cursor int64, maxBytes int) (*JobStatus, error) {
	if !validJobIDRe.MatchString(jobID) {
		return nil, fmt.Errorf("invalid job_id %q", jobID)
	}
	if cursor < 0 {
		cursor = 0
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxReadBytes
	}

	jobDir, err := p.resolveJobDir(ctx, alias, jobID)
	if err != nil {
		return nil, err
	}

	var status *JobStatus
	err = p.withSFTP(ctx, alias, func(_ *config.HostConfig, sc *sftp.Client) error {
		if _, statErr := sc.Stat(jobDir); statErr != nil {
			return fmt.Errorf("job %q not found on %s", jobID, alias)
		}

		pid := readSFTPInt(sc, path.Join(jobDir, "pid"))
		exitCodePtr := readSFTPIntPtr(sc, path.Join(jobDir, "exit_code"))

		logPath := path.Join(jobDir, "out.log")
		var chunk []byte
		nextCursor := cursor
		if f, openErr := sc.Open(logPath); openErr == nil {
			defer f.Close()
			if cursor > 0 {
				_, _ = f.Seek(cursor, io.SeekStart)
			}
			buf := make([]byte, maxBytes)
			n, rErr := io.ReadFull(f, buf)
			if rErr == nil || errors.Is(rErr, io.EOF) || errors.Is(rErr, io.ErrUnexpectedEOF) {
				chunk = buf[:n]
				if n == maxBytes {
					chunk = trimPartialTrailingUTF8(chunk)
				}
				nextCursor = cursor + int64(len(chunk))
			}
		}

		sanitized, redCount := redact.Secrets(string(chunk))
		status = &JobStatus{
			Host:          alias,
			JobID:         jobID,
			PID:           pid,
			Running:       exitCodePtr == nil,
			ExitCode:      exitCodePtr,
			Cursor:        cursor,
			NextCursor:    nextCursor,
			Output:        sanitized,
			BytesRedacted: redCount,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Double-check process liveness if exit_code hasn't been written yet.
	if status.Running && status.PID > 0 {
		status.Running = p.isRemotePIDAlive(ctx, alias, status.PID)
	}
	return status, nil
}

// KillJob terminates a detached background job via SIGTERM or SIGKILL.
func (p *Pool) KillJob(ctx context.Context, alias, jobID string, force bool) (*JobStatus, error) {
	hc, err := p.HostConfig(alias)
	if err != nil {
		return nil, err
	}
	if hc.Tier == config.TierReadOnly {
		return nil, fmt.Errorf("policy denied: killing background jobs is not allowed in %q tier", hc.Tier)
	}
	if !validJobIDRe.MatchString(jobID) {
		return nil, fmt.Errorf("invalid job_id %q", jobID)
	}
	jobDir, err := p.resolveJobDir(ctx, alias, jobID)
	if err != nil {
		return nil, err
	}

	var pid int
	var exitCodePtr *int
	err = p.withSFTP(ctx, alias, func(_ *config.HostConfig, sc *sftp.Client) error {
		if _, statErr := sc.Stat(jobDir); statErr != nil {
			return fmt.Errorf("job %q not found on %s", jobID, alias)
		}
		pid = readSFTPInt(sc, path.Join(jobDir, "pid"))
		exitCodePtr = readSFTPIntPtr(sc, path.Join(jobDir, "exit_code"))
		return nil
	})
	if err != nil {
		return nil, err
	}

	if pid > 0 && exitCodePtr == nil {
		sig := "TERM"
		if force {
			sig = "KILL"
		}
		killCmd := fmt.Sprintf("kill -%s -%d 2>/dev/null || kill -%s %d 2>/dev/null || true", sig, pid, sig, pid)
		if _, err := p.Exec(ctx, alias, killCmd, "", 10, 4096); err != nil {
			return nil, err
		}
	}

	return &JobStatus{
		Host:     alias,
		JobID:    jobID,
		PID:      pid,
		Running:  false,
		ExitCode: exitCodePtr,
	}, nil
}

// ListJobs lists all recorded background jobs on alias.
func (p *Pool) ListJobs(ctx context.Context, alias string) ([]JobStatus, error) {
	baseDir, err := p.resolveJobBaseDir(ctx, alias)
	if err != nil {
		return nil, err
	}

	jobs := make([]JobStatus, 0)
	err = p.withSFTP(ctx, alias, func(_ *config.HostConfig, sc *sftp.Client) error {
		infos, readErr := sc.ReadDir(baseDir)
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				return nil
			}
			return readErr
		}
		sort.Slice(infos, func(i, j int) bool { return infos[i].Name() < infos[j].Name() })
		for _, info := range infos {
			if !info.IsDir() || !validJobIDRe.MatchString(info.Name()) {
				continue
			}
			jDir := path.Join(baseDir, info.Name())
			pid := readSFTPInt(sc, path.Join(jDir, "pid"))
			exitCodePtr := readSFTPIntPtr(sc, path.Join(jDir, "exit_code"))
			jobs = append(jobs, JobStatus{
				Host:     alias,
				JobID:    info.Name(),
				PID:      pid,
				Running:  exitCodePtr == nil,
				ExitCode: exitCodePtr,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	for i := range jobs {
		if jobs[i].Running && jobs[i].PID > 0 {
			jobs[i].Running = p.isRemotePIDAlive(ctx, alias, jobs[i].PID)
		}
	}
	return jobs, nil
}

func (p *Pool) resolveJobBaseDir(ctx context.Context, alias string) (string, error) {
	res, err := p.Exec(ctx, alias, "id -u", "", 10, 1024)
	if err != nil {
		return "", fmt.Errorf("resolve remote uid: %w", err)
	}
	uid := strings.TrimSpace(res.Stdout)
	if _, convErr := strconv.Atoi(uid); convErr != nil {
		return "", fmt.Errorf("unexpected remote uid %q", uid)
	}
	return "/tmp/.mcp-ssh-jobs-" + uid, nil
}

func (p *Pool) resolveJobDir(ctx context.Context, alias, jobID string) (string, error) {
	base, err := p.resolveJobBaseDir(ctx, alias)
	if err != nil {
		return "", err
	}
	return path.Join(base, jobID), nil
}

func (p *Pool) isRemotePIDAlive(ctx context.Context, alias string, pid int) bool {
	res, err := p.Exec(ctx, alias, fmt.Sprintf("kill -0 %d 2>/dev/null && echo alive || echo dead", pid), "", 5, 1024)
	if err != nil {
		return false
	}
	return strings.TrimSpace(res.Stdout) == "alive"
}

func readSFTPInt(sc *sftp.Client, filePath string) int {
	ptr := readSFTPIntPtr(sc, filePath)
	if ptr == nil {
		return 0
	}
	return *ptr
}

func readSFTPIntPtr(sc *sftp.Client, filePath string) *int {
	f, err := sc.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return nil
	}
	val, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil
	}
	return &val
}
