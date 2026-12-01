package policy

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/ridloabelian/mcp-ssh-server/internal/config"
)

var readOnlyAllowlist = map[string]bool{
	"ls": true, "stat": true, "file": true, "cat": true, "head": true, "tail": true,
	"wc": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "find": true,
	"which": true, "whereis": true, "pwd": true, "whoami": true, "id": true, "groups": true,
	"uname": true, "hostname": true, "uptime": true, "date": true,
	"ps": true, "top": true, "free": true, "vmstat": true, "iostat": true,
	"lscpu": true, "lsblk": true, "lsof": true, "df": true, "du": true, "mount": true,
	"ip": true, "ss": true, "netstat": true, "ifconfig": true, "route": true,
	"ping": true, "traceroute": true, "tracepath": true, "mtr": true,
	"dig": true, "nslookup": true, "host": true,
	"journalctl": true, "dmesg": true, "last": true, "who": true, "w": true,
	"jq": true, "yq": true, "sort": true, "uniq": true, "cut": true, "tr": true, "column": true,
	"awk": true, "sed": true,
	"systemctl": true, "service": true, "docker": true, "podman": true,
	"kubectl": true, "pm2": true, "git": true,
	"sha256sum": true, "md5sum": true, "echo": true, "printf": true,
	"true": true, "false": true,
}

var fileContentCommands = map[string]bool{
	"cat": true, "head": true, "tail": true, "wc": true, "grep": true, "egrep": true,
	"fgrep": true, "rg": true, "stat": true, "file": true, "sed": true, "awk": true,
	"jq": true, "yq": true, "sha256sum": true, "md5sum": true,
	"sort": true, "uniq": true, "cut": true, "diff": true,
}

var pathReadingCommands = map[string]bool{
	"cat": true, "head": true, "tail": true, "wc": true, "grep": true, "egrep": true,
	"fgrep": true, "rg": true, "stat": true, "file": true, "sed": true, "awk": true,
	"jq": true, "yq": true, "sha256sum": true, "md5sum": true, "ls": true, "find": true,
	"sort": true, "uniq": true, "cut": true, "diff": true,
}

var opsBlockedCommands = map[string]bool{
	"shutdown": true, "reboot": true, "poweroff": true, "halt": true,
	"init": true, "telinit": true, "userdel": true, "passwd": true, "chpasswd": true,
	"visudo": true, "usermod": true, "groupdel": true,
}

// EvaluateCommand parses cmd as a Bash AST and validates every statement, redirect,
// command, and argument against the host's risk tier and path policy.
func EvaluateCommand(cmd string, tier config.Tier, allowedPaths, deniedPaths []string) error {
	return evaluateCommandDepth(cmd, tier, allowedPaths, deniedPaths, 0)
}

func evaluateCommandDepth(cmd string, tier config.Tier, allowedPaths, deniedPaths []string, depth int) error {
	if depth > 4 {
		return fmt.Errorf("nested shell command depth exceeded")
	}
	if strings.TrimSpace(cmd) == "" {
		return fmt.Errorf("command cannot be empty")
	}
	if !tier.Valid() {
		return fmt.Errorf("invalid tier %q", tier)
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(cmd), "")
	if err != nil {
		return fmt.Errorf("invalid bash syntax: %w", err)
	}
	if len(file.Stmts) == 0 {
		return fmt.Errorf("command contains no executable statements")
	}

	var policyErr error
	syntax.Walk(file, func(node syntax.Node) bool {
		if policyErr != nil || node == nil {
			return false
		}

		switch n := node.(type) {
		case *syntax.FuncDecl:
			if tier == config.TierReadOnly {
				policyErr = fmt.Errorf("function declarations are not allowed in readonly tier")
				return false
			}
			if isRecursiveFunc(n) {
				policyErr = fmt.Errorf("recursive function / fork bomb pattern is blocked")
				return false
			}

		case *syntax.Stmt:
			if tier == config.TierReadOnly {
				if n.Background || n.Coprocess || n.Disown {
					policyErr = fmt.Errorf("background or coprocess execution is not allowed in readonly tier")
					return false
				}
			}
			for _, r := range n.Redirs {
				if err := validateRedirect(r, tier, allowedPaths, deniedPaths); err != nil {
					policyErr = err
					return false
				}
			}

		case *syntax.CoprocClause:
			if tier == config.TierReadOnly {
				policyErr = fmt.Errorf("coprocess is not allowed in readonly tier")
				return false
			}

		case *syntax.ProcSubst:
			if tier == config.TierReadOnly {
				policyErr = fmt.Errorf("process substitution is not allowed in readonly tier")
				return false
			}

		case *syntax.DeclClause:
			if tier == config.TierReadOnly {
				policyErr = fmt.Errorf("shell declaration (%s) is not allowed in readonly tier", n.Variant.Value)
				return false
			}

		case *syntax.LetClause, *syntax.ArithmCmd:
			if tier == config.TierReadOnly {
				policyErr = fmt.Errorf("arithmetic command is not allowed in readonly tier")
				return false
			}

		case *syntax.CallExpr:
			if err := validateCallExpr(n, tier, allowedPaths, deniedPaths, depth); err != nil {
				policyErr = err
				return false
			}
		}
		return true
	})

	return policyErr
}

func isRecursiveFunc(fn *syntax.FuncDecl) bool {
	if fn.Name == nil {
		return false
	}
	name := fn.Name.Value
	recursive := false
	syntax.Walk(fn.Body, func(node syntax.Node) bool {
		if call, ok := node.(*syntax.CallExpr); ok && len(call.Args) > 0 {
			if txt, static := wordStaticText(call.Args[0]); static && txt == name {
				recursive = true
				return false
			}
		}
		return true
	})
	return recursive
}

func validateRedirect(r *syntax.Redirect, tier config.Tier, allowedPaths, deniedPaths []string) error {
	target, static := wordStaticText(r.Word)

	if tier == config.TierReadOnly {
		switch r.Op {
		case syntax.RdrIn, syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			if r.Op == syntax.RdrIn {
				if !static {
					return fmt.Errorf("dynamic input redirect target is not allowed in readonly tier")
				}
				if err := CheckPath(target, tier, nil, deniedPaths, false); err != nil {
					return err
				}
			}
			return nil
		case syntax.RdrOut:
			// Permit stderr suppression (2>/dev/null).
			if r.N != nil && r.N.Value == "2" && static && target == "/dev/null" {
				return nil
			}
			return fmt.Errorf("output redirection %q is not allowed in readonly tier", r.Op.String())
		case syntax.DplOut:
			// Permit stderr-to-stdout merge (2>&1).
			if r.N != nil && r.N.Value == "2" && static && target == "1" {
				return nil
			}
			return fmt.Errorf("fd redirection %q is not allowed in readonly tier", r.Op.String())
		default:
			return fmt.Errorf("redirection %q is not allowed in readonly tier", r.Op.String())
		}
	}

	// In ops tier, block dynamic file redirects and file redirects into denied or unallowed paths.
	if tier == config.TierOps {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.AppClob,
			syntax.RdrAll, syntax.RdrAllClob, syntax.AppAll, syntax.AppAllClob, syntax.RdrInOut:
			if !static {
				return fmt.Errorf("dynamic output redirection %q is not allowed in ops tier", r.Op.String())
			}
			if target != "" && target != "/dev/null" {
				if err := CheckPath(target, tier, allowedPaths, deniedPaths, true); err != nil {
					return err
				}
			}
		case syntax.RdrIn:
			if !static {
				return fmt.Errorf("dynamic input redirection %q is not allowed in ops tier", r.Op.String())
			}
			if target != "" && target != "/dev/null" {
				if err := CheckPath(target, tier, nil, deniedPaths, false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateCallExpr(call *syntax.CallExpr, tier config.Tier, allowedPaths, deniedPaths []string, depth int) error {
	if tier == config.TierReadOnly && len(call.Assigns) > 0 {
		return fmt.Errorf("inline environment assignments are not allowed in readonly tier")
	}
	if len(call.Args) == 0 {
		if tier == config.TierReadOnly {
			return fmt.Errorf("bare variable assignments are not allowed in readonly tier")
		}
		return nil
	}

	rawCmd, ok := wordStaticText(call.Args[0])
	if !ok || rawCmd == "" {
		if tier == config.TierDev {
			return nil
		}
		return fmt.Errorf("dynamic command name is not allowed in %s tier", tier)
	}

	base := path.Base(rawCmd)
	args := make([]string, len(call.Args)-1)
	argsStatic := make([]bool, len(call.Args)-1)
	argsUnquotedGlob := make([]bool, len(call.Args)-1)
	for i, w := range call.Args[1:] {
		txt, isStatic := wordStaticText(w)
		args[i] = txt
		argsStatic[i] = isStatic
		argsUnquotedGlob[i] = wordHasUnquotedGlob(w)
	}

	// Catastrophic guard applies to ALL tiers (including dev).
	if err := checkCatastrophic(base, args); err != nil {
		return err
	}

	if tier == config.TierDev {
		return nil
	}

	if tier == config.TierOps {
		return validateOpsCall(base, args, argsStatic, allowedPaths, deniedPaths, depth)
	}

	return validateReadOnlyCall(base, args, argsStatic, argsUnquotedGlob, deniedPaths)
}

func checkCatastrophic(base string, args []string) error {
	if base == "mkfs" || strings.HasPrefix(base, "mkfs.") {
		return fmt.Errorf("command %q is blocked by catastrophic guard", base)
	}
	if base == "dd" {
		for _, a := range args {
			if strings.HasPrefix(a, "of=/dev/") && a != "of=/dev/null" {
				return fmt.Errorf("dd writing directly to block/device path %q is blocked", a)
			}
		}
	}
	if base == "rm" {
		for _, a := range args {
			if a == "--no-preserve-root" {
				return fmt.Errorf("rm --no-preserve-root is blocked")
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			clean := path.Clean(a)
			if clean == "/" || clean == "/*" {
				return fmt.Errorf("destructive rm targeting %q is blocked", a)
			}
		}
	}
	return nil
}

func validateOpsCall(base string, args []string, argsStatic []bool, allowedPaths, deniedPaths []string, depth int) error {
	if opsBlockedCommands[base] {
		return fmt.Errorf("command %q is blocked in ops tier", base)
	}

	switch base {
	case "sh", "bash", "dash", "zsh":
		// Inspect inline script if -c, --command, or bundled short flag containing 'c' (e.g. -ec, -lc, -ic) is used.
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--command" && i+1 < len(args) {
				if !argsStatic[i+1] {
					return fmt.Errorf("dynamic shell -c script is blocked in ops tier")
				}
				return evaluateCommandDepth(args[i+1], config.TierOps, allowedPaths, deniedPaths, depth+1)
			}
			if strings.HasPrefix(a, "--command=") {
				if !argsStatic[i] {
					return fmt.Errorf("dynamic shell -c script is blocked in ops tier")
				}
				return evaluateCommandDepth(strings.TrimPrefix(a, "--command="), config.TierOps, allowedPaths, deniedPaths, depth+1)
			}
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c') && i+1 < len(args) {
				if !argsStatic[i+1] {
					return fmt.Errorf("dynamic shell -c script is blocked in ops tier")
				}
				return evaluateCommandDepth(args[i+1], config.TierOps, allowedPaths, deniedPaths, depth+1)
			}
		}
	case "iptables", "ip6tables":
		for _, a := range args {
			if a == "-F" || a == "--flush" || a == "-X" || a == "--delete-chain" {
				return fmt.Errorf("iptables flush/delete-chain (%s) is blocked in ops tier", a)
			}
		}
	case "ufw":
		for _, a := range args {
			if a == "disable" || a == "reset" {
				return fmt.Errorf("ufw %s is blocked in ops tier", a)
			}
		}
	case "chmod", "chown":
		for _, a := range args {
			if !strings.HasPrefix(a, "-") && path.Clean(a) == "/" {
				return fmt.Errorf("%s targeting / is blocked in ops tier", base)
			}
		}
	}

	// Enforce deniedPaths on arguments.
	for i, a := range args {
		if !argsStatic[i] {
			continue
		}
		if pathReadingCommands[base] {
			if err := checkArgPathCandidate(a, config.TierOps, allowedPaths, deniedPaths, false); err != nil {
				return err
			}
		}
		if isMutatingFileCommand(base) {
			if err := checkArgPathCandidate(a, config.TierOps, allowedPaths, deniedPaths, true); err != nil {
				return err
			}
		}
	}
	return nil
}

func isMutatingFileCommand(base string) bool {
	switch base {
	case "rm", "mv", "cp", "mkdir", "rmdir", "touch", "chmod", "chown", "tee", "ln":
		return true
	default:
		return false
	}
}

func validateReadOnlyCall(base string, args []string, argsStatic []bool, argsUnquotedGlob []bool, deniedPaths []string) error {
	if !readOnlyAllowlist[base] {
		return fmt.Errorf("command %q is not in the readonly allowlist", base)
	}

	// Reject dynamic shell variable expansion in file-reading commands and unquoted globs in file-content commands.
	if pathReadingCommands[base] {
		isFileContent := fileContentCommands[base]
		for i, a := range args {
			if !argsStatic[i] {
				return fmt.Errorf("dynamic argument in %q is not allowed in readonly tier", base)
			}
			if isFileContent && !strings.HasPrefix(a, "-") && argsUnquotedGlob[i] {
				return fmt.Errorf("unquoted glob argument %q in %q is not allowed in readonly tier", a, base)
			}
			if err := checkArgPathCandidate(a, config.TierReadOnly, nil, deniedPaths, false); err != nil {
				return err
			}
		}
	}

	switch base {
	case "sed":
		return validateSedReadOnly(args)
	case "awk":
		return validateAwkReadOnly(args)
	case "find":
		return validateFindReadOnly(args)
	case "sort":
		return validateSortReadOnly(args)
	case "rg":
		return validateRgReadOnly(args)
	case "systemctl":
		return validateSystemctlReadOnly(args)
	case "service":
		return validateServiceReadOnly(args)
	case "docker", "podman":
		return validateContainerReadOnly(base, args)
	case "kubectl":
		return validateKubectlReadOnly(args)
	case "pm2":
		return validatePM2ReadOnly(args)
	case "git":
		return validateGitReadOnly(args, deniedPaths)
	case "mount":
		return validateMountReadOnly(args)
	case "ip":
		return validateIPReadOnly(args)
	case "yq":
		for _, a := range args {
			if a == "-i" || strings.HasPrefix(a, "-i") || strings.HasPrefix(a, "--inplace") {
				return fmt.Errorf("yq in-place flag %q is not allowed in readonly tier", a)
			}
		}
	}

	return nil
}

func checkArgPathCandidate(arg string, tier config.Tier, allowedPaths, deniedPaths []string, isWrite bool) error {
	if arg == "" {
		return nil
	}
	if strings.HasPrefix(arg, "-") {
		if idx := strings.IndexByte(arg, '='); idx > 0 {
			val := arg[idx+1:]
			if looksLikePath(val) {
				return CheckPath(val, tier, allowedPaths, deniedPaths, isWrite)
			}
		}
		return nil
	}
	if isWrite || looksLikePath(arg) {
		return CheckPath(arg, tier, allowedPaths, deniedPaths, isWrite)
	}
	return nil
}

func looksLikePath(s string) bool {
	if strings.Contains(s, "/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, ".") {
		return true
	}
	// Catch bare filenames like ".env", "id_ed25519", "secret.key", "cert.pem"
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, ".env") ||
		strings.HasPrefix(lower, "id_rsa") ||
		strings.HasPrefix(lower, "id_ed25519") ||
		strings.HasSuffix(lower, ".pem") ||
		strings.HasSuffix(lower, ".key")
}

var (
	awkSystemRe  = regexp.MustCompile(`(?i)\bsystem\s*\(`)
	awkGetlineRe = regexp.MustCompile(`(?i)\bgetline\b`)
)

func validateSedReadOnly(args []string) error {
	scriptChecked := false
	hasExprFlag := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "-e" || strings.HasPrefix(a, "-e") || strings.HasPrefix(a, "--expression=") {
			hasExprFlag = true
			break
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'e') {
			hasExprFlag = true
			break
		}
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			for j := i + 1; j < len(args); j++ {
				if !hasExprFlag && !scriptChecked {
					if hasDangerousSedCmd(args[j]) {
						return fmt.Errorf("sed write/execute script is not allowed in readonly tier")
					}
					scriptChecked = true
				}
			}
			break
		}
		if a == "--in-place" || strings.HasPrefix(a, "--in-place=") {
			return fmt.Errorf("sed in-place editing (%s) is not allowed in readonly tier", a)
		}
		if a == "--file" || strings.HasPrefix(a, "--file=") {
			return fmt.Errorf("sed script file flag (%s) is not allowed in readonly tier", a)
		}
		if strings.HasPrefix(a, "--expression=") {
			if hasDangerousSedCmd(strings.TrimPrefix(a, "--expression=")) {
				return fmt.Errorf("sed write/execute script is not allowed in readonly tier")
			}
			scriptChecked = true
			continue
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			cluster := a[1:]
			for k := 0; k < len(cluster); k++ {
				switch cluster[k] {
				case 'i':
					return fmt.Errorf("sed in-place editing (%s) is not allowed in readonly tier", a)
				case 'f':
					return fmt.Errorf("sed script file flag (%s) is not allowed in readonly tier", a)
				case 'e':
					script := cluster[k+1:]
					if script == "" {
						if i+1 >= len(args) {
							return fmt.Errorf("sed -e missing script argument")
						}
						i++
						script = args[i]
					}
					if hasDangerousSedCmd(script) {
						return fmt.Errorf("sed write/execute script is not allowed in readonly tier")
					}
					scriptChecked = true
					k = len(cluster) // rest of cluster consumed as script
				case 'l':
					k = len(cluster) // rest of cluster may be line length digits
				}
			}
			continue
		}
		if !hasExprFlag && !scriptChecked {
			if hasDangerousSedCmd(a) {
				return fmt.Errorf("sed write/execute script is not allowed in readonly tier")
			}
			scriptChecked = true
		}
	}
	return nil
}

func hasDangerousSedCmd(script string) bool {
	if hasDangerousSedSubstFlag(script) {
		return true
	}
	i := 0
	for i < len(script) {
		// Skip whitespace and command separators.
		for i < len(script) && (script[i] == ' ' || script[i] == '\t' || script[i] == '\n' || script[i] == ';' || script[i] == '{' || script[i] == '}') {
			i++
		}
		if i >= len(script) {
			break
		}
		if script[i] == '#' {
			for i < len(script) && script[i] != '\n' {
				i++
			}
			continue
		}
		// Skip optional sed addresses (numbers, $, +, ,, whitespace, !, /regex/, \XregexX).
		i = skipSedAddresses(script, i)
		for i < len(script) && (script[i] == ' ' || script[i] == '\t') {
			i++
		}
		if i >= len(script) {
			break
		}
		cmdChar := script[i]
		if cmdChar == 'w' || cmdChar == 'W' || cmdChar == 'e' || cmdChar == 'E' {
			return true
		}
		if cmdChar == 's' || cmdChar == 'y' {
			i = skipSedDelimited(script, i+1, cmdChar == 's')
			continue
		}
		// Advance to next separator.
		for i < len(script) && script[i] != ';' && script[i] != '\n' && script[i] != '{' && script[i] != '}' {
			i++
		}
	}
	return false
}

func skipSedAddresses(script string, i int) int {
	for i < len(script) {
		ch := script[i]
		if (ch >= '0' && ch <= '9') || ch == '$' || ch == '+' || ch == ',' || ch == ' ' || ch == '\t' || ch == '!' {
			i++
			continue
		}
		if ch == '/' {
			i = skipUntilUnescaped(script, i+1, '/')
			continue
		}
		if ch == '\\' && i+1 < len(script) && script[i+1] != '\n' {
			delim := script[i+1]
			i = skipUntilUnescaped(script, i+2, delim)
			continue
		}
		break
	}
	return i
}

func skipUntilUnescaped(s string, i int, delim byte) int {
	escaped := false
	for i < len(s) {
		if escaped {
			escaped = false
			i++
			continue
		}
		if s[i] == '\\' {
			escaped = true
			i++
			continue
		}
		if s[i] == delim {
			return i + 1
		}
		i++
	}
	return i
}

func skipSedDelimited(s string, i int, isSubst bool) int {
	if i >= len(s) || s[i] == ' ' || s[i] == '\t' || s[i] == '\n' {
		return i
	}
	delim := s[i]
	i = skipUntilUnescaped(s, i+1, delim) // pattern
	i = skipUntilUnescaped(s, i, delim)   // replacement
	if isSubst {
		for i < len(s) && s[i] != ';' && s[i] != '\n' && s[i] != '}' {
			i++
		}
	}
	return i
}

func hasDangerousSedSubstFlag(script string) bool {
	// Check s<delim>pattern<delim>replacement<delim>flags for 'e' or 'w' flags.
	for i := 0; i < len(script); i++ {
		if script[i] != 's' || i+1 >= len(script) {
			continue
		}
		if i > 0 && script[i-1] != ';' && script[i-1] != '\n' && script[i-1] != ' ' && script[i-1] != '\t' && script[i-1] != '{' {
			continue
		}
		delim := script[i+1]
		if delim == ' ' || delim == '\t' || delim == '\n' {
			continue
		}
		count := 0
		escaped := false
		j := i + 2
		for ; j < len(script); j++ {
			if escaped {
				escaped = false
				continue
			}
			if script[j] == '\\' {
				escaped = true
				continue
			}
			if script[j] == delim {
				count++
				if count == 2 {
					j++
					break
				}
			}
		}
		if count == 2 {
			for ; j < len(script); j++ {
				ch := script[j]
				if ch == ';' || ch == '\n' || ch == '}' {
					break
				}
				if ch == 'e' || ch == 'E' || ch == 'w' || ch == 'W' {
					return true
				}
			}
		}
	}
	return false
}

func validateAwkReadOnly(args []string) error {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "-v" {
			i++
			continue
		}
		if a == "--include" || strings.HasPrefix(a, "--include=") ||
			a == "--file" || strings.HasPrefix(a, "--file=") ||
			a == "--load" || strings.HasPrefix(a, "--load=") ||
			a == "--exec" || strings.HasPrefix(a, "--exec=") {
			return fmt.Errorf("awk flag %q is not allowed in readonly tier", a)
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && !strings.HasPrefix(a, "-F") && !strings.HasPrefix(a, "-v") {
			for _, ch := range a[1:] {
				switch ch {
				case 'i', 'f', 'l', 'E':
					return fmt.Errorf("awk flag %q is not allowed in readonly tier", a)
				}
			}
		}
		if awkSystemRe.MatchString(a) || awkGetlineRe.MatchString(a) ||
			strings.Contains(a, ">") || strings.Contains(a, "|") {
			return fmt.Errorf("awk script contains disallowed side-effect operator in readonly tier")
		}
	}
	return nil
}

func validateSortReadOnly(args []string) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--output" || strings.HasPrefix(a, "--output=") ||
			a == "--compress-program" || strings.HasPrefix(a, "--compress-program=") {
			return fmt.Errorf("sort flag %q is not allowed in readonly tier", a)
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") {
			for _, ch := range a[1:] {
				if ch == 'o' {
					return fmt.Errorf("sort output flag %q is not allowed in readonly tier", a)
				}
			}
		}
	}
	return nil
}

func validateRgReadOnly(args []string) error {
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--pre" || strings.HasPrefix(a, "--pre=") {
			return fmt.Errorf("rg preprocessor flag %q is not allowed in readonly tier", a)
		}
	}
	return nil
}

func validateFindReadOnly(args []string) error {
	for _, a := range args {
		switch a {
		case "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls":
			return fmt.Errorf("find action %q is not allowed in readonly tier", a)
		}
	}
	return nil
}

func validateSystemctlReadOnly(args []string) error {
	allowed := map[string]bool{
		"status": true, "show": true, "list-units": true, "list-unit-files": true,
		"list-timers": true, "list-sockets": true, "is-active": true,
		"is-enabled": true, "is-failed": true, "cat": true,
	}
	sub := firstPositional(args, map[string]bool{"-n": true, "--lines": true, "-t": true, "--type": true, "-p": true, "--property": true, "--state": true, "-H": true, "--host": true})
	if !allowed[sub] {
		return fmt.Errorf("systemctl subcommand %q is not allowed in readonly tier", sub)
	}
	return nil
}

func validateServiceReadOnly(args []string) error {
	if len(args) == 1 && args[0] == "--status-all" {
		return nil
	}
	if len(args) == 2 && !strings.HasPrefix(args[0], "-") && args[1] == "status" {
		return nil
	}
	return fmt.Errorf("only 'service --status-all' or 'service <unit> status' is allowed in readonly tier")
}

func validateContainerReadOnly(cmd string, args []string) error {
	single := map[string]bool{
		"ps": true, "images": true, "inspect": true, "logs": true,
		"stats": true, "top": true, "version": true, "info": true,
	}
	twoWord := map[string]map[string]bool{
		"network":   {"ls": true, "inspect": true},
		"volume":    {"ls": true, "inspect": true},
		"compose":   {"ps": true, "logs": true, "config": true},
		"container": {"ls": true, "logs": true, "inspect": true, "top": true, "stats": true},
		"image":     {"ls": true, "inspect": true, "history": true},
	}
	pos := allPositionals(args, map[string]bool{"-H": true, "--host": true, "-c": true, "--context": true, "--log-level": true})
	if len(pos) == 0 {
		return fmt.Errorf("%s subcommand is required in readonly tier", cmd)
	}
	if single[pos[0]] {
		return nil
	}
	if subMap, ok := twoWord[pos[0]]; ok && len(pos) >= 2 && subMap[pos[1]] {
		return nil
	}
	return fmt.Errorf("%s subcommand %q is not allowed in readonly tier", cmd, strings.Join(pos, " "))
}

func validateKubectlReadOnly(args []string) error {
	allowed := map[string]bool{
		"get": true, "describe": true, "logs": true, "top": true,
		"version": true, "cluster-info": true, "api-resources": true, "events": true,
	}
	sub := firstPositional(args, map[string]bool{"-n": true, "--namespace": true, "--context": true, "--kubeconfig": true, "-o": true, "--output": true})
	if !allowed[sub] {
		return fmt.Errorf("kubectl subcommand %q is not allowed in readonly tier", sub)
	}
	return nil
}

func validatePM2ReadOnly(args []string) error {
	allowed := map[string]bool{
		"list": true, "ls": true, "status": true, "jlist": true,
		"prettylist": true, "describe": true, "show": true,
	}
	sub := firstPositional(args, nil)
	if !allowed[sub] {
		return fmt.Errorf("pm2 subcommand %q is not allowed in readonly tier", sub)
	}
	return nil
}

func validateGitReadOnly(args []string, deniedPaths []string) error {
	for _, a := range args {
		if a == "--ext-diff" || a == "--output" || strings.HasPrefix(a, "--output=") ||
			a == "--config-env" || strings.HasPrefix(a, "--config-env=") ||
			a == "--exec-path" || strings.HasPrefix(a, "--exec-path=") ||
			a == "--paginate" ||
			a == "--upload-pack" || strings.HasPrefix(a, "--upload-pack=") ||
			a == "--receive-pack" || strings.HasPrefix(a, "--receive-pack=") {
			return fmt.Errorf("git flag %q is not allowed in readonly tier", a)
		}
	}

	// Inspect global flags up to the git subcommand, plus check -C / --git-dir / --work-tree paths.
	pos := allPositionals(args, map[string]bool{"-C": true, "--git-dir": true, "--work-tree": true})
	if len(pos) == 0 {
		return fmt.Errorf("git subcommand is required in readonly tier")
	}
	sub := pos[0]
	beforeSub := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		if beforeSub && a == sub {
			beforeSub = false
		}
		if beforeSub {
			if a == "-c" || strings.HasPrefix(a, "-c") {
				return fmt.Errorf("git config override %q is not allowed in readonly tier", a)
			}
			if a == "-p" {
				return fmt.Errorf("git global flag %q is not allowed in readonly tier", a)
			}
		}
		if a == "-C" && i+1 < len(args) {
			if err := CheckPath(args[i+1], config.TierReadOnly, nil, deniedPaths, false); err != nil {
				return err
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			if err := CheckPath(a[2:], config.TierReadOnly, nil, deniedPaths, false); err != nil {
				return err
			}
			continue
		}
		if (a == "--git-dir" || a == "--work-tree") && i+1 < len(args) {
			if err := CheckPath(args[i+1], config.TierReadOnly, nil, deniedPaths, false); err != nil {
				return err
			}
			i++
			continue
		}
		if err := checkArgPathCandidate(a, config.TierReadOnly, nil, deniedPaths, false); err != nil {
			return err
		}
	}
	switch sub {
	case "status", "log", "diff", "show", "rev-parse", "ls-files", "blame":
		return nil
	case "remote":
		if len(pos) == 1 || pos[1] == "-v" || pos[1] == "show" {
			return nil
		}
		return fmt.Errorf("git remote subcommand %q is not allowed in readonly tier", pos[1])
	case "branch":
		for _, a := range args {
			switch a {
			case "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy", "--set-upstream-to", "--unset-upstream", "-f", "--force":
				return fmt.Errorf("git branch mutation flag %q is not allowed in readonly tier", a)
			}
		}
		return nil
	case "tag":
		for _, a := range args {
			if a == "-d" || a == "--delete" || a == "-a" || a == "-s" || a == "-f" {
				return fmt.Errorf("git tag mutation flag %q is not allowed in readonly tier", a)
			}
		}
		if len(pos) > 1 {
			// Only allow listing with -l/--list
			hasList := false
			for _, a := range args {
				if a == "-l" || a == "--list" {
					hasList = true
				}
			}
			if !hasList {
				return fmt.Errorf("git tag creation is not allowed in readonly tier")
			}
		}
		return nil
	default:
		return fmt.Errorf("git subcommand %q is not allowed in readonly tier", sub)
	}
}

func validateMountReadOnly(args []string) error {
	pos := allPositionals(args, map[string]bool{"-t": true, "--types": true})
	if len(pos) > 0 {
		return fmt.Errorf("mount with target/device arguments is not allowed in readonly tier")
	}
	return nil
}

func validateIPReadOnly(args []string) error {
	pos := allPositionals(args, map[string]bool{"-n": true, "-netns": true, "-N": true})
	if len(pos) == 0 {
		return fmt.Errorf("ip object (addr/route/link/neigh/rule) is required")
	}
	objAllowed := map[string]bool{
		"addr": true, "address": true, "a": true,
		"route": true, "r": true,
		"link": true, "l": true,
		"neigh": true, "neighbour": true, "n": true,
		"rule": true,
	}
	if !objAllowed[pos[0]] {
		return fmt.Errorf("ip object %q is not allowed in readonly tier", pos[0])
	}
	if len(pos) >= 2 {
		switch pos[1] {
		case "show", "list", "lst", "ls", "get":
			return nil
		default:
			return fmt.Errorf("ip action %q %q is not allowed in readonly tier", pos[0], pos[1])
		}
	}
	return nil
}

func firstPositional(args []string, flagsWithVal map[string]bool) string {
	pos := allPositionals(args, flagsWithVal)
	if len(pos) == 0 {
		return ""
	}
	return pos[0]
}

func allPositionals(args []string, flagsWithVal map[string]bool) []string {
	var pos []string
	skipNext := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && flagsWithVal != nil && flagsWithVal[a] {
				skipNext = true
			}
			continue
		}
		pos = append(pos, a)
	}
	return pos
}

func wordHasUnquotedGlob(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, part := range w.Parts {
		if lit, ok := part.(*syntax.Lit); ok {
			if strings.ContainsAny(lit.Value, "*?[") {
				return true
			}
		}
	}
	return false
}

func wordStaticText(w *syntax.Word) (string, bool) {
	if w == nil || len(w.Parts) == 0 {
		return "", true
	}
	var buf bytes.Buffer
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			buf.WriteString(p.Value)
		case *syntax.SglQuoted:
			buf.WriteString(p.Value)
		case *syntax.DblQuoted:
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", false
				}
				buf.WriteString(lit.Value)
			}
		default:
			return "", false
		}
	}
	return buf.String(), true
}
