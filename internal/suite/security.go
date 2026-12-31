package suite

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/bonjoski/kit/safehttp"
)

// IsRestrictedRemoteIP returns true if ip belongs to loopback, private, link-local,
// CGNAT (100.64.0.0/10), NAT64 (64:ff9b::/96), benchmarking, documentation, multicast,
// non-2000::/3 IPv6, or unspecified ranges via bonjoski/kit/safehttp.
func IsRestrictedRemoteIP(ip netip.Addr) bool {
	return safehttp.IsBlockedAddr(ip)
}

// IsExplicitLoopbackHost reports whether host is literally localhost, 127.0.0.1/8, or ::1.
func IsExplicitLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return safehttp.IsLoopbackAddr(ip)
	}
	return false
}

type flagPolicy struct {
	boolFlags  map[string]bool
	valueFlags map[string]bool
}

var (
	goSubcommandPolicies = map[string]flagPolicy{
		"test": {
			boolFlags: map[string]bool{
				"race": true, "v": true, "short": true, "cover": true, "json": true,
				"failfast": true, "benchmem": true, "x": false,
			},
			valueFlags: map[string]bool{
				"count": true, "run": true, "skip": true, "timeout": true, "tags": true,
				"parallel": true, "mod": true, "bench": true, "benchtime": true, "p": true,
			},
		},
		"vet": {
			boolFlags:  map[string]bool{"v": true, "json": true},
			valueFlags: map[string]bool{"tags": true, "mod": true},
		},
		"build": {
			boolFlags:  map[string]bool{"race": true, "v": true, "trimpath": true},
			valueFlags: map[string]bool{"tags": true, "mod": true, "p": true},
		},
	}

	pytestFlagPolicy = flagPolicy{
		boolFlags:  map[string]bool{"q": true, "v": true, "vv": true, "x": true, "s": true, "disable-warnings": true, "no-header": true},
		valueFlags: map[string]bool{"k": true, "m": true, "tb": true, "maxfail": true},
	}

	cargoFlagPolicy = flagPolicy{
		boolFlags: map[string]bool{
			"q": true, "quiet": true, "v": true, "verbose": true, "lib": true, "bins": true,
			"tests": true, "all-targets": true, "workspace": true, "offline": true, "locked": true, "frozen": true,
		},
		valueFlags: map[string]bool{"p": true, "package": true, "test": true, "features": true},
	}

	genericSafeTestPolicy = flagPolicy{
		boolFlags:  map[string]bool{"q": true, "quiet": true, "v": true, "verbose": true, "run": true, "noEmit": true, "watch": false},
		valueFlags: map[string]bool{"t": true, "testNamePattern": true, "select": true, "ignore": true},
	}
)

// ValidateGraderCommand enforces a strict default-deny per-binary subcommand and flag allowlist.
func ValidateGraderCommand(argv []string) error {
	if len(argv) == 0 {
		return errors.New("allowlisted_cmd must be non-empty")
	}
	bin := argv[0]
	if strings.ContainsAny(bin, `/\`+"\x00") || !bareBinRe.MatchString(bin) {
		return fmt.Errorf("grader binary %q must be a bare allowlisted executable name without path separators", bin)
	}
	lowerBin := strings.ToLower(bin)
	if !AllowedGraderBinaries[lowerBin] {
		return fmt.Errorf("grader binary %q is not in default-deny allowlist (shell interpreters are forbidden)", bin)
	}
	for i, arg := range argv {
		if strings.ContainsRune(arg, '\x00') || hasControlChars(arg) {
			return fmt.Errorf("grader argv[%d] contains forbidden control characters", i)
		}
	}

	switch lowerBin {
	case "true", "false":
		if len(argv) != 1 {
			return fmt.Errorf("%s grader accepts no arguments", lowerBin)
		}
		return nil

	case "go":
		if len(argv) < 2 {
			return errors.New("go grader requires subcommand 'test', 'vet', or 'build'")
		}
		pol, ok := goSubcommandPolicies[argv[1]]
		if !ok {
			return fmt.Errorf("go subcommand %q is forbidden (allowed: test, vet, build)", argv[1])
		}
		return validateFlagsStrict("go "+argv[1], argv[2:], pol, false)

	case "python3":
		if len(argv) < 3 || argv[1] != "-m" || (argv[2] != "pytest" && argv[2] != "unittest") {
			return errors.New("python3 grader is strictly restricted to 'python3 -m pytest ...' or 'python3 -m unittest ...'")
		}
		return validateFlagsStrict("python3 -m "+argv[2], argv[3:], pytestFlagPolicy, false)

	case "pytest":
		return validateFlagsStrict("pytest", argv[1:], pytestFlagPolicy, false)

	case "cargo":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "check" && argv[1] != "clippy") {
			return errors.New("cargo grader is strictly restricted to 'cargo test', 'cargo check', or 'cargo clippy'")
		}
		return validateFlagsStrict("cargo "+argv[1], argv[2:], cargoFlagPolicy, argv[1] == "test")

	case "npm", "pnpm", "yarn":
		if len(argv) < 2 || argv[1] != "test" {
			return fmt.Errorf("%s grader is strictly restricted to '%s test'", lowerBin, lowerBin)
		}
		return validateFlagsStrict(lowerBin+" test", argv[2:], flagPolicy{
			boolFlags: map[string]bool{"silent": true, "s": true},
		}, false)

	case "ruff":
		if len(argv) < 2 || argv[1] != "check" {
			return errors.New("ruff grader is strictly restricted to 'ruff check ...'")
		}
		return validateFlagsStrict("ruff check", argv[2:], genericSafeTestPolicy, false)

	case "golangci-lint":
		if len(argv) < 2 || argv[1] != "run" {
			return errors.New("golangci-lint grader is strictly restricted to 'golangci-lint run ...'")
		}
		return validateFlagsStrict("golangci-lint run", argv[2:], flagPolicy{
			boolFlags:  map[string]bool{"v": true, "fast": true},
			valueFlags: map[string]bool{"timeout": true},
		}, false)

	case "swift", "zig", "dotnet":
		if len(argv) < 2 || (argv[1] != "test" && argv[1] != "build") {
			return fmt.Errorf("%s grader is strictly restricted to '%s test' or '%s build'", lowerBin, lowerBin, lowerBin)
		}
		return validateFlagsStrict(lowerBin+" "+argv[1], argv[2:], flagPolicy{
			boolFlags: map[string]bool{"v": true, "quiet": true},
		}, false)

	case "jest", "vitest", "tsc", "ctest":
		return validateFlagsStrict(lowerBin, argv[1:], genericSafeTestPolicy, false)

	default:
		return fmt.Errorf("grader binary %q has no strict argument policy", bin)
	}
}

func validateFlagsStrict(label string, args []string, pol flagPolicy, allowDoubleDash bool) error {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if !allowDoubleDash {
				return fmt.Errorf("%s does not permit '--' pass-through arguments", label)
			}
			// Only safe non-exec positional filters permitted after '--' (e.g. cargo test -- --nocapture).
			for _, tail := range args[i+1:] {
				if tail == "--nocapture" {
					continue
				}
				if strings.HasPrefix(tail, "-") {
					return fmt.Errorf("%s disallowed pass-through flag %q", label, tail)
				}
				if err := validatePositionalTarget(label, tail); err != nil {
					return err
				}
			}
			return nil
		}
		if !strings.HasPrefix(arg, "-") {
			if err := validatePositionalTarget(label, arg); err != nil {
				return err
			}
			continue
		}

		// Strip 1 or 2 leading dashes.
		trimmed := strings.TrimPrefix(arg, "-")
		trimmed = strings.TrimPrefix(trimmed, "-")
		if trimmed == "" {
			return fmt.Errorf("%s invalid flag %q", label, arg)
		}
		name := trimmed
		hasEq := false
		if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
			name = trimmed[:eq]
			hasEq = true
		}

		if pol.boolFlags[name] {
			if hasEq {
				val := trimmed[len(name)+1:]
				if val != "true" && val != "false" {
					return fmt.Errorf("%s boolean flag %q has invalid value %q", label, arg, val)
				}
			}
			continue
		}
		if pol.valueFlags[name] {
			if !hasEq {
				if i+1 >= len(args) {
					return fmt.Errorf("%s flag %q requires a value", label, arg)
				}
				i++
			}
			continue
		}
		return fmt.Errorf("%s flag %q is not in default-deny allowlist", label, arg)
	}
	return nil
}

func validatePositionalTarget(label, arg string) error {
	if strings.HasPrefix(arg, "@") || strings.HasPrefix(arg, "/") || strings.ContainsRune(arg, '\\') {
		return fmt.Errorf("%s positional target %q contains forbidden path or response-file syntax", label, arg)
	}
	for _, seg := range strings.Split(arg, "/") {
		if seg == ".." {
			return fmt.Errorf("%s positional target %q contains forbidden path escape", label, arg)
		}
	}
	return nil
}

// ValidateAgentCommand validates argv for sandboxed coding-agent CLI candidates.
func ValidateAgentCommand(argv []string) error {
	if len(argv) == 0 {
		return errors.New("agent_cmd must be non-empty when provider is 'agent'")
	}
	bin := argv[0]
	if strings.ContainsAny(bin, `/\`+"\x00") || !bareBinRe.MatchString(bin) {
		return fmt.Errorf("agent binary %q must be a bare allowlisted executable name", bin)
	}
	if !AllowedAgentBinaries[strings.ToLower(bin)] {
		return fmt.Errorf("agent binary %q is not in allowlist", bin)
	}
	for i, arg := range argv {
		if strings.ContainsRune(arg, '\x00') || hasControlChars(arg) {
			return fmt.Errorf("agent argv[%d] contains forbidden control characters", i)
		}
	}
	return nil
}

// ValidateLocalEndpoint enforces strict loopback-only URLs for local Ollama / MLX providers.
func ValidateLocalEndpoint(rawURL string) error {
	u, err := parseStrictURL(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (must be http or https)", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("endpoint hostname is required")
	}
	if !IsExplicitLoopbackHost(host) {
		return fmt.Errorf("SSRF blocked: local provider host %q must be loopback (127.0.0.1, ::1, or localhost)", host)
	}
	return nil
}

// ValidateRemoteOrLoopbackEndpoint enforces HTTPS for remote endpoints (blocking private/CGNAT/NAT64/IMDS IPs)
// while permitting HTTP only on explicit loopback addresses for local test servers.
func ValidateRemoteOrLoopbackEndpoint(rawURL string) error {
	u, err := parseStrictURL(rawURL)
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("endpoint hostname is required")
	}

	if IsExplicitLoopbackHost(host) {
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsRestrictedRemoteIP(addr) {
			return fmt.Errorf("SSRF blocked: private/CGNAT/NAT64/IMDS IP %q is forbidden", host)
		}
	}
	if u.Scheme != "https" {
		return fmt.Errorf("remote BYO-key endpoint %q must use https://", rawURL)
	}
	return nil
}

func parseStrictURL(rawURL string) (*url.URL, error) {
	if strings.TrimSpace(rawURL) == "" || hasControlChars(rawURL) {
		return nil, errors.New("endpoint URL is empty or contains control characters")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid endpoint URL: %w", err)
	}
	if u.User != nil {
		return nil, errors.New("embedded URL credentials (userinfo) are forbidden; use locksmith_key")
	}
	if u.Fragment != "" || u.RawQuery != "" {
		return nil, errors.New("endpoint URL must not contain query parameters or fragments")
	}
	if p := u.Port(); p != "" {
		if _, err := (&net.Resolver{}).LookupPort(context.Background(), "tcp", p); err != nil {
			return nil, fmt.Errorf("invalid endpoint port %q: %w", p, err)
		}
	}
	return u, nil
}

// ValidateGitRef rejects option-injection refs and traversal sequences.
func ValidateGitRef(ref string) error {
	if !gitRefRe.MatchString(ref) {
		return fmt.Errorf("%w: invalid base_ref %q", ErrValidation, ref)
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.HasPrefix(ref, "-") {
		return fmt.Errorf("%w: unsafe base_ref %q", ErrValidation, ref)
	}
	return nil
}

// ValidateRelativeSafePath rejects absolute paths, parent traversal, leading hyphens, and control chars.
func ValidateRelativeSafePath(p string) error {
	if strings.TrimSpace(p) == "" || strings.ContainsRune(p, '\x00') || hasControlChars(p) {
		return errors.New("path is empty or contains control characters")
	}
	if strings.HasPrefix(p, "-") {
		return fmt.Errorf("path %q must not start with '-'", p)
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) {
		return fmt.Errorf("absolute path %q is forbidden", p)
	}
	if strings.ContainsRune(p, '\\') || (len(p) >= 2 && p[1] == ':') {
		return fmt.Errorf("unsafe path syntax %q", p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return fmt.Errorf("path traversal %q is forbidden", p)
	}
	return nil
}

// IsSensitiveRepoPath returns true for .git, .env*, or .github/workflows at ANY depth (case-insensitive).
func IsSensitiveRepoPath(p string) bool {
	slash := strings.ToLower(filepath.ToSlash(filepath.Clean(p)))
	parts := strings.Split(slash, "/")
	for i, seg := range parts {
		if seg == ".git" || seg == ".env" || strings.HasPrefix(seg, ".env.") {
			return true
		}
		if seg == ".github" && i+1 < len(parts) && parts[i+1] == "workflows" {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
		switch r {
		case 0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069:
			return true
		}
	}
	return false
}

func parseGlobPatterns(expr string) ([]string, error) {
	parts := strings.Split(expr, ",")
	patterns := make([]string, 0, len(parts))
	for _, raw := range parts {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("%w: empty pattern in filter %q", ErrValidation, expr)
		}
		if strings.ContainsRune(p, '/') || hasControlChars(p) {
			return nil, fmt.Errorf("%w: invalid glob pattern %q", ErrValidation, p)
		}
		if _, err := path.Match(p, "probe"); err != nil {
			return nil, fmt.Errorf("%w: malformed glob pattern %q: %w", ErrValidation, p, err)
		}
		patterns = append(patterns, p)
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("%w: filter expression is empty", ErrValidation)
	}
	return patterns, nil
}

func filterByGlob[T any](items []T, expr string, kind string, idFn func(T) string) ([]T, error) {
	patterns, err := parseGlobPatterns(expr)
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, len(items))
	for _, item := range items {
		id := idFn(item)
		matched := false
		for _, p := range patterns {
			ok, matchErr := path.Match(p, id)
			if matchErr != nil {
				return nil, fmt.Errorf("%w: malformed %s glob %q: %w", ErrValidation, kind, p, matchErr)
			}
			if ok {
				matched = true
				break
			}
		}
		if matched {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: zero %ss matched filter %q", ErrValidation, kind, expr)
	}
	return out, nil
}

// FilterCandidates returns the subset of candidates whose IDs match any comma-separated path.Match glob in expr,
// preserving original suite order and failing closed if no candidates match or any pattern is invalid.
func FilterCandidates(cands []Candidate, expr string) ([]Candidate, error) {
	return filterByGlob(cands, expr, "candidate", func(c Candidate) string { return c.ID })
}

// FilterTasks returns the subset of tasks whose IDs match any comma-separated path.Match glob in expr,
// preserving original suite order and failing closed if no tasks match or any pattern is invalid.
func FilterTasks(tasks []Task, expr string) ([]Task, error) {
	return filterByGlob(tasks, expr, "task", func(t Task) string { return t.ID })
}
