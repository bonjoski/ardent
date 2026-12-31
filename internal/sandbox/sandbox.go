package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/ardent/internal/suite"
)

const (
	// MaxOutputBytes caps captured stdout/stderr per sandbox invocation at 4 MiB.
	MaxOutputBytes = 4 * 1024 * 1024
	// MaxCheckoutBytes caps total extracted repository size at 256 MiB.
	MaxCheckoutBytes int64 = 256 * 1024 * 1024
	// MaxCheckoutFiles caps total extracted files per clean checkout.
	MaxCheckoutFiles = 10000
	maxGitStdoutMeta = 64 * 1024
	maxGitStderrMeta = 16 * 1024
)

var (
	envKeyRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	commitSHARe = regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`)
)

// ExecResult captures bounded output and exit status from a sandboxed command.
type ExecResult struct {
	ExitCode  int
	Stdout    string
	Stderr    string
	TimedOut  bool
	Truncated bool
	Duration  time.Duration
}

// Executor runs a command inside a confined workspace with WAN=DENY.
type Executor interface {
	Run(ctx context.Context, workspaceDir string, argv []string, extraEnv []string) (*ExecResult, error)
}

// SlotPool bounds host-wide concurrent microVM / sandbox executions using OS flock files (Unix)
// or a bounded semaphore (Windows).
type SlotPool struct {
	mu       sync.Mutex
	dir      string
	maxSlots int
	winSem   chan struct{} //nolint:unused // used on windows in platform_windows.go
}

// NewSlotPool creates a flock-backed VM slot semaphore bounded to [1..suite.MaxWorkers].
func NewSlotPool(dir string, maxSlots int) (*SlotPool, error) {
	if maxSlots < 1 {
		maxSlots = suite.DefaultWorkers
	}
	if maxSlots > suite.MaxWorkers {
		return nil, fmt.Errorf("requested %d slots exceeds hard ceiling %d", maxSlots, suite.MaxWorkers)
	}
	if strings.TrimSpace(dir) == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home for slot pool: %w", err)
		}
		dir = filepath.Join(home, ".ardent", "slots")
	}
	if err := store.EnsureSafeDir(dir); err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, fmt.Errorf("open slot dir: %w", err)
		}
		defer func() { _ = root.Close() }()
		for i := 0; i < maxSlots; i++ {
			name := fmt.Sprintf("slot-%d.lock", i)
			if fi, err := root.Lstat(name); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return nil, fmt.Errorf("security violation: slot lock %q is a symlink", name)
				}
				continue
			}
			f, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
			if err != nil {
				return nil, fmt.Errorf("init slot lock %q: %w", name, err)
			}
			_ = f.Close()
		}
	}
	return &SlotPool{dir: dir, maxSlots: maxSlots}, nil
}

func (p *SlotPool) openSlotFile(root *os.Root, name string) (*os.File, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if fi, err := root.Lstat(name); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("security violation: slot lock %q is a symlink", name)
		}
		return root.OpenFile(name, os.O_RDWR, 0o600)
	}
	return root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
}

// Acquire obtains one exclusive host-wide slot or returns ctx.Err() if cancelled.
func (p *SlotPool) Acquire(ctx context.Context) (func(), error) {
	return p.acquirePlatform(ctx)
}

// AirlockExecutor executes commands inside Tier-1 network-disabled `airlock run --airgap`.
type AirlockExecutor struct {
	Binary     string
	Profile    string
	GoCacheDir string
}

// NewAirlockExecutor returns an Airlock executor using profile "airgap" (default).
func NewAirlockExecutor(profile string) *AirlockExecutor {
	if strings.TrimSpace(profile) == "" {
		profile = "airgap"
	}
	return &AirlockExecutor{Binary: "airlock", Profile: profile}
}

// Run executes argv inside `airlock run --airgap` with zero shell interpolation and 4 MiB output caps.
// GoCacheDir is validated host-side and set in the wrapper environment without widening airlock's
// Seatbelt/Landlock write policy via --keep-env GOCACHE.
func (e *AirlockExecutor) Run(ctx context.Context, workspaceDir string, argv []string, extraEnv []string) (*ExecResult, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command argv")
	}
	bin := e.Binary
	if bin == "" {
		bin = "airlock"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return nil, fmt.Errorf("required sandbox binary %q not found in PATH (fail-closed): %w", bin, err)
	}
	args := []string{
		"run",
		"--airgap",
		"--profile", e.Profile,
		"--non-interactive",
		"--quiet",
		"--workspace", workspaceDir,
	}
	if keys := extractEnvKeys(extraEnv); len(keys) > 0 {
		args = append(args, "--keep-env", strings.Join(keys, ","))
	}
	args = append(args, "--")
	args = append(args, argv...)
	return runCappedWithCache(ctx, workspaceDir, bin, args, e.GoCacheDir, extraEnv)
}

// AegisboxExecutor executes commands inside Tier-2 hardware-isolated `aegisbox exec --airgap --apply`.
type AegisboxExecutor struct {
	Binary     string
	Profile    string
	Engine     string
	GoCacheDir string
}

// NewAegisboxExecutor returns a hardened microVM Aegisbox executor.
func NewAegisboxExecutor() *AegisboxExecutor {
	return &AegisboxExecutor{
		Binary:  "aegisbox",
		Profile: "microvm-hardened",
		Engine:  "microvm",
	}
}

// Run executes argv inside an airgapped Aegisbox microVM shadow workspace and applies changes
// back into the ephemeral workspaceDir so split-brain diff extraction can inspect and grade them.
func (e *AegisboxExecutor) Run(ctx context.Context, workspaceDir string, argv []string, extraEnv []string) (*ExecResult, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command argv")
	}
	bin := e.Binary
	if bin == "" {
		bin = "aegisbox"
	}
	if _, err := exec.LookPath(bin); err != nil {
		return nil, fmt.Errorf("required sandbox binary %q not found in PATH (fail-closed): %w", bin, err)
	}
	quoted := quotePOSIXArgv(argv)
	args := []string{
		"exec",
		"--airgap",
		"--apply",
		"--profile=" + e.Profile,
		"--engine=" + e.Engine,
	}
	if keys := extractEnvKeys(extraEnv); len(keys) > 0 {
		args = append(args, "--allow-env="+strings.Join(keys, ","))
	}
	args = append(args, quoted)
	return runCappedWithCache(ctx, workspaceDir, bin, args, e.GoCacheDir, extraEnv)
}

// WithGoCacheDir returns a non-mutating copy of exec configured with goCacheDir (or cleared when empty).
// Callers must pass "" for untrusted agent executions so they always receive an ephemeral tmpHome/gocache.
func WithGoCacheDir(execImpl Executor, goCacheDir string) Executor {
	switch e := execImpl.(type) {
	case *AirlockExecutor:
		if e == nil {
			return nil
		}
		cp := *e
		cp.GoCacheDir = goCacheDir
		return &cp
	case *AegisboxExecutor:
		if e == nil {
			return nil
		}
		cp := *e
		cp.GoCacheDir = goCacheDir
		return &cp
	case *LocalExecutor:
		if e == nil {
			return nil
		}
		cp := *e
		cp.GoCacheDir = goCacheDir
		return &cp
	case LocalExecutor:
		cp := e
		cp.GoCacheDir = goCacheDir
		return &cp
	default:
		return execImpl
	}
}

func extractEnvKeys(extraEnv []string) []string {
	seen := make(map[string]bool)
	var keys []string
	for _, kv := range extraEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !envKeyRe.MatchString(k) || strings.EqualFold(k, "GOCACHE") || seen[k] {
			continue
		}
		seen[k] = true
		keys = append(keys, k)
	}
	return keys
}

// quotePOSIXArgv safely single-quotes each argument so no shell metacharacter can be interpreted.
func quotePOSIXArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(parts, " ")
}

// runCappedWithCache executes bin with argv in workspaceDir using a minimal scrubbed environment,
// optional validated shared GOCACHE (never passed for untrusted agent executions), process-group
// kill on timeout (no orphaned grandchildren), and 4 MiB output limits.
func runCappedWithCache(ctx context.Context, workspaceDir, bin string, args []string, goCacheDir string, extraEnv []string) (*ExecResult, error) {
	if goCacheDir != "" {
		if err := store.EnsureSafeDir(goCacheDir); err != nil {
			return nil, fmt.Errorf("unsafe grader GOCACHE %q: %w", goCacheDir, err)
		}
	}

	tmpHome, err := os.MkdirTemp("", "ardent-home-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpHome) }()

	//nolint:gosec // G204: allowlisted sandbox binary with validated workspace and scrubbed env
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = workspaceDir
	cmd.Env = buildScrubbedEnvWithCache(tmpHome, goCacheDir, extraEnv)
	configureProcessGroup(cmd)

	stdoutBuf := &cappedBuffer{limit: MaxOutputBytes}
	stderrBuf := &cappedBuffer{limit: MaxOutputBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	err = cmd.Run()
	dur := time.Since(start)

	res := &ExecResult{
		Stdout:    stdoutBuf.String(),
		Stderr:    stderrBuf.String(),
		Truncated: stdoutBuf.truncated || stderrBuf.truncated,
		Duration:  dur,
	}
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			res.ExitCode = 124
			return res, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}

func buildScrubbedEnvWithCache(tmpHome, goCacheDir string, extraEnv []string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"
	}
	cacheDir := goCacheDir
	if cacheDir == "" {
		cacheDir = filepath.Join(tmpHome, "gocache")
	}
	env := []string{
		"PATH=" + pathVal,
		"HOME=" + tmpHome,
		"TMPDIR=" + tmpHome,
		"GOCACHE=" + cacheDir,
		"GOMODCACHE=" + goModCacheFallback(tmpHome),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	for _, kv := range extraEnv {
		if !strings.Contains(kv, "=") || strings.ContainsRune(kv, '\x00') {
			continue
		}
		k, _, _ := strings.Cut(kv, "=")
		// GOCACHE is controlled exclusively by the validated GoCacheDir field.
		if strings.EqualFold(k, "GOCACHE") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func goModCacheFallback(tmpHome string) string {
	if v := strings.TrimSpace(os.Getenv("GOMODCACHE")); v != "" {
		return v
	}
	if gopath := strings.TrimSpace(os.Getenv("GOPATH")); gopath != "" {
		return filepath.Join(gopath, "pkg", "mod")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "go", "pkg", "mod")
	}
	return filepath.Join(tmpHome, "gomodcache")
}

// LocalExecutor runs commands directly on the host with scrubbed env and timeout.
// Intended strictly for unit testing when airlock/aegisbox cannot nest in CI containers.
type LocalExecutor struct {
	GoCacheDir string
}

// Run executes argv directly in workspaceDir with scrubbed env and 4 MiB output limits.
func (e LocalExecutor) Run(ctx context.Context, workspaceDir string, argv []string, extraEnv []string) (*ExecResult, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command argv")
	}
	return runCappedWithCache(ctx, workspaceDir, argv[0], argv[1:], e.GoCacheDir, extraEnv)
}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rem := c.limit - c.buf.Len()
	if rem <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = c.buf.Write(p[:rem])
		c.truncated = true
		return len(p), nil
	}
	_, _ = c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.buf.String()
	if c.truncated {
		return s + "\n...[output truncated at 4 MiB]"
	}
	return s
}

// PlatformSupportsFlock reports whether OS flock slot pooling is active.
func PlatformSupportsFlock() bool {
	return runtime.GOOS != "windows"
}
