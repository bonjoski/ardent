package sandbox

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/ardent/pkg/store"
	"github.com/bonjoski/ardent/pkg/suite"
)

const (
	// MaxOutputBytes caps captured stdout/stderr per sandbox invocation at 4 MiB.
	MaxOutputBytes = 4 * 1024 * 1024
	// MaxCheckoutBytes caps total extracted repository size at 256 MiB.
	MaxCheckoutBytes int64 = 256 * 1024 * 1024
	// MaxCheckoutFiles caps total extracted files per clean checkout.
	MaxCheckoutFiles = 10000
)

var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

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
	winSem   chan struct{}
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
		defer root.Close()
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
	Binary  string
	Profile string
}

// NewAirlockExecutor returns an Airlock executor using profile "airgap" (default).
func NewAirlockExecutor(profile string) *AirlockExecutor {
	if strings.TrimSpace(profile) == "" {
		profile = "airgap"
	}
	return &AirlockExecutor{Binary: "airlock", Profile: profile}
}

// Run executes argv inside `airlock run --airgap` with zero shell interpolation and 4 MiB output caps.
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
	return runCapped(ctx, workspaceDir, bin, args, extraEnv)
}

// AegisboxExecutor executes commands inside Tier-2 hardware-isolated `aegisbox exec --airgap --apply`.
type AegisboxExecutor struct {
	Binary  string
	Profile string
	Engine  string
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
	return runCapped(ctx, workspaceDir, bin, args, extraEnv)
}

func extractEnvKeys(extraEnv []string) []string {
	seen := make(map[string]bool)
	var keys []string
	for _, kv := range extraEnv {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !envKeyRe.MatchString(k) || seen[k] {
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

// runCapped executes bin with argv in workspaceDir using a minimal scrubbed environment,
// process-group kill on timeout (no orphaned grandchildren), and 4 MiB output limits.
func runCapped(ctx context.Context, workspaceDir, bin string, args []string, extraEnv []string) (*ExecResult, error) {
	tmpHome, err := os.MkdirTemp("", "ardent-home-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpHome)

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = workspaceDir
	cmd.Env = buildScrubbedEnv(tmpHome, extraEnv)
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

func buildScrubbedEnv(tmpHome string, extraEnv []string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"
	}
	env := []string{
		"PATH=" + pathVal,
		"HOME=" + tmpHome,
		"TMPDIR=" + tmpHome,
		"GOCACHE=" + filepath.Join(tmpHome, "gocache"),
		"GOMODCACHE=" + goModCacheFallback(tmpHome),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	for _, kv := range extraEnv {
		if strings.Contains(kv, "=") && !strings.ContainsRune(kv, '\x00') {
			env = append(env, kv)
		}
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

// ExportCleanCheckout materializes a clean, .git-free snapshot of baseRef from repoPath into destDir
// using `git archive` extracted in pure Go via os.OpenRoot (refusing symlinks, devices, and traversal).
func ExportCleanCheckout(ctx context.Context, repoPath, baseRef, destDir string) error {
	if err := suite.ValidateGitRef(baseRef); err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}

	archiveCtx, cancelArchive := context.WithCancel(ctx)
	defer cancelArchive()

	cmd := exec.CommandContext(archiveCtx, "git", "-C", repoPath, "-c", "core.hooksPath=/dev/null", "archive", "--format=tar", baseRef)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	configureProcessGroup(cmd)

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git archive: %w", err)
	}

	extractErr := extractSafeTar(stdout, destDir)
	if extractErr != nil {
		// Prevent pipe deadlock when stopping tar extraction early on oversized/unsafe archives.
		cancelArchive()
		_ = stdout.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}
	waitErr := cmd.Wait()
	if extractErr != nil {
		return extractErr
	}
	if waitErr != nil {
		return fmt.Errorf("git archive %s failed: %w (%s)", baseRef, waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func extractSafeTar(r io.Reader, destDir string) error {
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return fmt.Errorf("open checkout root: %w", err)
	}
	defer root.Close()

	tr := tar.NewReader(r)
	var totalBytes int64
	var fileCount int

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read git archive tar: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if clean == "." || clean == "" {
			continue
		}
		if err := suite.ValidateRelativeSafePath(clean); err != nil {
			return fmt.Errorf("unsafe archive entry %q: %w", hdr.Name, err)
		}
		if suite.IsSensitiveRepoPath(clean) {
			continue
		}

		fileCount++
		if fileCount > MaxCheckoutFiles {
			return fmt.Errorf("checkout exceeded %d file cap", MaxCheckoutFiles)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllRoot(root, clean); err != nil {
				return err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || totalBytes+hdr.Size > MaxCheckoutBytes {
				return fmt.Errorf("checkout exceeded %d byte cap", MaxCheckoutBytes)
			}
			if parent := filepath.Dir(clean); parent != "." && parent != "" {
				if err := mkdirAllRoot(root, parent); err != nil {
					return err
				}
			}
			mode := os.FileMode(hdr.Mode) & 0o755
			if mode == 0 {
				mode = 0o600
			}
			f, err := root.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return fmt.Errorf("create %q: %w", clean, err)
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, hdr.Size+1))
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			if n > hdr.Size {
				return fmt.Errorf("archive entry %q exceeded declared size", clean)
			}
			totalBytes += n
		case tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			continue
		default:
			continue
		}
	}
	return nil
}

func mkdirAllRoot(root *os.Root, rel string) error {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			if fi, stErr := root.Lstat(cur); stErr == nil && fi.IsDir() {
				continue
			}
			return err
		}
	}
	return nil
}

// LocalExecutor runs commands directly on the host with scrubbed env and timeout.
// Intended strictly for unit testing when airlock/aegisbox cannot nest in CI containers.
type LocalExecutor struct{}

// Run executes argv directly in workspaceDir with scrubbed env and 4 MiB output limits.
func (LocalExecutor) Run(ctx context.Context, workspaceDir string, argv []string, extraEnv []string) (*ExecResult, error) {
	if len(argv) == 0 {
		return nil, errors.New("empty command argv")
	}
	return runCapped(ctx, workspaceDir, argv[0], argv[1:], extraEnv)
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
