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
	defer os.RemoveAll(tmpHome)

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

func gitBaseEnv() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
}

func validateRepoPath(repoPath string) error {
	if strings.TrimSpace(repoPath) == "" || strings.ContainsRune(repoPath, '\x00') {
		return errors.New("invalid repository path")
	}
	return nil
}

func validateCommitSHA(sha string) error {
	if !commitSHARe.MatchString(sha) {
		return fmt.Errorf("invalid resolved commit SHA %q", sha)
	}
	return nil
}

// ResolveCommitSHA resolves baseRef in repoPath to its canonical lowercase hex commit SHA (40 or 64 chars)
// with hooks, replace-objects, and user/system git configs disabled.
func ResolveCommitSHA(ctx context.Context, repoPath, baseRef string) (string, error) {
	if err := validateRepoPath(repoPath); err != nil {
		return "", err
	}
	if err := suite.ValidateGitRef(baseRef); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", "--no-replace-objects", "-C", repoPath, "-c", "core.hooksPath=/dev/null", "rev-parse", "--verify", baseRef+"^{commit}")
	cmd.Env = gitBaseEnv()
	configureProcessGroup(cmd)

	stdoutBuf := &cappedBuffer{limit: maxGitStdoutMeta}
	stderrBuf := &cappedBuffer{limit: maxGitStderrMeta}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", fmt.Errorf("git rev-parse %s^{commit} failed: %w (%s)", baseRef, err, strings.TrimSpace(stderrBuf.String()))
	}
	sha := strings.TrimSpace(stdoutBuf.String())
	if err := validateCommitSHA(sha); err != nil {
		return "", fmt.Errorf("resolve base_ref %q: %w", baseRef, err)
	}
	return sha, nil
}

// ReadGitBlob reads a single regular file blob (mode 100644 or 100755) at commitSHA:relPath
// without creating a workspace checkout. Symlinks, trees, submodules, sensitive paths, and
// blobs exceeding maxBytes are rejected fail-closed.
func ReadGitBlob(ctx context.Context, repoPath, commitSHA, relPath string, maxBytes int64) ([]byte, error) {
	if err := validateRepoPath(repoPath); err != nil {
		return nil, err
	}
	if err := validateCommitSHA(commitSHA); err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		return nil, fmt.Errorf("invalid maxBytes %d", maxBytes)
	}
	if err := suite.ValidateRelativeSafePath(relPath); err != nil {
		return nil, err
	}
	cleanRel := filepath.ToSlash(filepath.Clean(relPath))
	if err := suite.ValidateRelativeSafePath(cleanRel); err != nil {
		return nil, err
	}
	if suite.IsSensitiveRepoPath(cleanRel) {
		return nil, fmt.Errorf("restricted context file %q refused fail-closed", cleanRel)
	}

	// Verify git tree entry is strictly a regular file blob (rejecting 120000 symlinks, 040000 trees, 160000 gitlinks).
	lsCmd := exec.CommandContext(ctx, "git", "--no-replace-objects", "--literal-pathspecs", "-C", repoPath, "-c", "core.hooksPath=/dev/null", "ls-tree", "-z", commitSHA, "--", cleanRel)
	lsCmd.Env = gitBaseEnv()
	configureProcessGroup(lsCmd)

	lsOut := &cappedBuffer{limit: maxGitStdoutMeta}
	lsErr := &cappedBuffer{limit: maxGitStderrMeta}
	lsCmd.Stdout = lsOut
	lsCmd.Stderr = lsErr
	if err := lsCmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("git ls-tree %s:%s failed: %w (%s)", commitSHA, cleanRel, err, strings.TrimSpace(lsErr.String()))
	}
	if lsOut.truncated {
		return nil, fmt.Errorf("unexpected oversized git ls-tree output for %q", cleanRel)
	}
	if err := validateLSTreeRegularBlob(lsOut.String(), cleanRel); err != nil {
		return nil, err
	}

	showCtx, cancelShow := context.WithCancel(ctx)
	defer cancelShow()

	showCmd := exec.CommandContext(showCtx, "git", "--no-replace-objects", "-C", repoPath, "-c", "core.hooksPath=/dev/null", "show", commitSHA+":"+cleanRel)
	showCmd.Env = gitBaseEnv()
	configureProcessGroup(showCmd)

	showErr := &cappedBuffer{limit: maxGitStderrMeta}
	showCmd.Stderr = showErr
	stdout, err := showCmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := showCmd.Start(); err != nil {
		return nil, fmt.Errorf("start git show %s: %w", cleanRel, err)
	}

	data, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	tooLarge := int64(len(data)) > maxBytes
	if readErr != nil || tooLarge {
		cancelShow()
		_ = stdout.Close()
		if showCmd.Process != nil {
			_ = showCmd.Process.Kill()
		}
	}
	waitErr := showCmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if tooLarge {
		return nil, fmt.Errorf("context file %q exceeds %d byte cap", cleanRel, maxBytes)
	}
	if waitErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("git show %s:%s failed: %w (%s)", commitSHA, cleanRel, waitErr, strings.TrimSpace(showErr.String()))
	}
	return data, nil
}

func validateLSTreeRegularBlob(raw, wantPath string) error {
	if raw == "" {
		return fmt.Errorf("context file %q: %w", wantPath, os.ErrNotExist)
	}
	entries := strings.Split(strings.TrimSuffix(raw, "\x00"), "\x00")
	if len(entries) != 1 {
		return fmt.Errorf("context file %q matched %d git tree entries (expected 1)", wantPath, len(entries))
	}
	meta, pathPart, ok := strings.Cut(entries[0], "\t")
	if !ok {
		return fmt.Errorf("malformed git ls-tree entry for %q", wantPath)
	}
	if pathPart != wantPath {
		return fmt.Errorf("git ls-tree path %q does not match requested %q", pathPart, wantPath)
	}
	fields := strings.Fields(meta)
	if len(fields) != 3 {
		return fmt.Errorf("malformed git ls-tree metadata %q for %q", meta, wantPath)
	}
	mode, objType := fields[0], fields[1]
	if objType != "blob" || (mode != "100644" && mode != "100755") {
		return fmt.Errorf("context file %q rejected fail-closed: unsupported git entry mode=%s type=%s", wantPath, mode, objType)
	}
	return nil
}

// CloneWorkspace clones a clean base snapshot directory into dstDir. On Darwin within the same
// filesystem it attempts APFS CoW via `/bin/cp -cRP`, falling back seamlessly to a pure-Go
// confined os.OpenRoot regular-file copy on error or on other platforms.
// Callers cloning snapshots before execution/grading should still run workspace inode sanitization.
func CloneWorkspace(ctx context.Context, srcDir, dstDir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	absSrc, absDst, err := prepareCloneDirs(srcDir, dstDir)
	if err != nil {
		return err
	}
	if attempted, cowErr := tryCloneWorkspaceCoW(ctx, absSrc, absDst); attempted {
		if cowErr == nil {
			return nil
		}
		if ctx.Err() != nil {
			_ = clearDirContents(absDst)
			return ctx.Err()
		}
		if cleanErr := clearDirContents(absDst); cleanErr != nil {
			return fmt.Errorf("cleanup failed CoW clone %q: %w (cow error: %v)", absDst, cleanErr, cowErr)
		}
	}
	return copyDirConfined(ctx, absSrc, absDst)
}

func prepareCloneDirs(srcDir, dstDir string) (string, string, error) {
	if strings.TrimSpace(srcDir) == "" || strings.ContainsRune(srcDir, '\x00') {
		return "", "", errors.New("invalid source snapshot directory")
	}
	if strings.TrimSpace(dstDir) == "" || strings.ContainsRune(dstDir, '\x00') {
		return "", "", errors.New("invalid destination workspace directory")
	}
	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return "", "", err
	}
	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return "", "", err
	}
	srcFi, err := os.Lstat(absSrc)
	if err != nil {
		return "", "", fmt.Errorf("stat source snapshot: %w", err)
	}
	if srcFi.Mode()&os.ModeSymlink != 0 {
		return "", "", fmt.Errorf("security violation: source snapshot %q is a symlink", absSrc)
	}
	if !srcFi.IsDir() {
		return "", "", fmt.Errorf("source snapshot %q is not a directory", absSrc)
	}

	dstFi, err := os.Lstat(absDst)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(absDst, 0o700); err != nil {
			return "", "", fmt.Errorf("create destination workspace: %w", err)
		}
		dstFi, err = os.Lstat(absDst)
	}
	if err != nil {
		return "", "", fmt.Errorf("stat destination workspace: %w", err)
	}
	if dstFi.Mode()&os.ModeSymlink != 0 {
		return "", "", fmt.Errorf("security violation: destination workspace %q is a symlink", absDst)
	}
	if !dstFi.IsDir() {
		return "", "", fmt.Errorf("destination workspace %q is not a directory", absDst)
	}
	// Reject dstDir equal to or nested inside srcDir to prevent recursive self-cloning.
	relSrc, relDst := absSrc, absDst
	if r, err := filepath.EvalSymlinks(absSrc); err == nil {
		relSrc = r
	}
	if r, err := filepath.EvalSymlinks(absDst); err == nil {
		relDst = r
	}
	if rel, err := filepath.Rel(relSrc, relDst); err == nil {
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return "", "", fmt.Errorf("destination workspace %q must not be equal to or inside source %q", absDst, absSrc)
		}
	}

	dstRoot, err := os.OpenRoot(absDst)
	if err != nil {
		return "", "", fmt.Errorf("open destination workspace: %w", err)
	}
	defer dstRoot.Close()
	d, err := dstRoot.Open(".")
	if err != nil {
		return "", "", err
	}
	entries, err := d.ReadDir(1)
	_ = d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", "", err
	}
	if len(entries) > 0 {
		return "", "", fmt.Errorf("destination workspace %q must be empty", absDst)
	}
	return absSrc, absDst, nil
}

func clearDirContents(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("refusing to clear unsafe directory %q", dir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyDirConfined(ctx context.Context, srcDir, dstDir string) error {
	srcRoot, err := os.OpenRoot(srcDir)
	if err != nil {
		return fmt.Errorf("open source root: %w", err)
	}
	defer srcRoot.Close()

	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return fmt.Errorf("open destination root: %w", err)
	}
	defer dstRoot.Close()

	var (
		totalBytes int64
		fileCount  int
	)
	var walk func(rel string) error
	walk = func(rel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		dirFile, err := srcRoot.Open(rel)
		if err != nil {
			return err
		}
		entries, err := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if err != nil {
			return err
		}

		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			child := name
			if rel != "." {
				child = rel + "/" + name
			}
			if err := suite.ValidateRelativeSafePath(child); err != nil {
				return fmt.Errorf("unsafe snapshot entry %q: %w", child, err)
			}
			fi, err := srcRoot.Lstat(child)
			if err != nil {
				return err
			}
			mode := fi.Mode()
			switch {
			case mode&os.ModeSymlink != 0:
				return fmt.Errorf("security violation: symlink %q refused in confined copy", child)
			case mode&os.ModeNamedPipe != 0:
				return fmt.Errorf("security violation: FIFO %q refused in confined copy", child)
			case mode&(os.ModeDevice|os.ModeCharDevice) != 0:
				return fmt.Errorf("security violation: device node %q refused in confined copy", child)
			case mode&os.ModeSocket != 0:
				return fmt.Errorf("security violation: socket %q refused in confined copy", child)
			case mode&(os.ModeSetuid|os.ModeSetgid) != 0:
				return fmt.Errorf("security violation: setuid/setgid bit on %q refused in confined copy", child)
			case mode.IsDir():
				fileCount++
				if fileCount > MaxCheckoutFiles {
					return fmt.Errorf("workspace clone exceeded %d file cap", MaxCheckoutFiles)
				}
				if err := dstRoot.Mkdir(child, 0o700); err != nil && !os.IsExist(err) {
					return err
				}
				if err := walk(child); err != nil {
					return err
				}
			case mode.IsRegular():
				fileCount++
				if fileCount > MaxCheckoutFiles {
					return fmt.Errorf("workspace clone exceeded %d file cap", MaxCheckoutFiles)
				}
				rem := MaxCheckoutBytes - totalBytes
				if rem < 0 || fi.Size() > rem {
					return fmt.Errorf("workspace clone exceeded %d byte cap", MaxCheckoutBytes)
				}
				if err := copyRegularFileConfined(srcRoot, dstRoot, child, mode.Perm()&0o755, rem, &totalBytes); err != nil {
					return err
				}
			default:
				return fmt.Errorf("security violation: non-regular inode %q refused in confined copy", child)
			}
		}
		return nil
	}
	return walk(".")
}

func copyRegularFileConfined(srcRoot, dstRoot *os.Root, rel string, perm os.FileMode, rem int64, totalBytes *int64) error {
	if perm == 0 {
		perm = 0o600
	}
	sf, err := srcRoot.Open(rel)
	if err != nil {
		return err
	}
	defer sf.Close()

	df, err := dstRoot.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(df, io.LimitReader(sf, rem+1))
	closeErr := df.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > rem {
		return fmt.Errorf("workspace clone exceeded %d byte cap", MaxCheckoutBytes)
	}
	*totalBytes += n
	return nil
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
// using `git archive` extracted in pure Go via os.OpenRoot (refusing symlinks, devices, traversal,
// and repo-local filter.*.smudge/clean/process drivers that git archive could otherwise execute).
func ExportCleanCheckout(ctx context.Context, repoPath, baseRef, destDir string) error {
	if err := validateRepoPath(repoPath); err != nil {
		return err
	}
	if err := suite.ValidateGitRef(baseRef); err != nil {
		return err
	}
	if err := rejectLocalGitFilters(ctx, repoPath); err != nil {
		return err
	}
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return err
	}

	archiveCtx, cancelArchive := context.WithCancel(ctx)
	defer cancelArchive()

	cmd := exec.CommandContext(archiveCtx, "git", "--no-replace-objects", "-C", repoPath, "-c", "core.hooksPath=/dev/null", "archive", "--format=tar", baseRef)
	cmd.Env = gitBaseEnv()
	configureProcessGroup(cmd)

	stderr := &cappedBuffer{limit: maxGitStderrMeta}
	cmd.Stderr = stderr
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

func rejectLocalGitFilters(ctx context.Context, repoPath string) error {
	cmd := exec.CommandContext(ctx, "git", "--no-replace-objects", "-C", repoPath, "-c", "core.hooksPath=/dev/null", "config", "--includes", "--name-only", "--get-regexp", `^filter\..*\.(smudge|clean|process)$`)
	cmd.Env = gitBaseEnv()
	configureProcessGroup(cmd)

	outBuf := &cappedBuffer{limit: maxGitStdoutMeta}
	errBuf := &cappedBuffer{limit: maxGitStderrMeta}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	if err == nil {
		names := strings.Join(strings.Fields(outBuf.String()), ", ")
		return fmt.Errorf("security violation: refusing git archive with configured filter driver(s): %s", names)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		// Exit code 1 means no matching config keys exist (expected safe state).
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("inspect git filter config failed: %w (%s)", err, strings.TrimSpace(errBuf.String()))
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
