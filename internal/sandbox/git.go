package sandbox

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bonjoski/ardent/internal/suite"
)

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
	//nolint:gosec // G204: fixed git binary with validated baseRef and hooks disabled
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
	//nolint:gosec // G204: fixed git binary with validated commitSHA and relative path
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

	//nolint:gosec // G204: fixed git binary with validated commitSHA and relative path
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

	//nolint:gosec // G204: fixed git binary with validated baseRef and hooks disabled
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
	//nolint:gosec // G204: fixed git binary inspecting filter config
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
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok && exitErr.ExitCode() == 1 {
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
	defer func() { _ = root.Close() }()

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
			mode := os.FileMode(hdr.Mode & 0o755) //nolint:gosec // G115: masked to 0o755 permission bits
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
