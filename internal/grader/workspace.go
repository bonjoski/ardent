package grader

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// SanitizeWorkspaceInodes walks dir through os.OpenRoot (Lstat, never following symlinks)
// and fails closed on symlinks, FIFOs, device nodes, sockets, or setuid/setgid binaries.
func SanitizeWorkspaceInodes(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("%w: open root %q: %w", ErrIllegalInode, dir, err)
	}
	defer func() { _ = root.Close() }()

	var walk func(rel string) error
	walk = func(rel string) error {
		f, err := root.Open(rel)
		if err != nil {
			return err
		}
		entries, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return err
		}

		for _, entry := range entries {
			name := entry.Name()
			child := name
			if rel != "." {
				child = rel + "/" + name
			}
			fi, err := root.Lstat(child)
			if err != nil {
				return fmt.Errorf("%w: lstat %q: %w", ErrIllegalInode, child, err)
			}
			mode := fi.Mode()
			switch {
			case mode&os.ModeSymlink != 0:
				return fmt.Errorf("%w: symlink %q rejected fail-closed", ErrIllegalInode, child)
			case mode&os.ModeNamedPipe != 0:
				return fmt.Errorf("%w: FIFO %q rejected fail-closed", ErrIllegalInode, child)
			case mode&(os.ModeDevice|os.ModeCharDevice) != 0:
				return fmt.Errorf("%w: device node %q rejected fail-closed", ErrIllegalInode, child)
			case mode&os.ModeSocket != 0:
				return fmt.Errorf("%w: socket %q rejected fail-closed", ErrIllegalInode, child)
			case mode&(os.ModeSetuid|os.ModeSetgid) != 0:
				return fmt.Errorf("%w: setuid/setgid bit on %q rejected fail-closed", ErrIllegalInode, child)
			case mode.IsDir():
				if err := walk(child); err != nil {
					return err
				}
			case !mode.IsRegular():
				return fmt.Errorf("%w: non-regular inode %q rejected fail-closed", ErrIllegalInode, child)
			}
		}
		return nil
	}
	return walk(".")
}

type boundedPatchBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedPatchBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		b.overflow = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

// ExtractWorkspacePatch validates candidateDir inodes via os.OpenRoot and extracts a canonical
// unified diff comparing cleanDir against candidateDir with strict MaxPatchBytes memory caps
// and header-only path normalization (handling created, modified, and deleted files accurately).
func ExtractWorkspacePatch(ctx context.Context, cleanDir, candidateDir string) ([]byte, error) {
	if err := SanitizeWorkspaceInodes(candidateDir); err != nil {
		return nil, err
	}
	absClean, err := filepath.Abs(cleanDir)
	if err != nil {
		return nil, err
	}
	absCand, err := filepath.Abs(candidateDir)
	if err != nil {
		return nil, err
	}
	if resolved, evalErr := filepath.EvalSymlinks(absClean); evalErr == nil {
		absClean = resolved
	}
	if resolved, evalErr := filepath.EvalSymlinks(absCand); evalErr == nil {
		absCand = resolved
	}

	//nolint:gosec // G204: fixed git binary with --no-index and host-validated workspace paths
	cmd := exec.CommandContext(ctx,
		"git",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"diff",
		"--no-index",
		"--no-ext-diff",
		"--no-textconv",
		"--no-renames",
		"--",
		absClean,
		absCand,
	)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	out := &boundedPatchBuffer{limit: MaxPatchBytes}
	errBuf := &boundedPatchBuffer{limit: 64 * 1024}
	cmd.Stdout = out
	cmd.Stderr = errBuf
	err = cmd.Run()
	if out.overflow {
		return nil, fmt.Errorf("%w: workspace diff exceeded %d byte cap", ErrUnsafePatch, MaxPatchBytes)
	}
	if err != nil {
		if exitErr, ok := errors.AsType[*exec.ExitError](err); !ok || exitErr.ExitCode() != 1 {
			return nil, fmt.Errorf("git diff failed: %w (%s)", err, strings.TrimSpace(errBuf.buf.String()))
		}
	}

	cleanPrefix := strings.TrimPrefix(filepath.ToSlash(absClean), "/")
	candPrefix := strings.TrimPrefix(filepath.ToSlash(absCand), "/")
	normalized := rewriteNoIndexHeaders(out.buf.String(), cleanPrefix, candPrefix)
	return []byte(normalized), nil
}

// rewriteNoIndexHeaders strips cleanPrefix and candPrefix strictly on diff header lines
// (never mutating hunk body lines) so created, modified, and deleted files emit canonical a/<rel> b/<rel>.
func rewriteNoIndexHeaders(raw, cleanPrefix, candPrefix string) string {
	if raw == "" {
		return ""
	}
	stripPrefixes := func(s string) string {
		s = strings.ReplaceAll(s, "a/"+cleanPrefix+"/", "a/")
		s = strings.ReplaceAll(s, "a/"+candPrefix+"/", "a/")
		s = strings.ReplaceAll(s, "b/"+candPrefix+"/", "b/")
		s = strings.ReplaceAll(s, "b/"+cleanPrefix+"/", "b/")
		return s
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "diff --git "),
			strings.HasPrefix(line, "--- a/"),
			strings.HasPrefix(line, "+++ b/"):
			lines[i] = stripPrefixes(line)
		}
	}
	return strings.Join(lines, "\n")
}

// ApplyPatch applies a pre-validated unified diff onto cleanCheckout with hooks & symlinks disabled,
// then re-verifies workspace inodes via os.OpenRoot as defense-in-depth.
func ApplyPatch(ctx context.Context, cleanCheckout string, patch []byte) error {
	cmd := exec.CommandContext(ctx,
		"git",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.symlinks=false",
		"-c", "core.autocrlf=false",
		"apply",
		"--whitespace=nowarn",
		"--unidiff-zero",
		"-",
	)
	cmd.Dir = cleanCheckout
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	cmd.Stdin = bytes.NewReader(patch)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git apply: %w (%s)", err, strings.TrimSpace(errBuf.String()))
	}
	return SanitizeWorkspaceInodes(cleanCheckout)
}
