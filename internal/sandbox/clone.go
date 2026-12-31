package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/ardent/internal/suite"
)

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
			return fmt.Errorf("cleanup failed CoW clone %q: %w (cow error: %w)", absDst, cleanErr, cowErr)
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
		if mkErr := os.MkdirAll(absDst, 0o700); mkErr != nil {
			return "", "", fmt.Errorf("create destination workspace: %w", mkErr)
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
	if r, evalErr := filepath.EvalSymlinks(absSrc); evalErr == nil {
		relSrc = r
	}
	if r, evalErr := filepath.EvalSymlinks(absDst); evalErr == nil {
		relDst = r
	}
	if rel, relErr := filepath.Rel(relSrc, relDst); relErr == nil {
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return "", "", fmt.Errorf("destination workspace %q must not be equal to or inside source %q", absDst, absSrc)
		}
	}

	dstRoot, err := os.OpenRoot(absDst)
	if err != nil {
		return "", "", fmt.Errorf("open destination workspace: %w", err)
	}
	defer func() { _ = dstRoot.Close() }()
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
	defer func() { _ = srcRoot.Close() }()

	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return fmt.Errorf("open destination root: %w", err)
	}
	defer func() { _ = dstRoot.Close() }()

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
	defer func() { _ = sf.Close() }()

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
