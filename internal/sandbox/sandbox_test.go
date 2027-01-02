package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSlotPool_EnforcesBoundedConcurrency(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "slots")
	pool, err := NewSlotPool(dir, 2)
	if err != nil {
		t.Fatalf("NewSlotPool: %v", err)
	}

	var active atomic.Int32
	var maxObserved atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rel, err := pool.Acquire(ctx)
			if err != nil {
				t.Errorf("Acquire: %v", err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			// Real-OS hold window required: keeps the flock lockfile slot occupied so concurrent
			// goroutines contend on the 2-slot SlotPool.
			time.Sleep(35 * time.Millisecond)
			active.Add(-1)
			rel()
		}()
	}
	wg.Wait()

	if maxObserved.Load() > 2 {
		t.Fatalf("observed %d concurrent slots, hard bound was 2", maxObserved.Load())
	}
}

func TestSlotPool_RejectsOverCeiling(t *testing.T) {
	if _, err := NewSlotPool(filepath.Join(t.TempDir(), "slots"), 8); err == nil {
		t.Fatal("expected error when slots > MaxWorkers")
	}
}

func TestExportCleanCheckout_StripsGitAndSymlinks(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "evil_link")); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main.go", "evil_link")
	runGit("commit", "--no-gpg-sign", "-m", "init")

	dest := filepath.Join(t.TempDir(), "clean")
	if err := ExportCleanCheckout(context.Background(), repo, "HEAD", dest); err != nil {
		t.Fatalf("ExportCleanCheckout: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "main.go")); err != nil {
		t.Fatalf("expected main.go in clean checkout: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dest, ".git")); !os.IsNotExist(err) {
		t.Fatal(".git directory must not exist in clean checkout")
	}
	if _, err := os.Lstat(filepath.Join(dest, "evil_link")); !os.IsNotExist(err) {
		t.Fatal("symlink must be stripped during clean checkout")
	}
}

func TestCappedBuffer_TruncatesAtLimit(t *testing.T) {
	cb := &cappedBuffer{limit: 16}
	_, _ = cb.Write([]byte("0123456789abcdefZZZZZZZZ"))
	if !cb.truncated {
		t.Fatal("expected truncation flag")
	}
	if len(cb.buf.Bytes()) != 16 {
		t.Fatalf("buf len = %d, want 16", len(cb.buf.Bytes()))
	}
}

func initTestGitRepo(t *testing.T) (string, string) {
	t.Helper()
	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	if err := os.MkdirAll(filepath.Join(repo, "pkg", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg", "sub", "file.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "run.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "literal[a].txt"), []byte("literal-only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("wrong-glob-match\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "evil_link")); err != nil {
		t.Fatal(err)
	}
	runGit("add", "-f", ".")
	runGit("commit", "--no-gpg-sign", "-m", "init")
	sha := runGit("rev-parse", "HEAD")
	return repo, sha
}

func TestResolveCommitSHA_CanonicalAndRejectsUnsafe(t *testing.T) {
	repo, wantSHA := initTestGitRepo(t)
	gotSHA, err := ResolveCommitSHA(context.Background(), repo, "HEAD")
	if err != nil {
		t.Fatalf("ResolveCommitSHA(HEAD): %v", err)
	}
	if gotSHA != wantSHA {
		t.Fatalf("got %q, want %q", gotSHA, wantSHA)
	}
	if !regexp.MustCompile(`^[0-9a-f]{40}(?:[0-9a-f]{24})?$`).MatchString(gotSHA) {
		t.Fatalf("non-canonical SHA %q", gotSHA)
	}
	for _, bad := range []string{"--all", "-n", "a..b", "HEAD@{0}", "nonexistent-ref"} {
		if _, err := ResolveCommitSHA(context.Background(), repo, bad); err == nil {
			t.Fatalf("expected ResolveCommitSHA(%q) to fail", bad)
		}
	}
}

func TestReadGitBlob_ZeroCheckoutAndFailClosed(t *testing.T) {
	repo, sha := initTestGitRepo(t)

	got, err := ReadGitBlob(context.Background(), repo, sha, "pkg/sub/file.go", 1024)
	if err != nil || string(got) != "package sub\n" {
		t.Fatalf("ReadGitBlob nested: got=%q err=%v", string(got), err)
	}
	gotExec, err := ReadGitBlob(context.Background(), repo, sha, "run.sh", 1024)
	if err != nil || string(gotExec) != "#!/bin/sh\n" {
		t.Fatalf("ReadGitBlob exec: got=%q err=%v", string(gotExec), err)
	}
	gotLit, err := ReadGitBlob(context.Background(), repo, sha, "literal[a].txt", 1024)
	if err != nil || string(gotLit) != "literal-only\n" {
		t.Fatalf("ReadGitBlob literal pathspec: got=%q err=%v", string(gotLit), err)
	}

	// Refuse symlink, directory/tree, sensitive path, traversal, missing, non-SHA ref, and oversized cap.
	cases := []struct {
		name string
		ref  string
		path string
		cap  int64
	}{
		{"symlink", sha, "evil_link", 1024},
		{"directory-tree", sha, "pkg/sub", 1024},
		{"sensitive-env", sha, ".env", 1024},
		{"sensitive-git", sha, ".git/config", 1024},
		{"traversal", sha, "../outside", 1024},
		{"flag-path", sha, "-n", 1024},
		{"missing", sha, "does-not-exist.go", 1024},
		{"non-sha-ref", "HEAD", "pkg/sub/file.go", 1024},
		{"oversized", sha, "pkg/sub/file.go", 4},
	}
	for _, tc := range cases {
		if data, err := ReadGitBlob(context.Background(), repo, tc.ref, tc.path, tc.cap); err == nil {
			t.Fatalf("case %s: expected error, got data=%q", tc.name, string(data))
		}
	}
}

func TestCloneWorkspace_ClonesPreservesModesAndRejectsUnsafeDst(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "nested", "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "bin.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(t.TempDir(), "clone")
	if err := CloneWorkspace(context.Background(), src, dst); err != nil {
		t.Fatalf("CloneWorkspace: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "nested", "a.txt"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("cloned file mismatch: data=%q err=%v", string(data), err)
	}
	fi, err := os.Stat(filepath.Join(dst, "bin.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable bit preserved, got mode %04o", fi.Mode().Perm())
	}

	// Empty snapshot clones cleanly.
	emptySrc := t.TempDir()
	emptyDst := filepath.Join(t.TempDir(), "empty-clone")
	if err := CloneWorkspace(context.Background(), emptySrc, emptyDst); err != nil {
		t.Fatalf("CloneWorkspace empty: %v", err)
	}

	// Non-empty destination refused.
	if err := CloneWorkspace(context.Background(), src, dst); err == nil {
		t.Fatal("expected non-empty dst to be rejected")
	}
	// Symlink destination refused.
	symDst := filepath.Join(t.TempDir(), "sym-dst")
	if err := os.Symlink(emptyDst, symDst); err != nil {
		t.Fatal(err)
	}
	if err := CloneWorkspace(context.Background(), src, symDst); err == nil {
		t.Fatal("expected symlink dst to be rejected")
	}
	// Symlink source refused.
	symSrc := filepath.Join(t.TempDir(), "sym-src")
	if err := os.Symlink(src, symSrc); err != nil {
		t.Fatal(err)
	}
	if err := CloneWorkspace(context.Background(), symSrc, filepath.Join(t.TempDir(), "d")); err == nil {
		t.Fatal("expected symlink src to be rejected")
	}
	// Destination equal to or nested inside source refused.
	if err := CloneWorkspace(context.Background(), src, src); err == nil {
		t.Fatal("expected dst == src to be rejected")
	}
	if err := CloneWorkspace(context.Background(), src, filepath.Join(src, "nested", "child-dst")); err == nil {
		t.Fatal("expected dst nested inside src to be rejected")
	}
}

func TestExportCleanCheckout_RejectsLocalGitFilter(t *testing.T) {
	repo, sha := initTestGitRepo(t)
	marker := filepath.Join(t.TempDir(), "pwned")
	script := filepath.Join(t.TempDir(), "smudge.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch \""+marker+"\"\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("config", "filter.evil.smudge", script)
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.go filter=evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "clean")
	if err := ExportCleanCheckout(context.Background(), repo, sha, dest); err == nil {
		t.Fatal("expected git archive with configured filter.evil.smudge to be rejected fail-closed")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("security failure: filter.evil.smudge executed during ExportCleanCheckout")
	}
}

func TestCopyDirConfined_RefusesSymlinkAndFIFO(t *testing.T) {
	// Clean tree with executable bit succeeds.
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "dir", "exec.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if err := copyDirConfined(context.Background(), src, dst); err != nil {
		t.Fatalf("copyDirConfined clean: %v", err)
	}
	fi, err := os.Stat(filepath.Join(dst, "dir", "exec.sh"))
	if err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected exec mode preserved, fi=%v err=%v", fi, err)
	}

	// Symlink refused.
	symSrc := t.TempDir()
	if err := os.Symlink("/etc/passwd", filepath.Join(symSrc, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := copyDirConfined(context.Background(), symSrc, t.TempDir()); err == nil {
		t.Fatal("expected symlink to be refused by copyDirConfined")
	}

	// FIFO refused.
	fifoSrc := t.TempDir()
	if err := unix.Mkfifo(filepath.Join(fifoSrc, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyDirConfined(context.Background(), fifoSrc, t.TempDir()); err == nil {
		t.Fatal("expected FIFO to be refused by copyDirConfined")
	}
}

func TestWithGoCacheDir_NonMutatingAndSafeValidation(t *testing.T) {
	orig := &LocalExecutor{GoCacheDir: "/orig"}
	updated := WithGoCacheDir(orig, "/new").(*LocalExecutor)
	if orig.GoCacheDir != "/orig" || updated.GoCacheDir != "/new" {
		t.Fatalf("WithGoCacheDir mutated original: orig=%q updated=%q", orig.GoCacheDir, updated.GoCacheDir)
	}
	stripped := WithGoCacheDir(updated, "").(*LocalExecutor)
	if stripped.GoCacheDir != "" {
		t.Fatalf("expected stripped GoCacheDir, got %q", stripped.GoCacheDir)
	}
	if got := extractEnvKeys([]string{"OK=1", "GOCACHE=/evil", "gocache=/evil"}); len(got) != 1 || got[0] != "OK" {
		t.Fatalf("extractEnvKeys leaked GOCACHE: %v", got)
	}

	safeCache := filepath.Join(t.TempDir(), "gocache")
	if err := os.MkdirAll(safeCache, 0o700); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	res, err := (LocalExecutor{GoCacheDir: safeCache}).Run(context.Background(), ws, []string{"go", "env", "GOCACHE"}, []string{"GOCACHE=/override"})
	if err != nil {
		t.Fatalf("LocalExecutor with safeCache: %v", err)
	}
	if strings.TrimSpace(res.Stdout) != safeCache {
		t.Fatalf("expected GOCACHE=%q (ignoring extraEnv override), got %q", safeCache, strings.TrimSpace(res.Stdout))
	}

	// Default (unset) uses ephemeral tmpHome/gocache and ignores extraEnv GOCACHE.
	resEph, err := (LocalExecutor{}).Run(context.Background(), ws, []string{"go", "env", "GOCACHE"}, []string{"GOCACHE=" + safeCache})
	if err != nil {
		t.Fatalf("LocalExecutor ephemeral: %v", err)
	}
	gotEph := strings.TrimSpace(resEph.Stdout)
	if gotEph == safeCache || !strings.HasSuffix(gotEph, string(filepath.Separator)+"gocache") {
		t.Fatalf("expected isolated ephemeral gocache, got %q", gotEph)
	}

	// World-readable/writable cache dir rejected fail-closed.
	badPerms := filepath.Join(t.TempDir(), "badcache")
	if err := os.MkdirAll(badPerms, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badPerms, 0o755)
	if _, err := (LocalExecutor{GoCacheDir: badPerms}).Run(context.Background(), ws, []string{"go", "env", "GOCACHE"}, nil); err == nil {
		t.Fatal("expected 0755 GoCacheDir to be rejected fail-closed")
	}

	// Symlinked cache dir rejected fail-closed.
	symCache := filepath.Join(t.TempDir(), "symcache")
	if err := os.Symlink(safeCache, symCache); err != nil {
		t.Fatal(err)
	}
	if _, err := (LocalExecutor{GoCacheDir: symCache}).Run(context.Background(), ws, []string{"go", "env", "GOCACHE"}, nil); err == nil {
		t.Fatal("expected symlink GoCacheDir to be rejected fail-closed")
	}
}
