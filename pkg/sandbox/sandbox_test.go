package sandbox

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
