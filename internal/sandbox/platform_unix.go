//go:build !windows

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func (p *SlotPool) acquirePlatform(ctx context.Context) (func(), error) {
	root, err := os.OpenRoot(p.dir)
	if err != nil {
		return nil, fmt.Errorf("open slot dir: %w", err)
	}
	defer func() { _ = root.Close() }()

	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		for i := 0; i < p.maxSlots; i++ {
			name := fmt.Sprintf("slot-%d.lock", i)
			f, err := p.openSlotFile(root, name)
			if err != nil {
				return nil, fmt.Errorf("open slot lock %q: %w", name, err)
			}
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err == nil {
				var once sync.Once
				release := func() {
					once.Do(func() {
						_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
						_ = f.Close()
					})
				}
				return release, nil
			}
			_ = f.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
}

func sameFilesystem(a, b string) bool {
	fiA, err := os.Lstat(a)
	if err != nil {
		return false
	}
	fiB, err := os.Lstat(b)
	if err != nil {
		return false
	}
	stA, okA := fiA.Sys().(*syscall.Stat_t)
	stB, okB := fiB.Sys().(*syscall.Stat_t)
	if !okA || !okB {
		return false
	}
	return stA.Dev == stB.Dev
}

func tryCloneWorkspaceCoW(ctx context.Context, srcDir, dstDir string) (bool, error) {
	if runtime.GOOS != "darwin" || !sameFilesystem(srcDir, dstDir) {
		return false, nil
	}
	cmd := exec.CommandContext(ctx, "/bin/cp", "-cRP", "--", srcDir+"/.", dstDir)
	cmd.Env = []string{"PATH=/bin:/usr/bin"}
	configureProcessGroup(cmd)

	stderrBuf := &cappedBuffer{limit: maxGitStderrMeta}
	cmd.Stderr = stderrBuf
	if err := cmd.Run(); err != nil {
		return true, fmt.Errorf("apfs CoW clone failed: %w (%s)", err, strings.TrimSpace(stderrBuf.String()))
	}
	return true, nil
}
