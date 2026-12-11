//go:build !windows

package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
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
	defer root.Close()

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
