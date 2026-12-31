//go:build windows

package sandbox

import (
	"context"
	"os/exec"
	"sync"
	"time"
)

func (p *SlotPool) acquirePlatform(ctx context.Context) (func(), error) {
	p.mu.Lock()
	if p.winSem == nil {
		p.winSem = make(chan struct{}, p.maxSlots)
	}
	sem := p.winSem
	p.mu.Unlock()

	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 2 * time.Second
}

func tryCloneWorkspaceCoW(_ context.Context, _, _ string) (bool, error) {
	return false, nil
}
