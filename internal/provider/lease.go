package provider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"

	"github.com/bonjoski/ardent/internal/suite"
)

// SecretFetcher resolves a single key name via Locksmith (or test double).
type SecretFetcher func(ctx context.Context, keyName string) ([]byte, error)

// ErrLeaseCacheZeroized is returned when Zeroize runs while a Prefetch or coalesced wait is active.
var ErrLeaseCacheZeroized = errors.New("lease cache zeroized during prefetch")

type inflightFetch struct {
	done     chan struct{}
	err      error
	zeroized bool
}

// LeaseCache amortizes Locksmith biometric secret retrieval once per unique key across a matrix run.
type LeaseCache struct {
	mu       sync.Mutex
	secrets  map[string][]byte
	inflight map[string]*inflightFetch
	gen      uint64
	fetcher  SecretFetcher
}

// NewLeaseCache creates an amortized secret lease cache backed by `locksmith get <key>`.
func NewLeaseCache(fetcher SecretFetcher) *LeaseCache {
	if fetcher == nil {
		fetcher = defaultLocksmithFetcher
	}
	return &LeaseCache{
		secrets:  make(map[string][]byte),
		inflight: make(map[string]*inflightFetch),
		fetcher:  fetcher,
	}
}

func defaultLocksmithFetcher(ctx context.Context, keyName string) ([]byte, error) {
	if !suite.ValidateLocksmithKey(keyName) {
		return nil, fmt.Errorf("invalid locksmith key name %q", keyName)
	}
	//nolint:gosec // G204: fixed locksmith binary with regex-validated keyName
	cmd := exec.CommandContext(ctx, "locksmith", "get", keyName)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	defer func() {
		raw := out.Bytes()
		for i := range raw {
			raw[i] = 0
		}
		out.Reset()
	}()
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("locksmith get %q failed: %w (%s)", keyName, err, strings.TrimSpace(errBuf.String()))
	}
	val := bytes.TrimSpace(out.Bytes())
	if len(val) == 0 {
		return nil, fmt.Errorf("locksmith returned empty secret for %q", keyName)
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, nil
}

// Prefetch retrieves each unique non-empty locksmith key once upfront before spawning workers,
// releasing l.mu during blocking fetcher I/O while coalescing concurrent fetches per key.
func (l *LeaseCache) Prefetch(ctx context.Context, keys []string) error {
	for _, rawKey := range keys {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		if err := l.prefetchOne(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

func (l *LeaseCache) prefetchOne(ctx context.Context, k string) error {
	l.mu.Lock()
	if _, exists := l.secrets[k]; exists {
		l.mu.Unlock()
		return nil
	}
	entryGen := l.gen
	if call, busy := l.inflight[k]; busy {
		l.mu.Unlock()
		select {
		case <-call.done:
			l.mu.Lock()
			genChanged := l.gen != entryGen
			l.mu.Unlock()
			if call.zeroized || genChanged {
				return ErrLeaseCacheZeroized
			}
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		l.mu.Unlock()
		return err
	}
	call := &inflightFetch{done: make(chan struct{})}
	l.inflight[k] = call
	l.mu.Unlock()

	var (
		val []byte
		err error
	)
	finished := false
	defer func() {
		for i := range val {
			val[i] = 0
		}
		l.mu.Lock()
		if !finished {
			call.err = errors.New("lease cache fetcher panicked")
		}
		delete(l.inflight, k)
		close(call.done)
		l.mu.Unlock()
	}()

	val, err = l.fetcher(ctx, k)
	finished = true

	l.mu.Lock()
	if l.gen != entryGen {
		call.zeroized = true
		call.err = ErrLeaseCacheZeroized
		l.mu.Unlock()
		return ErrLeaseCacheZeroized
	}
	if err != nil {
		call.err = err
		l.mu.Unlock()
		return err
	}
	if _, exists := l.secrets[k]; !exists {
		l.secrets[k] = val
		val = nil
	}
	l.mu.Unlock()
	return nil
}

// Get returns a copy of the prefetched secret string for keyName.
func (l *LeaseCache) Get(keyName string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.secrets[keyName]; ok {
		return string(b)
	}
	return ""
}

// Secrets returns all loaded secret values so downstream stores and traces scrub them.
func (l *LeaseCache) Secrets() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.secrets))
	for _, b := range l.secrets {
		if len(b) > 0 {
			out = append(out, string(b))
		}
	}
	return out
}

// Zeroize overwrites cached secret buffers in memory.
func (l *LeaseCache) Zeroize() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gen++
	for k, b := range l.secrets {
		for i := range b {
			b[i] = 0
		}
		delete(l.secrets, k)
	}
}
