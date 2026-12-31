package runner

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bonjoski/ardent/internal/grader"
	"github.com/bonjoski/ardent/internal/provider"
	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/ardent/internal/suite"
)

const (
	// MaxContextFileBytes caps each context_files entry injected into direct-LLM prompts.
	MaxContextFileBytes int64 = 128 * 1024
	// TransportCircuitThreshold is the number of consecutive transport errors before a candidate fails fast.
	TransportCircuitThreshold int32 = 3
)

// Options configures one matrix benchmark run.
type Options struct {
	Store            *store.Store
	TraceDir         string
	SlotDir          string
	TraceAll         bool
	Cache            bool
	FailFastAttempts bool
	GraderExec       sandbox.Executor
	AgentExec        sandbox.Executor
	SecretFetcher    provider.SecretFetcher
	ClientFactory    func(c suite.Candidate, timeout time.Duration) (provider.Client, error)
	Workers          int
	TimeoutSec       int
	Attempts         int
	ProgressWriter   io.Writer
}

// RunReport summarizes a completed `ardent run`.
type RunReport struct {
	Run       store.Run                `json:"run"`
	Summaries []store.CandidateSummary `json:"summaries"`
	Trials    []store.TrialResult      `json:"trials"`
}

type trialJob struct {
	task      suite.Task
	candidate suite.Candidate
	attempt   int
	state     *candidateState
}

type transportCircuitBreaker struct {
	threshold int32
	consec    atomic.Int32
	open      atomic.Bool

	mu      sync.Mutex
	openErr error
}

func newTransportCircuitBreaker(threshold int32) *transportCircuitBreaker {
	return &transportCircuitBreaker{threshold: threshold}
}

func (cb *transportCircuitBreaker) isOpen() (bool, error) {
	if cb == nil || !cb.open.Load() {
		return false, nil
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return true, cb.openErr
}

func (cb *transportCircuitBreaker) recordReachable() {
	if cb == nil || cb.open.Load() {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if !cb.open.Load() {
		cb.consec.Store(0)
	}
}

func (cb *transportCircuitBreaker) recordTransportErr(err error) {
	if cb == nil || err == nil || cb.open.Load() {
		return
	}
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if cb.open.Load() {
		return
	}
	if cb.consec.Add(1) >= cb.threshold {
		cb.openErr = err
		cb.open.Store(true)
	}
}

type candidateState struct {
	candidate    suite.Candidate
	client       provider.Client
	grader       *grader.Grader
	initErr      error
	preflightErr error
	breaker      *transportCircuitBreaker
	maxWorkers   int
}

type candidateWave struct {
	state *candidateState
	jobs  []trialJob
}

type scheduleGroup struct {
	localBarrier bool
	waves        []candidateWave
}

func isLocalGPUProvider(providerName string) bool {
	return providerName == "ollama" || providerName == "mlx"
}

func effectiveCandidateWorkers(c suite.Candidate, globalWorkers int) int {
	w := globalWorkers
	if c.Workers > 0 && c.Workers < w {
		w = c.Workers
	}
	if w < 1 {
		w = 1
	}
	if w > suite.MaxWorkers {
		w = suite.MaxWorkers
	}
	return w
}

func closeClientIdleConns(c provider.Client) {
	if closer, ok := c.(interface{ CloseIdleConnections() }); ok && closer != nil {
		closer.CloseIdleConnections()
	}
}

func buildScheduleGroups(waves []candidateWave) []scheduleGroup {
	var groups []scheduleGroup
	for _, w := range waves {
		if len(w.jobs) == 0 {
			continue
		}
		if isLocalGPUProvider(w.state.candidate.Provider) {
			groups = append(groups, scheduleGroup{localBarrier: true, waves: []candidateWave{w}})
			continue
		}
		if len(groups) > 0 && !groups[len(groups)-1].localBarrier {
			groups[len(groups)-1].waves = append(groups[len(groups)-1].waves, w)
			continue
		}
		groups = append(groups, scheduleGroup{localBarrier: false, waves: []candidateWave{w}})
	}
	return groups
}

// Run executes the full (Tasks x Candidates x Attempts) matrix with bounded concurrency,
// amortized Locksmith key leases, split-brain grading, and Tinmind failure traces.
func Run(ctx context.Context, s *suite.Suite, opts Options) (*RunReport, error) {
	workers, timeoutSec, attempts, err := resolveRunLimits(s, opts)
	if err != nil {
		return nil, err
	}

	slotPool, err := sandbox.NewSlotPool(opts.SlotDir, workers)
	if err != nil {
		return nil, fmt.Errorf("init vm slot pool: %w", err)
	}
	graderExec, agentExec := resolveExecutors(s, opts)
	timeoutDur := time.Duration(timeoutSec) * time.Second

	candStates, err := initCandidateStates(ctx, s, opts, workers, timeoutDur)
	defer closeCandidateClients(candStates)
	if err != nil {
		return nil, err
	}

	// Resolve base_ref once per run BEFORE Locksmith prefetch or DB run creation so bad refs fail fast.
	commitSHA, err := sandbox.ResolveCommitSHA(ctx, s.Repo, s.BaseRef)
	if err != nil {
		return nil, fmt.Errorf("resolve base_ref %q: %w", s.BaseRef, err)
	}

	snapshotDir, contextCache, cleanupSnapshot, err := prepareSnapshotAndContext(ctx, s, candStates, commitSHA)
	if cleanupSnapshot != nil {
		defer cleanupSnapshot()
	}
	if err != nil {
		return nil, err
	}

	leases := provider.NewLeaseCache(opts.SecretFetcher)
	defer leases.Zeroize()
	extraSecrets, err := prefetchCandidateSecrets(ctx, leases, candStates)
	if err != nil {
		return nil, err
	}

	cleanupGoCaches, err := initCandidateGraders(s, graderExec, candStates)
	if cleanupGoCaches != nil {
		defer cleanupGoCaches()
	}
	if err != nil {
		return nil, err
	}

	runID, err := createRunRecord(opts.Store, s, extraSecrets) //nolint:contextcheck // synchronous store write
	if err != nil {
		return nil, err
	}

	results, recordErr := executeSchedule(ctx, s, opts, runID, commitSHA, snapshotDir, contextCache, candStates, slotPool, agentExec, leases, extraSecrets, workers, attempts, timeoutDur)
	return finalizeRunReport(ctx, opts.Store, runID, results, recordErr)
}

func resolveRunLimits(s *suite.Suite, opts Options) (workers, timeoutSec, attempts int, err error) {
	if s == nil {
		return 0, 0, 0, fmt.Errorf("suite is required")
	}
	if len(s.Candidates) == 0 || len(s.Tasks) == 0 {
		return 0, 0, 0, fmt.Errorf("suite must contain at least one candidate and one task")
	}
	if opts.Store == nil {
		return 0, 0, 0, fmt.Errorf("store is required")
	}

	workers = s.Workers
	if opts.Workers < 0 {
		return 0, 0, 0, fmt.Errorf("workers=%d must be >= 0", opts.Workers)
	}
	if opts.Workers > 0 {
		if opts.Workers > suite.MaxWorkers {
			return 0, 0, 0, fmt.Errorf("workers=%d exceeds hard ceiling %d", opts.Workers, suite.MaxWorkers)
		}
		workers = opts.Workers
	}
	timeoutSec = s.TimeoutSec
	if opts.TimeoutSec < 0 {
		return 0, 0, 0, fmt.Errorf("timeout=%d must be >= 0", opts.TimeoutSec)
	}
	if opts.TimeoutSec > 0 {
		if opts.TimeoutSec > suite.MaxTimeoutSec {
			return 0, 0, 0, fmt.Errorf("timeout=%d exceeds hard ceiling %d", opts.TimeoutSec, suite.MaxTimeoutSec)
		}
		timeoutSec = opts.TimeoutSec
	}
	attempts = s.Attempts
	if opts.Attempts < 0 {
		return 0, 0, 0, fmt.Errorf("attempts=%d must be >= 0", opts.Attempts)
	}
	if opts.Attempts > 0 {
		if opts.Attempts > suite.MaxAttempts {
			return 0, 0, 0, fmt.Errorf("attempts=%d exceeds hard ceiling %d", opts.Attempts, suite.MaxAttempts)
		}
		attempts = opts.Attempts
	}
	return workers, timeoutSec, attempts, nil
}

func resolveExecutors(s *suite.Suite, opts Options) (graderExec, agentExec sandbox.Executor) {
	graderExec = opts.GraderExec
	if graderExec == nil {
		graderExec = sandbox.NewAirlockExecutor("airgap")
	}
	agentExec = opts.AgentExec
	if agentExec == nil {
		if s.Sandbox == "airlock" {
			agentExec = sandbox.NewAirlockExecutor("untrusted-agent")
		} else {
			agentExec = sandbox.NewAegisboxExecutor()
		}
	}
	// Untrusted agent executions must never mount a shared run-scoped grader GOCACHE.
	agentExec = sandbox.WithGoCacheDir(agentExec, "")
	return graderExec, agentExec
}

func closeCandidateClients(candStates []*candidateState) {
	for _, cs := range candStates {
		if cs != nil && cs.client != nil {
			closeClientIdleConns(cs.client)
		}
	}
}

// initCandidateStates builds one persistent provider client per non-agent candidate and runs fast upfront Preflight()
// BEFORE Locksmith prefetch so unreachable endpoints never trigger biometric prompts or DB pollution.
func initCandidateStates(ctx context.Context, s *suite.Suite, opts Options, workers int, timeoutDur time.Duration) ([]*candidateState, error) {
	clientFactory := opts.ClientFactory
	if clientFactory == nil {
		clientFactory = defaultClientFactory
	}

	candStates := make([]*candidateState, len(s.Candidates))
	reachableCount := 0
	var preflightFailures []string
	for i, cand := range s.Candidates {
		if err := ctx.Err(); err != nil {
			return candStates, err
		}
		cs := &candidateState{
			candidate:  cand,
			breaker:    newTransportCircuitBreaker(TransportCircuitThreshold),
			maxWorkers: effectiveCandidateWorkers(cand, workers),
		}
		candStates[i] = cs
		if cand.Provider == "agent" {
			reachableCount++
			continue
		}
		client, err := clientFactory(cand, timeoutDur)
		if err != nil {
			cs.initErr = err
			preflightFailures = append(preflightFailures, fmt.Sprintf("%s: init failed: %v", cand.ID, err))
			continue
		}
		cs.client = client
		if pf, ok := client.(provider.Preflighter); ok {
			if err := pf.Preflight(ctx, cand.Model); err != nil {
				if ctx.Err() != nil {
					return candStates, ctx.Err()
				}
				cs.preflightErr = err
				preflightFailures = append(preflightFailures, fmt.Sprintf("%s: %v", cand.ID, err))
				continue
			}
		}
		reachableCount++
	}
	if reachableCount == 0 {
		return candStates, fmt.Errorf("preflight failed for all candidates: %s", strings.Join(preflightFailures, "; "))
	}
	return candStates, nil
}

func prepareSnapshotAndContext(ctx context.Context, s *suite.Suite, candStates []*candidateState, commitSHA string) (string, map[string]cachedContextFile, func(), error) {
	needsCheckout := suiteNeedsCheckout(s, candStates)
	var snapshotDir string
	var cleanup func()
	if needsCheckout {
		dir, err := os.MkdirTemp("", "ardent-snapshot-*")
		if err != nil {
			return "", nil, nil, fmt.Errorf("create base snapshot dir: %w", err)
		}
		snapshotDir = dir
		cleanup = func() { _ = os.RemoveAll(snapshotDir) }

		if err := sandbox.ExportCleanCheckout(ctx, s.Repo, commitSHA, snapshotDir); err != nil {
			return "", nil, cleanup, fmt.Errorf("export base snapshot: %w", err)
		}
		if err := grader.SanitizeWorkspaceInodes(snapshotDir); err != nil {
			return "", nil, cleanup, fmt.Errorf("sanitize base snapshot: %w", err)
		}
	}

	var (
		contextCache map[string]cachedContextFile
		err          error
	)
	if needsCheckout {
		contextCache, err = loadContextCacheFromSnapshot(ctx, snapshotDir, s.Tasks)
	} else {
		contextCache, err = loadContextCacheFromGit(ctx, s.Repo, commitSHA, s.Tasks)
	}
	if err != nil {
		return "", nil, cleanup, err
	}
	return snapshotDir, contextCache, cleanup, nil
}

func prefetchCandidateSecrets(ctx context.Context, leases *provider.LeaseCache, candStates []*candidateState) ([]string, error) {
	var keys []string
	for _, cs := range candStates {
		if cs != nil && cs.initErr == nil && cs.preflightErr == nil && cs.candidate.LocksmithKey != "" {
			keys = append(keys, cs.candidate.LocksmithKey)
		}
	}
	if len(keys) > 0 {
		if err := leases.Prefetch(ctx, keys); err != nil {
			return nil, fmt.Errorf("amortized locksmith prefetch failed: %w", err)
		}
	}
	return leases.Secrets(), nil
}

// initCandidateGraders allocates per-candidate run-scoped 0700 GOCACHE strictly for LocalExecutor command graders
// (preventing cross-candidate poisoning; Airlock/Aegisbox manage isolated internal caches).
func initCandidateGraders(s *suite.Suite, graderExec sandbox.Executor, candStates []*candidateState) (func(), error) {
	baseGrader := grader.New(sandbox.WithGoCacheDir(graderExec, ""))
	var goCacheDirs []string
	cleanup := func() {
		for _, d := range goCacheDirs {
			_ = os.RemoveAll(d)
		}
	}
	allocateGoCache := suiteHasCommandTask(s) && isLocalGraderExecutor(graderExec)
	tmpBase := ""
	if allocateGoCache {
		tmpBase = resolvedTempBaseDir()
	}
	for _, cs := range candStates {
		if cs == nil {
			continue
		}
		if allocateGoCache && cs.initErr == nil && cs.preflightErr == nil && cs.candidate.Provider != "agent" {
			dir, mkErr := os.MkdirTemp(tmpBase, "ardent-gocache-*")
			if mkErr != nil {
				return cleanup, fmt.Errorf("create grader GOCACHE for %q: %w", cs.candidate.ID, mkErr)
			}
			goCacheDirs = append(goCacheDirs, dir)
			if err := store.EnsureSafeDir(dir); err != nil {
				return cleanup, fmt.Errorf("verify grader GOCACHE for %q: %w", cs.candidate.ID, err)
			}
			cs.grader = grader.New(sandbox.WithGoCacheDir(graderExec, dir))
			continue
		}
		cs.grader = baseGrader
	}
	return cleanup, nil
}

func createRunRecord(st *store.Store, s *suite.Suite, extraSecrets []string) (string, error) {
	runID := store.NewRunID()
	runHeader := store.Run{
		RunID:     runID,
		SuiteName: s.Name,
		Repo:      s.Repo,
		BaseRef:   s.BaseRef,
		Sandbox:   s.Sandbox,
		StartedAt: time.Now().UTC(),
		Status:    "running",
	}
	if err := st.CreateRun(runHeader, extraSecrets...); err != nil {
		return "", fmt.Errorf("create run: %w", err)
	}
	return runID, nil
}

func finalizeRunReport(ctx context.Context, st *store.Store, runID string, results []store.TrialResult, recordErr error) (*RunReport, error) {
	passed := 0
	for _, tr := range results {
		if tr.Passed {
			passed++
		}
	}
	status := "completed"
	if ctx.Err() != nil {
		status = "cancelled"
	}
	if err := st.FinishRun(runID, status, len(results), passed); err != nil { //nolint:contextcheck // synchronous store write
		return nil, fmt.Errorf("finish run: %w", err)
	}
	if recordErr != nil {
		return nil, recordErr
	}

	finRun, err := st.GetRun(runID) //nolint:contextcheck // synchronous store read
	if err != nil {
		return nil, err
	}
	trials, err := st.ListTrials(runID) //nolint:contextcheck // synchronous store read
	if err != nil {
		return nil, err
	}
	return &RunReport{
		Run:       *finRun,
		Summaries: store.SummarizeTrials(trials),
		Trials:    trials,
	}, nil
}
