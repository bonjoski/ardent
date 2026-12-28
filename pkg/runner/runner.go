package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bonjoski/ardent/pkg/grader"
	"github.com/bonjoski/ardent/pkg/provider"
	"github.com/bonjoski/ardent/pkg/sandbox"
	"github.com/bonjoski/ardent/pkg/store"
	"github.com/bonjoski/ardent/pkg/suite"
	"github.com/bonjoski/tinmind/pkg/redact"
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

// IsCacheEligible reports whether candidate trials are deterministic direct-LLM calls safe for trial_cache.
// Only non-agent candidates with an explicit temperature == 0 are eligible.
func IsCacheEligible(c suite.Candidate) bool {
	return c.Provider != "agent" && c.Temperature != nil && *c.Temperature == 0
}

type cacheContextDigest struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type trialCacheKeyPayload struct {
	Version      string               `json:"version"`
	CommitSHA    string               `json:"commit_sha"`
	Provider     string               `json:"provider"`
	Endpoint     string               `json:"endpoint"`
	Model        string               `json:"model"`
	SystemPrompt string               `json:"system_prompt"`
	Format       string               `json:"format"`
	MaxTokens    int                  `json:"max_tokens"`
	Think        string               `json:"think"`
	Temperature  string               `json:"temperature"`
	UserPrompt   string               `json:"user_prompt"`
	ContextFiles []cacheContextDigest `json:"context_files"`
	Grader       suite.GraderConfig   `json:"grader"`
}

// ComputeTrialCacheKey computes the deterministic SHA-256 content-addressed key for a trial.
func ComputeTrialCacheKey(commitSHA string, cand suite.Candidate, task suite.Task, userPrompt string, contextCache map[string]cachedContextFile) (string, error) {
	thinkStr := "nil"
	if cand.Think != nil {
		if *cand.Think {
			thinkStr = "true"
		} else {
			thinkStr = "false"
		}
	}
	ctxDigests := make([]cacheContextDigest, 0, len(task.ContextFiles))
	for _, rel := range task.ContextFiles {
		clean := canonicalContextPath(rel)
		entry, ok := contextCache[clean]
		if !ok {
			return "", fmt.Errorf("context file %q missing from run cache", clean)
		}
		if entry.err != nil {
			return "", entry.err
		}
		sum := sha256.Sum256(entry.data)
		ctxDigests = append(ctxDigests, cacheContextDigest{
			Path:   clean,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	payload := trialCacheKeyPayload{
		Version:      "trial-cache-v1",
		CommitSHA:    commitSHA,
		Provider:     cand.Provider,
		Endpoint:     strings.TrimRight(strings.TrimSpace(cand.Endpoint), "/"),
		Model:        cand.Model,
		SystemPrompt: cand.ResolvedSystemPrompt,
		Format:       cand.Format,
		MaxTokens:    cand.MaxTokens,
		Think:        thinkStr,
		Temperature:  "0",
		UserPrompt:   userPrompt,
		ContextFiles: ctxDigests,
		Grader:       task.Grader,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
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
	if s == nil {
		return nil, fmt.Errorf("suite is required")
	}
	if len(s.Candidates) == 0 || len(s.Tasks) == 0 {
		return nil, fmt.Errorf("suite must contain at least one candidate and one task")
	}
	if opts.Store == nil {
		return nil, fmt.Errorf("store is required")
	}

	workers := s.Workers
	if opts.Workers < 0 {
		return nil, fmt.Errorf("workers=%d must be >= 0", opts.Workers)
	}
	if opts.Workers > 0 {
		if opts.Workers > suite.MaxWorkers {
			return nil, fmt.Errorf("workers=%d exceeds hard ceiling %d", opts.Workers, suite.MaxWorkers)
		}
		workers = opts.Workers
	}
	timeoutSec := s.TimeoutSec
	if opts.TimeoutSec < 0 {
		return nil, fmt.Errorf("timeout=%d must be >= 0", opts.TimeoutSec)
	}
	if opts.TimeoutSec > 0 {
		if opts.TimeoutSec > suite.MaxTimeoutSec {
			return nil, fmt.Errorf("timeout=%d exceeds hard ceiling %d", opts.TimeoutSec, suite.MaxTimeoutSec)
		}
		timeoutSec = opts.TimeoutSec
	}
	attempts := s.Attempts
	if opts.Attempts < 0 {
		return nil, fmt.Errorf("attempts=%d must be >= 0", opts.Attempts)
	}
	if opts.Attempts > 0 {
		if opts.Attempts > suite.MaxAttempts {
			return nil, fmt.Errorf("attempts=%d exceeds hard ceiling %d", opts.Attempts, suite.MaxAttempts)
		}
		attempts = opts.Attempts
	}

	slotPool, err := sandbox.NewSlotPool(opts.SlotDir, workers)
	if err != nil {
		return nil, fmt.Errorf("init vm slot pool: %w", err)
	}

	graderExec := opts.GraderExec
	if graderExec == nil {
		graderExec = sandbox.NewAirlockExecutor("airgap")
	}
	agentExec := opts.AgentExec
	if agentExec == nil {
		if s.Sandbox == "airlock" {
			agentExec = sandbox.NewAirlockExecutor("untrusted-agent")
		} else {
			agentExec = sandbox.NewAegisboxExecutor()
		}
	}
	// Untrusted agent executions must never mount a shared run-scoped grader GOCACHE.
	agentExec = sandbox.WithGoCacheDir(agentExec, "")

	clientFactory := opts.ClientFactory
	if clientFactory == nil {
		clientFactory = defaultClientFactory
	}

	// Build one persistent provider client per non-agent candidate and run fast upfront Preflight()
	// BEFORE Locksmith prefetch so unreachable endpoints never trigger biometric prompts or DB pollution.
	timeoutDur := time.Duration(timeoutSec) * time.Second
	candStates := make([]*candidateState, len(s.Candidates))
	defer func() {
		for _, cs := range candStates {
			if cs != nil && cs.client != nil {
				closeClientIdleConns(cs.client)
			}
		}
	}()

	reachableCount := 0
	var preflightFailures []string
	for i, cand := range s.Candidates {
		if err := ctx.Err(); err != nil {
			return nil, err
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
					return nil, ctx.Err()
				}
				cs.preflightErr = err
				preflightFailures = append(preflightFailures, fmt.Sprintf("%s: %v", cand.ID, err))
				continue
			}
		}
		reachableCount++
	}
	if reachableCount == 0 {
		return nil, fmt.Errorf("preflight failed for all candidates: %s", strings.Join(preflightFailures, "; "))
	}

	// Resolve base_ref once per run BEFORE Locksmith prefetch or DB run creation so bad refs fail fast.
	commitSHA, err := sandbox.ResolveCommitSHA(ctx, s.Repo, s.BaseRef)
	if err != nil {
		return nil, fmt.Errorf("resolve base_ref %q: %w", s.BaseRef, err)
	}

	needsCheckout := suiteNeedsCheckout(s, candStates)
	var snapshotDir string
	if needsCheckout {
		snapshotDir, err = os.MkdirTemp("", "ardent-snapshot-*")
		if err != nil {
			return nil, fmt.Errorf("create base snapshot dir: %w", err)
		}
		defer os.RemoveAll(snapshotDir)

		if err := sandbox.ExportCleanCheckout(ctx, s.Repo, commitSHA, snapshotDir); err != nil {
			return nil, fmt.Errorf("export base snapshot: %w", err)
		}
		if err := grader.SanitizeWorkspaceInodes(snapshotDir); err != nil {
			return nil, fmt.Errorf("sanitize base snapshot: %w", err)
		}
	}

	var contextCache map[string]cachedContextFile
	if needsCheckout {
		contextCache, err = loadContextCacheFromSnapshot(ctx, snapshotDir, s.Tasks)
	} else {
		contextCache, err = loadContextCacheFromGit(ctx, s.Repo, commitSHA, s.Tasks)
	}
	if err != nil {
		return nil, err
	}

	// Amortize Locksmith lookups strictly for reachable candidates before spawning workers (zero mid-matrix stalls).
	leases := provider.NewLeaseCache(opts.SecretFetcher)
	defer leases.Zeroize()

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
	extraSecrets := leases.Secrets()

	// Allocate per-candidate run-scoped 0700 GOCACHE strictly for LocalExecutor command graders
	// (preventing cross-candidate poisoning; Airlock/Aegisbox manage isolated internal caches).
	// Agent candidates always keep ephemeral tmpHome/gocache.
	baseGrader := grader.New(sandbox.WithGoCacheDir(graderExec, ""))
	var goCacheDirs []string
	defer func() {
		for _, d := range goCacheDirs {
			_ = os.RemoveAll(d)
		}
	}()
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
				return nil, fmt.Errorf("create grader GOCACHE for %q: %w", cs.candidate.ID, mkErr)
			}
			goCacheDirs = append(goCacheDirs, dir)
			if err := store.EnsureSafeDir(dir); err != nil {
				return nil, fmt.Errorf("verify grader GOCACHE for %q: %w", cs.candidate.ID, err)
			}
			cs.grader = grader.New(sandbox.WithGoCacheDir(graderExec, dir))
			continue
		}
		cs.grader = baseGrader
	}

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
	if err := opts.Store.CreateRun(runHeader, extraSecrets...); err != nil {
		return nil, fmt.Errorf("create run: %w", err)
	}

	initialAttempts := attempts
	if opts.FailFastAttempts && attempts > 1 {
		initialAttempts = 1
	}
	totalJobs := len(s.Tasks) * len(s.Candidates) * attempts
	waves := make([]candidateWave, len(s.Candidates))
	for i, cand := range s.Candidates {
		cs := candStates[i]
		if opts.ProgressWriter != nil && (cs.initErr != nil || cs.preflightErr != nil) {
			reason := cs.preflightErr
			if cs.initErr != nil {
				reason = cs.initErr
			}
			fmt.Fprintf(opts.ProgressWriter, "  [SKIP] candidate=%-20s preflight failed: %v\n", cand.ID, reason)
		}
		waveJobs := make([]trialJob, 0, len(s.Tasks)*initialAttempts)
		for _, task := range s.Tasks {
			for a := 1; a <= initialAttempts; a++ {
				waveJobs = append(waveJobs, trialJob{task: task, candidate: cand, attempt: a, state: cs})
			}
		}
		waves[i] = candidateWave{state: cs, jobs: waveJobs}
	}

	var (
		mu        sync.Mutex
		results   = make([]store.TrialResult, 0, totalJobs)
		recordErr error
	)

	runOneJob := func(j trialJob) store.TrialResult {
		tr := executeTrial(ctx, trialEnv{
			runID:        runID,
			suite:        s,
			store:        opts.Store,
			commitSHA:    commitSHA,
			useCache:     opts.Cache,
			snapshotDir:  snapshotDir,
			contextCache: contextCache,
			job:          j,
			candState:    j.state,
			timeout:      timeoutDur,
			slotPool:     slotPool,
			grader:       j.state.grader,
			agentExec:    agentExec,
			leases:       leases,
			extraSecrets: extraSecrets,
			traceDir:     opts.TraceDir,
			traceAll:     opts.TraceAll,
		})
		recErr := opts.Store.RecordTrial(tr, extraSecrets...)

		mu.Lock()
		if recErr != nil && recordErr == nil {
			recordErr = fmt.Errorf("record trial (%s/%s#%d): %w", tr.CandidateID, tr.TaskID, tr.Attempt, recErr)
		}
		results = append(results, tr)
		if opts.ProgressWriter != nil {
			mark := "PASS"
			if !tr.Passed {
				mark = "FAIL"
			}
			cachedTag := ""
			if tr.Cached {
				cachedTag = " cached=true"
			}
			fmt.Fprintf(opts.ProgressWriter, "  [%s] candidate=%-20s task=%-18s attempt=%d dur=%dms inf=%dms grade=%dms diff=%d%s\n",
				mark, tr.CandidateID, tr.TaskID, tr.Attempt, tr.Duration.Milliseconds(), tr.InferenceDuration.Milliseconds(), tr.GradeDuration.Milliseconds(), tr.DiffLines, cachedTag)
		}
		mu.Unlock()
		return tr
	}

	for _, group := range buildScheduleGroups(waves) {
		if ctx.Err() != nil {
			break
		}
		groupWorkers := workers
		if group.localBarrier {
			groupWorkers = group.waves[0].state.maxWorkers
		}
		runWaveGroup(ctx, group.waves, groupWorkers, attempts, opts.FailFastAttempts, runOneJob)
	}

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
	if err := opts.Store.FinishRun(runID, status, len(results), passed); err != nil {
		return nil, fmt.Errorf("finish run: %w", err)
	}
	if recordErr != nil {
		return nil, recordErr
	}

	finRun, err := opts.Store.GetRun(runID)
	if err != nil {
		return nil, err
	}
	trials, err := opts.Store.ListTrials(runID)
	if err != nil {
		return nil, err
	}
	return &RunReport{
		Run:       *finRun,
		Summaries: store.SummarizeTrials(trials),
		Trials:    trials,
	}, nil
}

func runWaveGroup(ctx context.Context, waves []candidateWave, groupWorkers, maxAttempts int, failFastAttempts bool, runOneJob func(trialJob) store.TrialResult) {
	var remaining []trialJob
	for _, w := range waves {
		remaining = append(remaining, w.jobs...)
	}
	if len(remaining) == 0 || ctx.Err() != nil {
		return
	}
	if groupWorkers < 1 {
		groupWorkers = 1
	}

	var (
		mu            sync.Mutex
		cond          = sync.NewCond(&mu)
		inFlight      = make(map[*candidateState]int, len(waves))
		totalInFlight int
		wg            sync.WaitGroup
	)
	stopWake := context.AfterFunc(ctx, func() {
		mu.Lock()
		cond.Broadcast()
		mu.Unlock()
	})
	defer stopWake()

	for {
		mu.Lock()
		pickedIdx := -1
		for {
			if ctx.Err() != nil {
				mu.Unlock()
				wg.Wait()
				return
			}
			if len(remaining) == 0 && totalInFlight == 0 {
				mu.Unlock()
				wg.Wait()
				return
			}
			if totalInFlight < groupWorkers {
				for i, j := range remaining {
					if inFlight[j.state] < j.state.maxWorkers {
						pickedIdx = i
						break
					}
				}
			}
			if pickedIdx >= 0 {
				break
			}
			cond.Wait()
		}
		picked := remaining[pickedIdx]
		remaining = append(remaining[:pickedIdx], remaining[pickedIdx+1:]...)
		totalInFlight++
		inFlight[picked.state]++
		mu.Unlock()

		wg.Add(1)
		go func(j trialJob) {
			defer wg.Done()
			var (
				tr  store.TrialResult
				ran bool
			)
			defer func() {
				mu.Lock()
				totalInFlight--
				inFlight[j.state]--
				if failFastAttempts && maxAttempts > 1 && ran && tr.Passed && j.attempt < maxAttempts && ctx.Err() == nil {
					next := j
					next.attempt = j.attempt + 1
					remaining = append(remaining, next)
				}
				cond.Broadcast()
				mu.Unlock()
			}()
			if ctx.Err() != nil {
				return
			}
			tr = runOneJob(j)
			ran = true
		}(picked)
	}
}

type cachedContextFile struct {
	data []byte
	err  error
}

func suiteNeedsCheckout(s *suite.Suite, candStates []*candidateState) bool {
	for _, t := range s.Tasks {
		if t.Grader.Type != "json-schema" {
			return true
		}
	}
	for _, cs := range candStates {
		if cs != nil && cs.initErr == nil && cs.preflightErr == nil && cs.candidate.Provider == "agent" {
			return true
		}
	}
	return false
}

func suiteHasCommandTask(s *suite.Suite) bool {
	for _, t := range s.Tasks {
		if t.Grader.Type == "command" {
			return true
		}
	}
	return false
}

func isLocalGraderExecutor(execImpl sandbox.Executor) bool {
	switch e := execImpl.(type) {
	case sandbox.LocalExecutor:
		return true
	case *sandbox.LocalExecutor:
		return e != nil
	default:
		return false
	}
}

func resolvedTempBaseDir() string {
	dir := os.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != "" {
		return resolved
	}
	return dir
}

func canonicalContextPath(rel string) string {
	return filepath.ToSlash(filepath.Clean(rel))
}

func loadContextCacheFromGit(ctx context.Context, repoPath, commitSHA string, tasks []suite.Task) (map[string]cachedContextFile, error) {
	cache := make(map[string]cachedContextFile)
	for _, t := range tasks {
		for _, rel := range t.ContextFiles {
			clean := canonicalContextPath(rel)
			if _, seen := cache[clean]; seen {
				continue
			}
			data, err := sandbox.ReadGitBlob(ctx, repoPath, commitSHA, clean, MaxContextFileBytes)
			if err != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			cache[clean] = cachedContextFile{data: data, err: err}
		}
	}
	return cache, nil
}

func loadContextCacheFromSnapshot(ctx context.Context, snapshotDir string, tasks []suite.Task) (map[string]cachedContextFile, error) {
	cache := make(map[string]cachedContextFile)
	if !tasksHaveContextFiles(tasks) {
		return cache, nil
	}
	root, err := os.OpenRoot(snapshotDir)
	if err != nil {
		return nil, fmt.Errorf("open snapshot root: %w", err)
	}
	defer root.Close()

	for _, t := range tasks {
		for _, rel := range t.ContextFiles {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			clean := canonicalContextPath(rel)
			if _, seen := cache[clean]; seen {
				continue
			}
			data, readErr := readContextFileConfined(root, clean)
			cache[clean] = cachedContextFile{data: data, err: readErr}
		}
	}
	return cache, nil
}

func tasksHaveContextFiles(tasks []suite.Task) bool {
	for _, t := range tasks {
		if len(t.ContextFiles) > 0 {
			return true
		}
	}
	return false
}

func readContextFileConfined(root *os.Root, cleanRel string) ([]byte, error) {
	if err := suite.ValidateRelativeSafePath(cleanRel); err != nil {
		return nil, err
	}
	if suite.IsSensitiveRepoPath(cleanRel) {
		return nil, fmt.Errorf("restricted context file %q refused fail-closed", cleanRel)
	}
	fi, err := root.Lstat(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("open context file %q: %w", cleanRel, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("context file %q is a symlink (refused fail-closed)", cleanRel)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("context file %q is not a regular file", cleanRel)
	}
	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("open context file %q: %w", cleanRel, err)
	}
	defer f.Close()
	data, readErr := io.ReadAll(io.LimitReader(f, MaxContextFileBytes+1))
	if readErr != nil {
		return nil, readErr
	}
	if int64(len(data)) > MaxContextFileBytes {
		return nil, fmt.Errorf("context file %q exceeds %d byte cap", cleanRel, MaxContextFileBytes)
	}
	return data, nil
}

type trialEnv struct {
	runID        string
	suite        *suite.Suite
	store        *store.Store
	commitSHA    string
	useCache     bool
	snapshotDir  string
	contextCache map[string]cachedContextFile
	job          trialJob
	candState    *candidateState
	timeout      time.Duration
	slotPool     *sandbox.SlotPool
	grader       *grader.Grader
	agentExec    sandbox.Executor
	leases       *provider.LeaseCache
	extraSecrets []string
	traceDir     string
	traceAll     bool
}

func cloneSanitizedWorkspace(ctx context.Context, snapshotDir, prefix string) (string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", err
	}
	if err := sandbox.CloneWorkspace(ctx, snapshotDir, dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if err := grader.SanitizeWorkspaceInodes(dir); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func executeTrial(parentCtx context.Context, env trialEnv) store.TrialResult {
	start := time.Now()
	tr := store.TrialResult{
		RunID:       env.runID,
		TaskID:      env.job.task.ID,
		CandidateID: env.job.candidate.ID,
		Attempt:     env.job.attempt,
		ExitCode:    1,
		CreatedAt:   time.Now().UTC(),
	}

	if env.candState != nil {
		if env.candState.initErr != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("init provider client: %v", env.candState.initErr)
			return tr
		}
		if env.candState.preflightErr != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("preflight failed: %v", env.candState.preflightErr)
			return tr
		}
		if open, cause := env.candState.breaker.isOpen(); open {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("circuit breaker open after %d consecutive transport failures: %v", TransportCircuitThreshold, cause)
			return tr
		}
	}

	if err := parentCtx.Err(); err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("cancelled before trial start: %v", err)
		return tr
	}

	trialCtx, cancel := context.WithTimeout(parentCtx, env.timeout)
	defer cancel()

	var (
		cleanDir  string
		patch     []byte
		rawOutput string
		cacheKey  string
	)
	defer func() {
		if cleanDir != "" {
			_ = os.RemoveAll(cleanDir)
		}
	}()

	if env.job.candidate.Provider == "agent" {
		var err error
		cleanDir, err = cloneSanitizedWorkspace(trialCtx, env.snapshotDir, "ardent-clean-*")
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("clean checkout failed: %v", err)
			return tr
		}
		candDir, err := cloneSanitizedWorkspace(trialCtx, env.snapshotDir, "ardent-cand-*")
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("candidate checkout failed: %v", err)
			return tr
		}
		defer os.RemoveAll(candDir)

		var agentEnv []string
		if env.job.candidate.LocksmithKey != "" {
			if val := env.leases.Get(env.job.candidate.LocksmithKey); val != "" {
				agentEnv = append(agentEnv, env.job.candidate.LocksmithKey+"="+val)
			}
		}
		agentPrompt := env.job.task.Prompt
		if strings.TrimSpace(env.job.candidate.ResolvedSystemPrompt) != "" {
			agentPrompt = env.job.candidate.ResolvedSystemPrompt + "\n\n" + agentPrompt
		}
		agentArgv := buildAgentArgv(env.job.candidate.AgentCmd, agentPrompt)

		// Hold sandbox slot strictly around untrusted agent execution (never during diff extraction or json-schema grading).
		releaseSlot, err := env.slotPool.Acquire(trialCtx)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("slot acquire failed: %v", err)
			return tr
		}
		inferStart := time.Now()
		execRes, err := env.agentExec.Run(trialCtx, candDir, agentArgv, agentEnv)
		tr.InferenceDuration = time.Since(inferStart)
		releaseSlot()

		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("agent sandbox failed: %v", err)
			return tr
		}
		rawOutput = execRes.Stdout
		if execRes.TimedOut {
			tr.Duration = time.Since(start)
			tr.ExitCode = 124
			tr.FailureReason = "agent trial exceeded per-trial timeout"
			maybeWriteTrace(env, &tr, &grader.GradeVerdict{
				Passed:        false,
				ExitCode:      124,
				Stdout:        execRes.Stdout,
				Stderr:        execRes.Stderr,
				FailureReason: tr.FailureReason,
				TimedOut:      true,
			})
			return tr
		}
		extracted, err := grader.ExtractWorkspacePatch(trialCtx, cleanDir, candDir)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("workspace diff extraction blocked: %v", err)
			maybeWriteTrace(env, &tr, &grader.GradeVerdict{
				Passed:        false,
				ExitCode:      1,
				FailureReason: tr.FailureReason,
			})
			return tr
		}
		patch = extracted
	} else {
		if env.candState == nil || env.candState.client == nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = "init provider client: persistent client unavailable"
			return tr
		}
		userPrompt, err := buildUserPrompt(env.contextCache, env.job.task)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("build prompt context: %v", err)
			return tr
		}
		if env.useCache && env.store != nil && IsCacheEligible(env.job.candidate) {
			if key, kErr := ComputeTrialCacheKey(env.commitSHA, env.job.candidate, env.job.task, userPrompt, env.contextCache); kErr == nil {
				cacheKey = key
				if cached, hit, gErr := env.store.GetTrialCache(cacheKey); gErr == nil && hit {
					tr.Duration = time.Since(start)
					tr.InferenceDuration = 0
					tr.GradeDuration = 0
					tr.Passed = cached.Passed
					tr.ExitCode = cached.ExitCode
					tr.PromptTokens = cached.PromptTokens
					tr.OutputTokens = cached.OutputTokens
					tr.DiffLines = cached.DiffLines
					tr.FailureReason = cached.FailureReason
					tr.DiffExcerpt = cached.DiffExcerpt
					tr.Cached = true
					return tr
				}
			}
		}
		apiKey := ""
		if env.job.candidate.LocksmithKey != "" {
			apiKey = env.leases.Get(env.job.candidate.LocksmithKey)
		}
		inferStart := time.Now()
		resp, err := env.candState.client.Generate(trialCtx, provider.GenerateRequest{
			Model:        env.job.candidate.Model,
			SystemPrompt: env.job.candidate.ResolvedSystemPrompt,
			UserPrompt:   userPrompt,
			Temperature:  env.job.candidate.Temperature,
			APIKey:       apiKey,
			MaxTokens:    env.job.candidate.MaxTokens,
			Think:        env.job.candidate.Think,
			Format:       env.job.candidate.Format,
			KeepAlive:    env.job.candidate.KeepAlive,
		})
		tr.InferenceDuration = time.Since(inferStart)
		if err != nil {
			if provider.IsTransportError(err) {
				env.candState.breaker.recordTransportErr(err)
			} else if !errors.Is(err, context.Canceled) {
				env.candState.breaker.recordReachable()
			}
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("model inference failed: %v", err)
			maybeWriteTrace(env, &tr, &grader.GradeVerdict{
				Passed:        false,
				ExitCode:      1,
				FailureReason: tr.FailureReason,
			})
			return tr
		}
		env.candState.breaker.recordReachable()
		tr.PromptTokens = resp.PromptTokens
		tr.OutputTokens = resp.OutputTokens
		rawOutput = resp.Content
		if env.job.task.Grader.Type == "command" {
			patch = []byte(provider.ExtractUnifiedDiff(resp.Content))
		}
	}

	var (
		verdict  *grader.GradeVerdict
		gradeErr error
	)
	if env.job.task.Grader.Type == "command" && len(bytes.TrimSpace(patch)) > 0 {
		if cleanDir == "" {
			var err error
			cleanDir, err = cloneSanitizedWorkspace(trialCtx, env.snapshotDir, "ardent-clean-*")
			if err != nil {
				tr.Duration = time.Since(start)
				tr.FailureReason = fmt.Sprintf("clean checkout failed: %v", err)
				return tr
			}
		}
		// Hold sandbox slot strictly around command grading (never during HTTP inference or json-schema grading).
		releaseSlot, err := env.slotPool.Acquire(trialCtx)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("slot acquire failed: %v", err)
			return tr
		}
		gradeStart := time.Now()
		verdict, gradeErr = env.grader.Grade(trialCtx, cleanDir, patch, rawOutput, env.job.task.Grader)
		tr.GradeDuration = time.Since(gradeStart)
		releaseSlot()
	} else {
		gradeStart := time.Now()
		verdict, gradeErr = env.grader.Grade(trialCtx, cleanDir, patch, rawOutput, env.job.task.Grader)
		tr.GradeDuration = time.Since(gradeStart)
	}

	tr.Duration = time.Since(start)
	tr.Passed = verdict.Passed
	tr.ExitCode = verdict.ExitCode
	tr.DiffLines = verdict.DiffLines
	tr.FailureReason = verdict.FailureReason
	tr.DiffExcerpt = string(patch)

	if cacheKey != "" && env.store != nil && gradeErr == nil && verdict != nil && !verdict.TimedOut && parentCtx.Err() == nil && trialCtx.Err() == nil {
		_ = env.store.PutTrialCache(store.TrialCacheEntry{
			CacheKey:      cacheKey,
			CandidateID:   env.job.candidate.ID,
			TaskID:        env.job.task.ID,
			CommitSHA:     env.commitSHA,
			Passed:        tr.Passed,
			ExitCode:      tr.ExitCode,
			PromptTokens:  tr.PromptTokens,
			OutputTokens:  tr.OutputTokens,
			DiffLines:     tr.DiffLines,
			FailureReason: tr.FailureReason,
			DiffExcerpt:   tr.DiffExcerpt,
		}, env.extraSecrets...)
	}

	if !verdict.Passed || env.traceAll {
		maybeWriteTrace(env, &tr, verdict)
	}
	return tr
}

func buildAgentArgv(template []string, prompt string) []string {
	argv := make([]string, 0, len(template)+2)
	replaced := false
	for _, a := range template {
		if strings.Contains(a, "{{prompt}}") {
			argv = append(argv, strings.ReplaceAll(a, "{{prompt}}", prompt))
			replaced = true
		} else {
			argv = append(argv, a)
		}
	}
	if !replaced && strings.TrimSpace(prompt) != "" {
		argv = append(argv, "-p", prompt)
	}
	return argv
}

func maybeWriteTrace(env trialEnv, tr *store.TrialResult, verdict *grader.GradeVerdict) {
	id, err := grader.WriteFailureTrace(
		env.traceDir,
		env.runID,
		env.job.task.ID,
		env.job.candidate.ID,
		env.job.task.Grader.AllowlistedCmd,
		verdict,
		env.extraSecrets,
	)
	if err == nil {
		tr.TraceID = id
	}
}

func defaultClientFactory(c suite.Candidate, timeout time.Duration) (provider.Client, error) {
	switch c.Provider {
	case "ollama":
		return provider.NewOllamaClient(c.Endpoint, timeout)
	case "mlx":
		return provider.NewMLXClient(c.Endpoint, timeout)
	case "openai-compat":
		return provider.NewOpenAICompatClient(c.Endpoint, timeout)
	default:
		return nil, fmt.Errorf("unsupported direct provider %q", c.Provider)
	}
}

func buildUserPrompt(contextCache map[string]cachedContextFile, t suite.Task) (string, error) {
	var b strings.Builder
	b.WriteString(t.Prompt)
	if len(t.ContextFiles) > 0 {
		b.WriteString("\n\nRepository context files:\n")
		for _, rel := range t.ContextFiles {
			clean := canonicalContextPath(rel)
			entry, ok := contextCache[clean]
			if !ok {
				return "", fmt.Errorf("context file %q missing from run cache", clean)
			}
			if entry.err != nil {
				return "", entry.err
			}
			fmt.Fprintf(&b, "\n--- FILE: %s ---\n%s\n", clean, string(entry.data))
		}
	}
	if t.Grader.Type == "command" {
		b.WriteString("\nReturn your fix as a clean unified diff (```diff ... ```) relative to the repository root. Do not modify test files.\n")
	}
	return b.String(), nil
}

// RememberDecision optionally records a winning eval summary into Coppermind (strictly argv-only).
func RememberDecision(ctx context.Context, report *RunReport) error {
	if report == nil || len(report.Summaries) == 0 {
		return nil
	}
	if _, err := exec.LookPath("coppermind"); err != nil {
		return fmt.Errorf("coppermind not found in PATH: %w", err)
	}
	winner := report.Summaries[0]
	note := redact.ScrubText(fmt.Sprintf(
		"ardent eval %s (%s): winner=%s pass_rate=%.1f%% pass@1=%.1f%% avg_ms=%.0f avg_diff=%.1f",
		report.Run.RunID, report.Run.SuiteName, winner.CandidateID,
		winner.PassRate*100, winner.PassAt1*100, winner.AvgDurationMs, winner.AvgDiffLines,
	))
	cmd := exec.CommandContext(ctx, "coppermind", "remember", "--category", "decision", note)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("coppermind remember failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RenderSummaryASCII formats a calm, readable leaderboard table for terminal display.
func RenderSummaryASCII(w io.Writer, run store.Run, summaries []store.CandidateSummary) {
	fmt.Fprintf(w, "Run %s  suite=%s  sandbox=%s  passed=%d/%d\n\n",
		run.RunID, run.SuiteName, run.Sandbox, run.PassedTrials, run.TotalTrials)
	fmt.Fprintf(w, "%-24s %8s %8s %9s %9s %9s\n", "CANDIDATE", "PASS%", "PASS@1", "AVG_MS", "TOK/S", "DIFF_LN")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 72))
	for _, s := range summaries {
		fmt.Fprintf(w, "%-24s %7.1f%% %7.1f%% %9.0f %9.1f %9.1f\n",
			s.CandidateID, s.PassRate*100, s.PassAt1*100, s.AvgDurationMs, s.TokensPerSec, s.AvgDiffLines)
	}
}

// RenderSummaryMarkdown formats a Markdown leaderboard table.
func RenderSummaryMarkdown(w io.Writer, run store.Run, summaries []store.CandidateSummary) {
	fmt.Fprintf(w, "### Ardent Run `%s` (`%s`, `%s`)\n\n", run.RunID, run.SuiteName, run.Sandbox)
	fmt.Fprintln(w, "| Candidate | Pass Rate | Pass@1 | Avg Latency (ms) | Tokens/s | Avg Diff Lines |")
	fmt.Fprintln(w, "| :--- | ---: | ---: | ---: | ---: | ---: |")
	for _, s := range summaries {
		fmt.Fprintf(w, "| `%s` | %.1f%% (%d/%d) | %.1f%% | %.0f | %.1f | %.1f |\n",
			s.CandidateID, s.PassRate*100, s.PassedTrials, s.TotalTrials, s.PassAt1*100, s.AvgDurationMs, s.TokensPerSec, s.AvgDiffLines)
	}
}

// RenderCompareASCII formats a side-by-side Run A vs Run B comparison table.
func RenderCompareASCII(w io.Writer, runA, runB string, rows []store.ComparisonRow) {
	fmt.Fprintf(w, "Compare %s (A) -> %s (B)\n\n", runA, runB)
	fmt.Fprintf(w, "%-22s %8s %8s %9s %9s %9s\n", "CANDIDATE", "PASS_A", "PASS_B", "DELTA", "MS_DELTA", "DIFF_DLT")
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 70))
	for _, r := range rows {
		fmt.Fprintf(w, "%-22s %7.1f%% %7.1f%% %+8.1f%% %+9.0f %+9.1f\n",
			r.CandidateID, r.PassRateA*100, r.PassRateB*100, r.DeltaPassRate*100, r.DeltaMs, r.DeltaDiffLines)
	}
}

// RenderCompareMarkdown formats a Markdown side-by-side Run A vs Run B delta table.
func RenderCompareMarkdown(w io.Writer, runA, runB string, rows []store.ComparisonRow) {
	fmt.Fprintf(w, "### Ardent Compare `%s` vs `%s`\n\n", runA, runB)
	fmt.Fprintln(w, "| Candidate | Pass A | Pass B | Pass Delta | Latency Delta (ms) | Diff Lines Delta |")
	fmt.Fprintln(w, "| :--- | ---: | ---: | ---: | ---: | ---: |")
	for _, r := range rows {
		fmt.Fprintf(w, "| `%s` | %.1f%% | %.1f%% | %+.1f%% | %+.0f | %+.1f |\n",
			r.CandidateID, r.PassRateA*100, r.PassRateB*100, r.DeltaPassRate*100, r.DeltaMs, r.DeltaDiffLines)
	}
}
