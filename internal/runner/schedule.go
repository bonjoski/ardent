package runner

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/bonjoski/ardent/internal/provider"
	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/ardent/internal/suite"
)

func executeSchedule(
	ctx context.Context,
	s *suite.Suite,
	opts Options,
	runID, commitSHA, snapshotDir string,
	contextCache map[string]cachedContextFile,
	candStates []*candidateState,
	slotPool *sandbox.SlotPool,
	agentExec sandbox.Executor,
	leases *provider.LeaseCache,
	extraSecrets []string,
	workers, attempts int,
	timeoutDur time.Duration,
) ([]store.TrialResult, error) {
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
			_, _ = fmt.Fprintf(opts.ProgressWriter, "  [SKIP] candidate=%-20s preflight failed: %v\n", cand.ID, reason)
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
		recErr := opts.Store.RecordTrial(tr, extraSecrets...) //nolint:contextcheck // synchronous store write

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
			_, _ = fmt.Fprintf(opts.ProgressWriter, "  [%s] candidate=%-20s task=%-18s attempt=%d dur=%dms inf=%dms grade=%dms diff=%d%s\n",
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
	return results, recordErr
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
