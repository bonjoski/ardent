package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/ardent/internal/grader"
	"github.com/bonjoski/ardent/internal/provider"
	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/kit/resilience"
)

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

func checkTrialPreconditions(parentCtx context.Context, env trialEnv, tr *store.TrialResult, start time.Time) bool {
	if env.candState != nil {
		if env.candState.initErr != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("init provider client: %v", env.candState.initErr)
			return false
		}
		if env.candState.preflightErr != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("preflight failed: %v", env.candState.preflightErr)
			return false
		}
		if open, cause := env.candState.breaker.isOpen(); open {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("circuit breaker open after %d consecutive transport failures: %v", TransportCircuitThreshold, cause)
			return false
		}
	}
	if err := parentCtx.Err(); err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("cancelled before trial start: %v", err)
		return false
	}
	return true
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
	if !checkTrialPreconditions(parentCtx, env, &tr, start) {
		return tr
	}

	trialCtx, cancel := context.WithTimeout(parentCtx, env.timeout)
	defer cancel()

	var (
		cleanDir  string
		patch     []byte
		rawOutput string
		cacheKey  string
		done      bool
	)
	defer func() {
		if cleanDir != "" {
			_ = os.RemoveAll(cleanDir)
		}
	}()

	if env.job.candidate.Provider == "agent" {
		cleanDir, patch, rawOutput, done = runAgentTrial(trialCtx, env, &tr, start)
	} else {
		patch, rawOutput, cacheKey, done = runDirectLLMTrial(trialCtx, env, &tr, start)
	}
	if done {
		return tr
	}

	verdict, nextCleanDir, ok, gradeErr := gradeTrialResult(trialCtx, env, cleanDir, patch, rawOutput, &tr, start)
	cleanDir = nextCleanDir
	if !ok {
		return tr
	}

	tr.Duration = time.Since(start)
	tr.Passed = verdict.Passed
	tr.ExitCode = verdict.ExitCode
	tr.DiffLines = verdict.DiffLines
	tr.FailureReason = verdict.FailureReason
	tr.DiffExcerpt = string(patch)

	cacheTrialResult(parentCtx, trialCtx, env, cacheKey, gradeErr, verdict, &tr)
	if !verdict.Passed || env.traceAll {
		maybeWriteTrace(env, &tr, verdict)
	}
	return tr
}

func runAgentTrial(trialCtx context.Context, env trialEnv, tr *store.TrialResult, start time.Time) (cleanDir string, patch []byte, rawOutput string, done bool) {
	cleanDir, err := cloneSanitizedWorkspace(trialCtx, env.snapshotDir, "ardent-clean-*")
	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("clean checkout failed: %v", err)
		return "", nil, "", true
	}
	candDir, err := cloneSanitizedWorkspace(trialCtx, env.snapshotDir, "ardent-cand-*")
	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("candidate checkout failed: %v", err)
		return cleanDir, nil, "", true
	}
	defer func() { _ = os.RemoveAll(candDir) }()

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
		return cleanDir, nil, "", true
	}
	inferStart := time.Now()
	execRes, err := env.agentExec.Run(trialCtx, candDir, agentArgv, agentEnv)
	tr.InferenceDuration = time.Since(inferStart)
	releaseSlot()

	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("agent sandbox failed: %v", err)
		return cleanDir, nil, "", true
	}
	rawOutput = execRes.Stdout
	if execRes.TimedOut {
		tr.Duration = time.Since(start)
		tr.ExitCode = 124
		tr.FailureReason = "agent trial exceeded per-trial timeout"
		maybeWriteTrace(env, tr, &grader.GradeVerdict{
			Passed:        false,
			ExitCode:      124,
			Stdout:        execRes.Stdout,
			Stderr:        execRes.Stderr,
			FailureReason: tr.FailureReason,
			TimedOut:      true,
		})
		return cleanDir, nil, rawOutput, true
	}
	extracted, err := grader.ExtractWorkspacePatch(trialCtx, cleanDir, candDir)
	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("workspace diff extraction blocked: %v", err)
		maybeWriteTrace(env, tr, &grader.GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: tr.FailureReason,
		})
		return cleanDir, nil, rawOutput, true
	}
	return cleanDir, extracted, rawOutput, false
}

func runDirectLLMTrial(trialCtx context.Context, env trialEnv, tr *store.TrialResult, start time.Time) (patch []byte, rawOutput, cacheKey string, done bool) {
	if env.candState == nil || env.candState.client == nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = "init provider client: persistent client unavailable"
		return nil, "", "", true
	}
	userPrompt, err := buildUserPrompt(env.contextCache, env.job.task)
	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("build prompt context: %v", err)
		return nil, "", "", true
	}
	if env.useCache && env.store != nil && IsCacheEligible(env.job.candidate) {
		if key, kErr := ComputeTrialCacheKey(env.commitSHA, env.job.candidate, env.job.task, userPrompt, env.contextCache); kErr == nil {
			cacheKey = key
			if cached, hit, gErr := env.store.GetTrialCache(cacheKey); gErr == nil && hit { //nolint:contextcheck // synchronous store lookup
				applyCachedTrial(tr, cached, start)
				return nil, "", cacheKey, true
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
		} else if !errors.Is(err, context.Canceled) && !errors.Is(err, resilience.ErrCircuitOpen) {
			env.candState.breaker.recordReachable()
		}
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("model inference failed: %v", err)
		maybeWriteTrace(env, tr, &grader.GradeVerdict{
			Passed:        false,
			ExitCode:      1,
			FailureReason: tr.FailureReason,
		})
		return nil, "", cacheKey, true
	}
	env.candState.breaker.recordReachable()
	tr.PromptTokens = resp.PromptTokens
	tr.OutputTokens = resp.OutputTokens
	rawOutput = resp.Content
	if env.job.task.Grader.Type == "command" {
		patch = []byte(provider.ExtractUnifiedDiff(resp.Content))
	}
	return patch, rawOutput, cacheKey, false
}

func applyCachedTrial(tr *store.TrialResult, cached *store.TrialCacheEntry, start time.Time) {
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
}

func gradeTrialResult(trialCtx context.Context, env trialEnv, cleanDir string, patch []byte, rawOutput string, tr *store.TrialResult, start time.Time) (*grader.GradeVerdict, string, bool, error) {
	if env.job.task.Grader.Type == "command" && len(bytes.TrimSpace(patch)) > 0 {
		if cleanDir == "" {
			var err error
			cleanDir, err = cloneSanitizedWorkspace(trialCtx, env.snapshotDir, "ardent-clean-*")
			if err != nil {
				tr.Duration = time.Since(start)
				tr.FailureReason = fmt.Sprintf("clean checkout failed: %v", err)
				return nil, "", false, nil
			}
		}
		// Hold sandbox slot strictly around command grading (never during HTTP inference or json-schema grading).
		releaseSlot, err := env.slotPool.Acquire(trialCtx)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("slot acquire failed: %v", err)
			return nil, cleanDir, false, nil
		}
		gradeStart := time.Now()
		verdict, gradeErr := env.grader.Grade(trialCtx, cleanDir, patch, rawOutput, env.job.task.Grader)
		tr.GradeDuration = time.Since(gradeStart)
		releaseSlot()
		return verdict, cleanDir, true, gradeErr
	}
	gradeStart := time.Now()
	verdict, gradeErr := env.grader.Grade(trialCtx, cleanDir, patch, rawOutput, env.job.task.Grader)
	tr.GradeDuration = time.Since(gradeStart)
	return verdict, cleanDir, true, gradeErr
}

func cacheTrialResult(parentCtx, trialCtx context.Context, env trialEnv, cacheKey string, gradeErr error, verdict *grader.GradeVerdict, tr *store.TrialResult) {
	if cacheKey == "" || env.store == nil || gradeErr != nil || verdict == nil || verdict.TimedOut || parentCtx.Err() != nil || trialCtx.Err() != nil {
		return
	}
	_ = env.store.PutTrialCache(store.TrialCacheEntry{ //nolint:contextcheck // synchronous store write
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
