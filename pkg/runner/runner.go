package runner

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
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
)

// Options configures one matrix benchmark run.
type Options struct {
	Store          *store.Store
	TraceDir       string
	SlotDir        string
	TraceAll       bool
	GraderExec     sandbox.Executor
	AgentExec      sandbox.Executor
	SecretFetcher  provider.SecretFetcher
	ClientFactory  func(c suite.Candidate, timeout time.Duration) (provider.Client, error)
	Workers        int
	TimeoutSec     int
	Attempts       int
	ProgressWriter io.Writer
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
}

// Run executes the full (Tasks x Candidates x Attempts) matrix with bounded concurrency,
// amortized Locksmith key leases, split-brain grading, and Tinmind failure traces.
func Run(ctx context.Context, s *suite.Suite, opts Options) (*RunReport, error) {
	if s == nil {
		return nil, fmt.Errorf("suite is required")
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

	// Amortize Locksmith lookups once upfront before spawning workers (zero mid-matrix stalls).
	leases := provider.NewLeaseCache(opts.SecretFetcher)
	defer leases.Zeroize()

	var keys []string
	for _, c := range s.Candidates {
		if c.LocksmithKey != "" {
			keys = append(keys, c.LocksmithKey)
		}
	}
	if len(keys) > 0 {
		if err := leases.Prefetch(ctx, keys); err != nil {
			return nil, fmt.Errorf("amortized locksmith prefetch failed: %w", err)
		}
	}
	extraSecrets := leases.Secrets()

	slotPool, err := sandbox.NewSlotPool(opts.SlotDir, workers)
	if err != nil {
		return nil, fmt.Errorf("init vm slot pool: %w", err)
	}

	graderImpl := grader.New(opts.GraderExec)
	agentExec := opts.AgentExec
	if agentExec == nil {
		if s.Sandbox == "airlock" {
			agentExec = sandbox.NewAirlockExecutor("untrusted-agent")
		} else {
			agentExec = sandbox.NewAegisboxExecutor()
		}
	}

	clientFactory := opts.ClientFactory
	if clientFactory == nil {
		clientFactory = defaultClientFactory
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

	jobs := make([]trialJob, 0, len(s.Tasks)*len(s.Candidates)*attempts)
	for _, cand := range s.Candidates {
		for _, task := range s.Tasks {
			for a := 1; a <= attempts; a++ {
				jobs = append(jobs, trialJob{task: task, candidate: cand, attempt: a})
			}
		}
	}

	jobCh := make(chan trialJob, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	var (
		mu        sync.Mutex
		results   = make([]store.TrialResult, 0, len(jobs))
		recordErr error
		wg        sync.WaitGroup
	)

	workerCount := workers
	if workerCount > len(jobs) {
		workerCount = len(jobs)
	}
	if workerCount < 1 {
		workerCount = 1
	}

	for w := 0; w < workerCount; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				tr := executeTrial(ctx, trialEnv{
					runID:         runID,
					suite:         s,
					job:           j,
					timeout:       time.Duration(timeoutSec) * time.Second,
					slotPool:      slotPool,
					grader:        graderImpl,
					agentExec:     agentExec,
					clientFactory: clientFactory,
					leases:        leases,
					extraSecrets:  extraSecrets,
					traceDir:      opts.TraceDir,
					traceAll:      opts.TraceAll,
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
					fmt.Fprintf(opts.ProgressWriter, "  [%s] candidate=%-20s task=%-18s attempt=%d dur=%dms diff=%d\n",
						mark, tr.CandidateID, tr.TaskID, tr.Attempt, tr.Duration.Milliseconds(), tr.DiffLines)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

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

type trialEnv struct {
	runID         string
	suite         *suite.Suite
	job           trialJob
	timeout       time.Duration
	slotPool      *sandbox.SlotPool
	grader        *grader.Grader
	agentExec     sandbox.Executor
	clientFactory func(c suite.Candidate, timeout time.Duration) (provider.Client, error)
	leases        *provider.LeaseCache
	extraSecrets  []string
	traceDir      string
	traceAll      bool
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

	trialCtx, cancel := context.WithTimeout(parentCtx, env.timeout)
	defer cancel()

	releaseSlot, err := env.slotPool.Acquire(trialCtx)
	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("slot acquire failed: %v", err)
		return tr
	}
	defer releaseSlot()

	cleanDir, err := os.MkdirTemp("", "ardent-clean-*")
	if err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("create clean workspace: %v", err)
		return tr
	}
	defer os.RemoveAll(cleanDir)

	if err := sandbox.ExportCleanCheckout(trialCtx, env.suite.Repo, env.suite.BaseRef, cleanDir); err != nil {
		tr.Duration = time.Since(start)
		tr.FailureReason = fmt.Sprintf("clean checkout failed: %v", err)
		return tr
	}

	var (
		patch     []byte
		rawOutput string
	)

	if env.job.candidate.Provider == "agent" {
		candDir, err := os.MkdirTemp("", "ardent-cand-*")
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("create candidate workspace: %v", err)
			return tr
		}
		defer os.RemoveAll(candDir)

		if err := sandbox.ExportCleanCheckout(trialCtx, env.suite.Repo, env.suite.BaseRef, candDir); err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("candidate checkout failed: %v", err)
			return tr
		}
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
		execRes, err := env.agentExec.Run(trialCtx, candDir, agentArgv, agentEnv)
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
		client, err := env.clientFactory(env.job.candidate, env.timeout)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("init provider client: %v", err)
			return tr
		}
		userPrompt, err := buildUserPrompt(cleanDir, env.job.task)
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("build prompt context: %v", err)
			return tr
		}
		apiKey := ""
		if env.job.candidate.LocksmithKey != "" {
			apiKey = env.leases.Get(env.job.candidate.LocksmithKey)
		}
		resp, err := client.Generate(trialCtx, provider.GenerateRequest{
			Model:        env.job.candidate.Model,
			SystemPrompt: env.job.candidate.ResolvedSystemPrompt,
			UserPrompt:   userPrompt,
			Temperature:  env.job.candidate.Temperature,
			APIKey:       apiKey,
		})
		if err != nil {
			tr.Duration = time.Since(start)
			tr.FailureReason = fmt.Sprintf("model inference failed: %v", err)
			maybeWriteTrace(env, &tr, &grader.GradeVerdict{
				Passed:        false,
				ExitCode:      1,
				FailureReason: tr.FailureReason,
			})
			return tr
		}
		tr.PromptTokens = resp.PromptTokens
		tr.OutputTokens = resp.OutputTokens
		rawOutput = resp.Content
		if env.job.task.Grader.Type == "command" {
			patch = []byte(provider.ExtractUnifiedDiff(resp.Content))
		}
	}

	verdict, _ := env.grader.Grade(trialCtx, cleanDir, patch, rawOutput, env.job.task.Grader)
	tr.Duration = time.Since(start)
	tr.Passed = verdict.Passed
	tr.ExitCode = verdict.ExitCode
	tr.DiffLines = verdict.DiffLines
	tr.FailureReason = verdict.FailureReason
	tr.DiffExcerpt = string(patch)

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

func buildUserPrompt(cleanDir string, t suite.Task) (string, error) {
	var b strings.Builder
	b.WriteString(t.Prompt)
	if len(t.ContextFiles) > 0 {
		root, err := os.OpenRoot(cleanDir)
		if err != nil {
			return "", err
		}
		defer root.Close()

		b.WriteString("\n\nRepository context files:\n")
		for _, rel := range t.ContextFiles {
			f, err := root.Open(rel)
			if err != nil {
				return "", fmt.Errorf("open context file %q: %w", rel, err)
			}
			data, readErr := io.ReadAll(io.LimitReader(f, MaxContextFileBytes+1))
			_ = f.Close()
			if readErr != nil {
				return "", readErr
			}
			if int64(len(data)) > MaxContextFileBytes {
				return "", fmt.Errorf("context file %q exceeds %d byte cap", rel, MaxContextFileBytes)
			}
			fmt.Fprintf(&b, "\n--- FILE: %s ---\n%s\n", filepath.ToSlash(rel), string(data))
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
