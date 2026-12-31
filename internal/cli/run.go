package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/bonjoski/ardent/internal/epvp"
	"github.com/bonjoski/ardent/internal/runner"
	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/ardent/internal/suite"
)

type runConfig struct {
	suitePath        string
	dbPath           string
	traceDir         string
	workers          int
	timeoutSec       int
	attempts         int
	candidateFilter  string
	taskFilter       string
	hasCandidateFlag bool
	hasTaskFlag      bool
	useCache         bool
	failFastAttempts bool
	traceAll         bool
	remember         bool
	asMarkdown       bool
	asJSON           bool
}

func parseRunFlags(args []string, stderr io.Writer) (runConfig, int) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg runConfig
	fs.StringVar(&cfg.dbPath, "db", "", "override SQLite leaderboard DB path (default ~/.ardent/evals.db)")
	fs.StringVar(&cfg.traceDir, "trace-dir", "", "override Tinmind trace output dir (default ~/.tinmind/traces)")
	fs.IntVar(&cfg.workers, "workers", 0, "override bounded concurrency (1..4)")
	fs.IntVar(&cfg.timeoutSec, "timeout", 0, "override per-trial timeout in seconds")
	fs.IntVar(&cfg.attempts, "attempts", 0, "override attempts per (task, candidate) for pass@k")
	fs.StringVar(&cfg.candidateFilter, "candidate", "", "comma-separated path.Match globs of candidate IDs to run")
	fs.StringVar(&cfg.taskFilter, "task", "", "comma-separated path.Match globs of task IDs to run")
	fs.BoolVar(&cfg.useCache, "cache", false, "enable opt-in SHA-256 deterministic SQLite trial cache (temperature == 0 only)")
	fs.BoolVar(&cfg.failFastAttempts, "fail-fast-attempts", false, "stop remaining attempts for a (candidate, task) pair on first failure")
	fs.BoolVar(&cfg.traceAll, "trace-all", false, "write Tinmind traces for passing trials as well as failures")
	fs.BoolVar(&cfg.remember, "remember", false, "record winning summary into Coppermind on completion")
	fs.BoolVar(&cfg.asMarkdown, "markdown", false, "render Markdown leaderboard")
	fs.BoolVar(&cfg.asJSON, "json", false, "emit JSON report")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return cfg, 2
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: ardent run <eval.yaml> [flags]")
		return cfg, 2
	}
	cfg.suitePath = fs.Arg(0)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "candidate":
			cfg.hasCandidateFlag = true
		case "task":
			cfg.hasTaskFlag = true
		}
	})
	return cfg, 0
}

func loadAndFilterSuite(cfg runConfig, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) (*suite.Suite, int) {
	s, err := suite.LoadFile(cfg.suitePath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "suite validation failed: %v\n", err)
		return nil, 1
	}
	if cfg.hasCandidateFlag {
		filtered, fErr := suite.FilterCandidates(s.Candidates, cfg.candidateFilter)
		if fErr != nil {
			_, _ = fmt.Fprintf(stderr, "invalid --candidate filter: %v\n", fErr)
			return nil, 2
		}
		s.Candidates = filtered
	}
	if cfg.hasTaskFlag {
		filtered, fErr := suite.FilterTasks(s.Tasks, cfg.taskFilter)
		if fErr != nil {
			_, _ = fmt.Fprintf(stderr, "invalid --task filter: %v\n", fErr)
			return nil, 2
		}
		s.Tasks = filtered
	}
	if policyActive {
		if pErr := activePolicy.EnforceSuite(s, cfg.workers, cfg.attempts, cfg.timeoutSec); pErr != nil {
			_, _ = fmt.Fprintf(stderr, "policy violation: %v\n", pErr)
			return nil, 1
		}
	}
	return s, 0
}

func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	cfg, code := parseRunFlags(args, stderr)
	if code != 0 {
		return code
	}
	s, code := loadAndFilterSuite(cfg, stderr, activePolicy, policyActive) //nolint:contextcheck // synchronous suite load
	if code != 0 {
		return code
	}

	st, err := store.Open(cfg.dbPath) //nolint:contextcheck // synchronous store open
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	var progressOut io.Writer
	if !cfg.asJSON {
		progressOut = stderr
		_, _ = fmt.Fprintf(stderr, "Running suite %q (%d candidates x %d tasks x %d attempts, sandbox=%s)...\n",
			s.Name, len(s.Candidates), len(s.Tasks), effectiveAttempts(s.Attempts, cfg.attempts), s.Sandbox)
	}

	report, err := runner.Run(ctx, s, runner.Options{
		Store:            st,
		TraceDir:         cfg.traceDir,
		TraceAll:         cfg.traceAll,
		Cache:            cfg.useCache,
		FailFastAttempts: cfg.failFastAttempts,
		Workers:          cfg.workers,
		TimeoutSec:       cfg.timeoutSec,
		Attempts:         cfg.attempts,
		ProgressWriter:   progressOut,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "run failed: %v\n", err)
		return 1
	}

	if cfg.remember {
		if err := runner.RememberDecision(ctx, report); err != nil {
			_, _ = fmt.Fprintf(stderr, "warning: coppermind remember skipped: %v\n", err)
		}
	}
	renderRunReport(stdout, cfg.asJSON, cfg.asMarkdown, report)
	return 0
}

func renderRunReport(stdout io.Writer, asJSON, asMarkdown bool, report *runner.RunReport) {
	switch {
	case asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	case asMarkdown:
		runner.RenderSummaryMarkdown(stdout, report.Run, report.Summaries)
	default:
		runner.RenderSummaryASCII(stdout, report.Run, report.Summaries)
	}
}

func effectiveAttempts(suiteVal, flagVal int) int {
	if flagVal > 0 {
		return flagVal
	}
	return suiteVal
}
