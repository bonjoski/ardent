//go:debug tlskex=no256ecc
//go:debug tlsdemote256ecc=0

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bonjoski/ardent/pkg/epvp"
	"github.com/bonjoski/ardent/pkg/runner"
	"github.com/bonjoski/ardent/pkg/store"
	"github.com/bonjoski/ardent/pkg/suite"
	"github.com/bonjoski/ardent/pkg/version"
)

func main() {
	os.Exit(runCLIWithIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	return runCLIWithIO(args, os.Stdin, stdout, stderr)
}

func runCLIWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 1
	}

	var activePolicy epvp.Policy
	var policyActive bool
	if args[0] != "policy" && args[0] != "help" && args[0] != "-h" && args[0] != "--help" {
		var pErr error
		activePolicy, policyActive, pErr = epvp.LoadFromEnv()
		if pErr != nil {
			fmt.Fprintf(stderr, "ardent: %v (hint: validate with 'ardent policy validate --stdin' or unset %s)\n", pErr, epvp.PolicyEnvVar)
			return 1
		}
	}

	switch args[0] {
	case "validate":
		return cmdValidate(args[1:], stdout, stderr, activePolicy, policyActive)
	case "run":
		return cmdRun(args[1:], stdout, stderr, activePolicy, policyActive)
	case "list", "ls":
		return cmdList(args[1:], stdout, stderr)
	case "report":
		return cmdReport(args[1:], stdout, stderr)
	case "compare":
		return cmdCompare(args[1:], stdout, stderr)
	case "cache":
		return cmdCache(args[1:], stdout, stderr)
	case "policy":
		return cmdPolicy(args[1:], stdin, stdout, stderr)
	case "version", "--version", "-v":
		return cmdVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "ardent: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func normalizedVersion() string {
	return strings.TrimPrefix(strings.TrimSpace(version.Version), "v")
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `ardent v%s — Local sovereign model & prompt coding-task eval harness

Usage:
  ardent validate <eval.yaml> [--json]                  Validate suite schema, SSRF, and grader policies
  ardent run <eval.yaml> [flags]                        Execute matrix trials inside isolated sandboxes
  ardent list [--limit 25] [--json]                     List recorded eval runs from ~/.ardent/evals.db
  ardent report <run-id> [--markdown] [--json]          Render per-candidate leaderboard for a run
  ardent compare <run-a> <run-b> [--markdown] [--json]  Compare two runs side-by-side
  ardent cache <stats|clear> [flags]                    Inspect or truncate deterministic trial_cache
  ardent policy <manifest|validate> [flags]             Inspect PPMS v1 manifest or validate EPVP 1.0 policy (--stdin)
  ardent version [--json]                               Print version
`, normalizedVersion())
}

// parseInterspersedFlags reorders flags appearing after positional arguments before calling fs.Parse,
// so documented commands like `ardent run examples/eval.yaml --workers 2 --attempts 3` work intuitively.
func parseInterspersedFlags(fs *flag.FlagSet, args []string) error {
	boolFlags := make(map[string]bool)
	knownFlags := make(map[string]bool)
	type boolFlagger interface {
		IsBoolFlag() bool
	}
	fs.VisitAll(func(f *flag.Flag) {
		knownFlags[f.Name] = true
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})

	var flagsPart, posPart []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsPart = append(flagsPart, arg)
			trimmed := strings.TrimLeft(arg, "-")
			if !strings.Contains(trimmed, "=") && knownFlags[trimmed] && !boolFlags[trimmed] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, arg)
	}
	reordered := append(flagsPart, posPart...)
	return fs.Parse(reordered)
}

func cmdValidate(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: ardent validate <eval.yaml> [--json]")
		return 2
	}
	s, err := suite.LoadFile(fs.Arg(0))
	if err != nil {
		if *asJSON {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"valid": false, "error": err.Error()})
		} else {
			fmt.Fprintf(stderr, "invalid suite: %v\n", err)
		}
		return 1
	}
	if policyActive {
		if pErr := activePolicy.EnforceSuite(s, 0, 0, 0); pErr != nil {
			if *asJSON {
				_ = json.NewEncoder(stdout).Encode(map[string]any{"valid": false, "error": pErr.Error()})
			} else {
				fmt.Fprintf(stderr, "policy violation: %v\n", pErr)
			}
			return 1
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"valid":      true,
			"name":       s.Name,
			"sandbox":    s.Sandbox,
			"workers":    s.Workers,
			"attempts":   s.Attempts,
			"candidates": len(s.Candidates),
			"tasks":      len(s.Tasks),
		})
	} else {
		fmt.Fprintf(stdout, "valid suite %q (sandbox=%s, workers=%d, candidates=%d, tasks=%d, attempts=%d)\n",
			s.Name, s.Sandbox, s.Workers, len(s.Candidates), len(s.Tasks), s.Attempts)
	}
	return 0
}

func cmdRun(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path (default ~/.ardent/evals.db)")
	traceDir := fs.String("trace-dir", "", "override Tinmind trace output dir (default ~/.tinmind/traces)")
	workers := fs.Int("workers", 0, "override bounded concurrency (1..4)")
	timeoutSec := fs.Int("timeout", 0, "override per-trial timeout in seconds")
	attempts := fs.Int("attempts", 0, "override attempts per (task, candidate) for pass@k")
	candidateFilter := fs.String("candidate", "", "comma-separated path.Match globs of candidate IDs to run")
	taskFilter := fs.String("task", "", "comma-separated path.Match globs of task IDs to run")
	useCache := fs.Bool("cache", false, "enable opt-in SHA-256 deterministic SQLite trial cache (temperature == 0 only)")
	failFastAttempts := fs.Bool("fail-fast-attempts", false, "stop remaining attempts for a (candidate, task) pair on first failure")
	traceAll := fs.Bool("trace-all", false, "write Tinmind traces for passing trials as well as failures")
	remember := fs.Bool("remember", false, "record winning summary into Coppermind on completion")
	asMarkdown := fs.Bool("markdown", false, "render Markdown leaderboard")
	asJSON := fs.Bool("json", false, "emit JSON report")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: ardent run <eval.yaml> [flags]")
		return 2
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	s, err := suite.LoadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "suite validation failed: %v\n", err)
		return 1
	}
	if setFlags["candidate"] {
		filtered, fErr := suite.FilterCandidates(s.Candidates, *candidateFilter)
		if fErr != nil {
			fmt.Fprintf(stderr, "invalid --candidate filter: %v\n", fErr)
			return 2
		}
		s.Candidates = filtered
	}
	if setFlags["task"] {
		filtered, fErr := suite.FilterTasks(s.Tasks, *taskFilter)
		if fErr != nil {
			fmt.Fprintf(stderr, "invalid --task filter: %v\n", fErr)
			return 2
		}
		s.Tasks = filtered
	}
	if policyActive {
		if pErr := activePolicy.EnforceSuite(s, *workers, *attempts, *timeoutSec); pErr != nil {
			fmt.Fprintf(stderr, "policy violation: %v\n", pErr)
			return 1
		}
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var progressOut io.Writer
	if !*asJSON {
		progressOut = stderr
		fmt.Fprintf(stderr, "Running suite %q (%d candidates x %d tasks x %d attempts, sandbox=%s)...\n",
			s.Name, len(s.Candidates), len(s.Tasks), effectiveAttempts(s.Attempts, *attempts), s.Sandbox)
	}

	report, err := runner.Run(ctx, s, runner.Options{
		Store:            st,
		TraceDir:         *traceDir,
		TraceAll:         *traceAll,
		Cache:            *useCache,
		FailFastAttempts: *failFastAttempts,
		Workers:          *workers,
		TimeoutSec:       *timeoutSec,
		Attempts:         *attempts,
		ProgressWriter:   progressOut,
	})
	if err != nil {
		fmt.Fprintf(stderr, "run failed: %v\n", err)
		return 1
	}

	if *remember {
		if err := runner.RememberDecision(ctx, report); err != nil {
			fmt.Fprintf(stderr, "warning: coppermind remember skipped: %v\n", err)
		}
	}

	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	case *asMarkdown:
		runner.RenderSummaryMarkdown(stdout, report.Run, report.Summaries)
	default:
		runner.RenderSummaryASCII(stdout, report.Run, report.Summaries)
	}
	return 0
}

func effectiveAttempts(suiteVal, flagVal int) int {
	if flagVal > 0 {
		return flagVal
	}
	return suiteVal
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	limit := fs.Int("limit", 25, "maximum runs to display")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer st.Close()

	runs, err := st.ListRuns(*limit)
	if err != nil {
		fmt.Fprintf(stderr, "list runs failed: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(runs)
		return 0
	}
	if len(runs) == 0 {
		fmt.Fprintln(stdout, "No eval runs recorded yet. Run `ardent run <eval.yaml>` to begin.")
		return 0
	}
	fmt.Fprintf(stdout, "%-22s %-24s %-10s %10s %s\n", "RUN_ID", "SUITE", "SANDBOX", "PASSED", "STARTED")
	for _, r := range runs {
		fmt.Fprintf(stdout, "%-22s %-24s %-10s %4d/%-5d %s\n",
			r.RunID, r.SuiteName, r.Sandbox, r.PassedTrials, r.TotalTrials, r.StartedAt.Format("2006-01-02 15:04:05Z"))
	}
	return 0
}

func cmdReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	asMarkdown := fs.Bool("markdown", false, "render Markdown table")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: ardent report <run-id> [--markdown] [--json]")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer st.Close()

	runID := fs.Arg(0)
	r, err := st.GetRun(runID)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	sums, err := st.SummarizeRun(runID)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	trials, err := st.ListTrials(runID)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(&runner.RunReport{Run: *r, Summaries: sums, Trials: trials})
	case *asMarkdown:
		runner.RenderSummaryMarkdown(stdout, *r, sums)
	default:
		runner.RenderSummaryASCII(stdout, *r, sums)
	}
	return 0
}

func cmdCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	asMarkdown := fs.Bool("markdown", false, "render Markdown delta table")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "usage: ardent compare <run-a> <run-b> [--markdown] [--json]")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer st.Close()

	runA, runB := fs.Arg(0), fs.Arg(1)
	rows, err := st.CompareRuns(runA, runB)
	if err != nil {
		fmt.Fprintf(stderr, "compare failed: %v\n", err)
		return 1
	}
	switch {
	case *asJSON:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"run_a": runA, "run_b": runB, "rows": rows})
	case *asMarkdown:
		runner.RenderCompareMarkdown(stdout, runA, runB, rows)
	default:
		runner.RenderCompareASCII(stdout, runA, runB, rows)
	}
	return 0
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	v := normalizedVersion()
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{"name": "ardent", "version": v})
	} else {
		fmt.Fprintf(stdout, "ardent v%s\n", v)
	}
	return 0
}

func cmdCache(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: ardent cache <stats|clear> [flags]

Manage the deterministic SHA-256 SQLite trial_cache table.

Subcommands:
  stats [--db ...] [--json]   Print cached entry count, approximate size, and timestamps
  clear [--db ...] [--yes]    Truncate all entries from trial_cache
`
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "stats":
		return cmdCacheStats(args[1:], stdout, stderr)
	case "clear":
		return cmdCacheClear(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ardent cache: unknown subcommand %q\n\n%s", args[0], usage)
		return 2
	}
}

func cmdCacheStats(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cache stats", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: ardent cache stats [--db ...] [--json]")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer st.Close()

	stats, err := st.TrialCacheStats()
	if err != nil {
		fmt.Fprintf(stderr, "cache stats failed: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(stats)
		return 0
	}
	oldest := stats.OldestAt
	if oldest == "" {
		oldest = "(none)"
	}
	newest := stats.NewestAt
	if newest == "" {
		newest = "(none)"
	}
	fmt.Fprintf(stdout, "Entries:     %d\nApprox size: %d bytes\nOldest:      %s\nNewest:      %s\n",
		stats.Entries, stats.ApproxBytes, oldest, newest)
	return 0
}

func cmdCacheClear(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cache clear", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "override SQLite leaderboard DB path")
	yes := fs.Bool("yes", false, "confirm truncating trial_cache")
	asJSON := fs.Bool("json", false, "emit JSON output")
	if err := parseInterspersedFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: ardent cache clear [--db ...] [--yes]")
		return 2
	}
	if !*yes {
		fmt.Fprintln(stderr, "refusing to clear trial_cache without --yes")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer st.Close()

	removed, err := st.ClearTrialCache()
	if err != nil {
		fmt.Fprintf(stderr, "cache clear failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]int64{"cleared": removed})
	} else {
		fmt.Fprintf(stdout, "Cleared %d cached trial entries.\n", removed)
	}
	return 0
}
