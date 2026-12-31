package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/bonjoski/ardent/internal/runner"
	"github.com/bonjoski/ardent/internal/store"
)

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
		_, _ = fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	runs, err := st.ListRuns(*limit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "list runs failed: %v\n", err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(runs)
		return 0
	}
	if len(runs) == 0 {
		_, _ = fmt.Fprintln(stdout, "No eval runs recorded yet. Run `ardent run <eval.yaml>` to begin.")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "%-22s %-24s %-10s %10s %s\n", "RUN_ID", "SUITE", "SANDBOX", "PASSED", "STARTED")
	for _, r := range runs {
		_, _ = fmt.Fprintf(stdout, "%-22s %-24s %-10s %4d/%-5d %s\n",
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
		_, _ = fmt.Fprintln(stderr, "usage: ardent report <run-id> [--markdown] [--json]")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	runID := fs.Arg(0)
	r, err := st.GetRun(runID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	sums, err := st.SummarizeRun(runID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	trials, err := st.ListTrials(runID)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%v\n", err)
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
		_, _ = fmt.Fprintln(stderr, "usage: ardent compare <run-a> <run-b> [--markdown] [--json]")
		return 2
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "open store failed: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	runA, runB := fs.Arg(0), fs.Arg(1)
	rows, err := st.CompareRuns(runA, runB)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "compare failed: %v\n", err)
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
