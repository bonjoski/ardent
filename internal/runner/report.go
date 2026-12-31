package runner

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/tinmind/pkg/redact"
)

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
	//nolint:gosec // G204: fixed coppermind binary with argv-only decision note
	cmd := exec.CommandContext(ctx, "coppermind", "remember", "--category", "decision", "--", note)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("coppermind remember failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RenderSummaryASCII formats a calm, readable leaderboard table for terminal display.
func RenderSummaryASCII(w io.Writer, run store.Run, summaries []store.CandidateSummary) {
	_, _ = fmt.Fprintf(w, "Run %s  suite=%s  sandbox=%s  passed=%d/%d\n\n",
		run.RunID, run.SuiteName, run.Sandbox, run.PassedTrials, run.TotalTrials)
	_, _ = fmt.Fprintf(w, "%-24s %8s %8s %9s %9s %9s\n", "CANDIDATE", "PASS%", "PASS@1", "AVG_MS", "TOK/S", "DIFF_LN")
	_, _ = fmt.Fprintf(w, "%s\n", strings.Repeat("-", 72))
	for _, s := range summaries {
		_, _ = fmt.Fprintf(w, "%-24s %7.1f%% %7.1f%% %9.0f %9.1f %9.1f\n",
			s.CandidateID, s.PassRate*100, s.PassAt1*100, s.AvgDurationMs, s.TokensPerSec, s.AvgDiffLines)
	}
}

// RenderSummaryMarkdown formats a Markdown leaderboard table.
func RenderSummaryMarkdown(w io.Writer, run store.Run, summaries []store.CandidateSummary) {
	_, _ = fmt.Fprintf(w, "### Ardent Run `%s` (`%s`, `%s`)\n\n", run.RunID, run.SuiteName, run.Sandbox)
	_, _ = fmt.Fprintln(w, "| Candidate | Pass Rate | Pass@1 | Avg Latency (ms) | Tokens/s | Avg Diff Lines |")
	_, _ = fmt.Fprintln(w, "| :--- | ---: | ---: | ---: | ---: | ---: |")
	for _, s := range summaries {
		_, _ = fmt.Fprintf(w, "| `%s` | %.1f%% (%d/%d) | %.1f%% | %.0f | %.1f | %.1f |\n",
			s.CandidateID, s.PassRate*100, s.PassedTrials, s.TotalTrials, s.PassAt1*100, s.AvgDurationMs, s.TokensPerSec, s.AvgDiffLines)
	}
}

// RenderCompareASCII formats a side-by-side Run A vs Run B comparison table.
func RenderCompareASCII(w io.Writer, runA, runB string, rows []store.ComparisonRow) {
	_, _ = fmt.Fprintf(w, "Compare %s (A) -> %s (B)\n\n", runA, runB)
	_, _ = fmt.Fprintf(w, "%-22s %8s %8s %9s %9s %9s\n", "CANDIDATE", "PASS_A", "PASS_B", "DELTA", "MS_DELTA", "DIFF_DLT")
	_, _ = fmt.Fprintf(w, "%s\n", strings.Repeat("-", 70))
	for _, r := range rows {
		_, _ = fmt.Fprintf(w, "%-22s %7.1f%% %7.1f%% %+8.1f%% %+9.0f %+9.1f\n",
			r.CandidateID, r.PassRateA*100, r.PassRateB*100, r.DeltaPassRate*100, r.DeltaMs, r.DeltaDiffLines)
	}
}

// RenderCompareMarkdown formats a Markdown side-by-side Run A vs Run B delta table.
func RenderCompareMarkdown(w io.Writer, runA, runB string, rows []store.ComparisonRow) {
	_, _ = fmt.Fprintf(w, "### Ardent Compare `%s` vs `%s`\n\n", runA, runB)
	_, _ = fmt.Fprintln(w, "| Candidate | Pass A | Pass B | Pass Delta | Latency Delta (ms) | Diff Lines Delta |")
	_, _ = fmt.Fprintln(w, "| :--- | ---: | ---: | ---: | ---: | ---: |")
	for _, r := range rows {
		_, _ = fmt.Fprintf(w, "| `%s` | %.1f%% | %.1f%% | %+.1f%% | %+.0f | %+.1f |\n",
			r.CandidateID, r.PassRateA*100, r.PassRateB*100, r.DeltaPassRate*100, r.DeltaMs, r.DeltaDiffLines)
	}
}
