package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/bonjoski/tinmind/pkg/redact"
)

// CreateRun inserts a new eval run header.
func (s *Store) CreateRun(r Run, extraSecrets ...string) error {
	if r.StartedAt.IsZero() {
		r.StartedAt = time.Now().UTC()
	}
	if r.Status == "" {
		r.Status = "running"
	}
	_, err := s.db.ExecContext(context.Background(),
		`INSERT INTO runs (run_id, suite_name, repo, base_ref, sandbox, started_at, status, total_trials, passed_trials)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.RunID,
		redact.ScrubText(r.SuiteName, extraSecrets...),
		redact.ScrubText(r.Repo, extraSecrets...),
		redact.ScrubText(r.BaseRef, extraSecrets...),
		r.Sandbox,
		r.StartedAt.UTC().Format(time.RFC3339Nano),
		r.Status,
		r.TotalTrials,
		r.PassedTrials,
	)
	return err
}

// FinishRun marks a run completed and updates aggregate counts.
func (s *Store) FinishRun(runID, status string, total, passed int) error {
	_, err := s.db.ExecContext(context.Background(),
		`UPDATE runs SET finished_at = ?, status = ?, total_trials = ?, passed_trials = ? WHERE run_id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano),
		status,
		total,
		passed,
		runID,
	)
	return err
}

// RecordTrial scrubs secrets from text fields and inserts a deterministic trial row.
func (s *Store) RecordTrial(tr TrialResult, extraSecrets ...string) error {
	if tr.CreatedAt.IsZero() {
		tr.CreatedAt = time.Now().UTC()
	}
	passedInt := 0
	if tr.Passed {
		passedInt = 1
	}
	cachedInt := 0
	if tr.Cached {
		cachedInt = 1
	}
	reason := truncateBytes(redact.ScrubText(tr.FailureReason, extraSecrets...), MaxStoredExcerptBytes)
	diffEx := truncateBytes(redact.ScrubText(tr.DiffExcerpt, extraSecrets...), MaxStoredExcerptBytes)

	_, err := s.db.ExecContext(context.Background(),
		`INSERT INTO trials (run_id, task_id, candidate_id, attempt, passed, exit_code, duration_ms, inference_ms, grade_ms, prompt_tokens, output_tokens, diff_lines, cached, trace_id, failure_reason, diff_excerpt, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tr.RunID,
		tr.TaskID,
		tr.CandidateID,
		tr.Attempt,
		passedInt,
		tr.ExitCode,
		durationMsNonNeg(tr.Duration),
		durationMsNonNeg(tr.InferenceDuration),
		durationMsNonNeg(tr.GradeDuration),
		tr.PromptTokens,
		tr.OutputTokens,
		tr.DiffLines,
		cachedInt,
		tr.TraceID,
		reason,
		diffEx,
		tr.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func durationMsNonNeg(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms < 0 {
		return 0
	}
	return ms
}

// GetRun returns metadata for a single run ID.
func (s *Store) GetRun(runID string) (*Run, error) {
	row := s.db.QueryRowContext(context.Background(),
		`SELECT run_id, suite_name, repo, base_ref, sandbox, started_at, finished_at, status, total_trials, passed_trials
		 FROM runs WHERE run_id = ?`, runID,
	)
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrRunNotFound, runID)
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListRuns returns recent runs ordered newest first.
func (s *Store) ListRuns(limit int) ([]Run, error) {
	if limit <= 0 || limit > 500 {
		limit = 25
	}
	rows, err := s.db.QueryContext(context.Background(),
		`SELECT run_id, suite_name, repo, base_ref, sandbox, started_at, finished_at, status, total_trials, passed_trials
		 FROM runs ORDER BY started_at DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListTrials returns all trial records belonging to runID.
func (s *Store) ListTrials(runID string) ([]TrialResult, error) {
	rows, err := s.db.QueryContext(context.Background(),
		`SELECT run_id, task_id, candidate_id, attempt, passed, exit_code, duration_ms, inference_ms, grade_ms, prompt_tokens, output_tokens, diff_lines, cached, trace_id, failure_reason, diff_excerpt, created_at
		 FROM trials WHERE run_id = ? ORDER BY candidate_id, task_id, attempt`, runID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []TrialResult
	for rows.Next() {
		var tr TrialResult
		var passedInt, cachedInt int
		var durMs, infMs, gradeMs int64
		var createdStr string
		if err := rows.Scan(
			&tr.RunID, &tr.TaskID, &tr.CandidateID, &tr.Attempt, &passedInt,
			&tr.ExitCode, &durMs, &infMs, &gradeMs, &tr.PromptTokens, &tr.OutputTokens, &tr.DiffLines,
			&cachedInt, &tr.TraceID, &tr.FailureReason, &tr.DiffExcerpt, &createdStr,
		); err != nil {
			return nil, err
		}
		tr.Passed = passedInt != 0
		tr.Cached = cachedInt != 0
		tr.Duration = time.Duration(durMs) * time.Millisecond
		tr.InferenceDuration = time.Duration(infMs) * time.Millisecond
		tr.GradeDuration = time.Duration(gradeMs) * time.Millisecond
		if ts, err := time.Parse(time.RFC3339Nano, createdStr); err == nil {
			tr.CreatedAt = ts
		}
		out = append(out, tr)
	}
	return out, rows.Err()
}

// SummarizeRun computes per-candidate leaderboard metrics including unbiased pass@1.
func (s *Store) SummarizeRun(runID string) ([]CandidateSummary, error) {
	if _, err := s.GetRun(runID); err != nil {
		return nil, err
	}
	trials, err := s.ListTrials(runID)
	if err != nil {
		return nil, err
	}
	return SummarizeTrials(trials), nil
}

// SummarizeTrials aggregates trials into sorted per-candidate summaries.
func SummarizeTrials(trials []TrialResult) []CandidateSummary {
	type taskCounts struct {
		n int
		c int
	}
	type candAgg struct {
		total              int
		passed             int
		durMsSum           float64
		nonCachedDurMsSum  float64
		inferenceMsSum     float64
		inferenceOutTokens int
		nonCachedOutTokens int
		diffSum            int
		perTask            map[string]*taskCounts
	}

	byCand := make(map[string]*candAgg)
	for _, tr := range trials {
		agg, ok := byCand[tr.CandidateID]
		if !ok {
			agg = &candAgg{perTask: make(map[string]*taskCounts)}
			byCand[tr.CandidateID] = agg
		}
		agg.total++
		if tr.Passed {
			agg.passed++
		}
		durMs := float64(durationMsNonNeg(tr.Duration))
		infMs := durationMsNonNeg(tr.InferenceDuration)
		agg.durMsSum += durMs
		agg.inferenceMsSum += float64(infMs)
		if infMs > 0 {
			agg.inferenceOutTokens += tr.OutputTokens
		}
		if !tr.Cached {
			agg.nonCachedDurMsSum += durMs
			agg.nonCachedOutTokens += tr.OutputTokens
		}
		agg.diffSum += tr.DiffLines

		tc, ok := agg.perTask[tr.TaskID]
		if !ok {
			tc = &taskCounts{}
			agg.perTask[tr.TaskID] = tc
		}
		tc.n++
		if tr.Passed {
			tc.c++
		}
	}

	out := make([]CandidateSummary, 0, len(byCand))
	for cid, agg := range byCand {
		var passAt1Sum float64
		for _, tc := range agg.perTask {
			passAt1Sum += PassAtK(tc.n, tc.c, 1)
		}
		passAt1 := 0.0
		if len(agg.perTask) > 0 {
			passAt1 = passAt1Sum / float64(len(agg.perTask))
		}
		tps := 0.0
		if agg.inferenceMsSum > 0 && agg.inferenceOutTokens > 0 {
			tps = float64(agg.inferenceOutTokens) / (agg.inferenceMsSum / 1000.0)
		} else if agg.nonCachedDurMsSum > 0 && agg.nonCachedOutTokens > 0 {
			tps = float64(agg.nonCachedOutTokens) / (agg.nonCachedDurMsSum / 1000.0)
		}
		out = append(out, CandidateSummary{
			CandidateID:   cid,
			TotalTrials:   agg.total,
			PassedTrials:  agg.passed,
			PassRate:      float64(agg.passed) / float64(agg.total),
			PassAt1:       passAt1,
			AvgDurationMs: agg.durMsSum / float64(agg.total),
			TokensPerSec:  tps,
			AvgDiffLines:  float64(agg.diffSum) / float64(agg.total),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PassRate != out[j].PassRate {
			return out[i].PassRate > out[j].PassRate
		}
		if out[i].AvgDurationMs != out[j].AvgDurationMs {
			return out[i].AvgDurationMs < out[j].AvgDurationMs
		}
		return out[i].CandidateID < out[j].CandidateID
	})
	return out
}

// CompareRuns computes side-by-side deltas between baseline runA and candidate runB.
func (s *Store) CompareRuns(runA, runB string) ([]ComparisonRow, error) {
	sumA, err := s.SummarizeRun(runA)
	if err != nil {
		return nil, err
	}
	sumB, err := s.SummarizeRun(runB)
	if err != nil {
		return nil, err
	}
	mapA := make(map[string]CandidateSummary, len(sumA))
	mapB := make(map[string]CandidateSummary, len(sumB))
	cands := make(map[string]bool)
	for _, x := range sumA {
		mapA[x.CandidateID] = x
		cands[x.CandidateID] = true
	}
	for _, x := range sumB {
		mapB[x.CandidateID] = x
		cands[x.CandidateID] = true
	}

	keys := make([]string, 0, len(cands))
	for k := range cands {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	rows := make([]ComparisonRow, 0, len(keys))
	for _, cid := range keys {
		a := mapA[cid]
		b := mapB[cid]
		rows = append(rows, ComparisonRow{
			CandidateID:    cid,
			PassRateA:      a.PassRate,
			PassRateB:      b.PassRate,
			DeltaPassRate:  b.PassRate - a.PassRate,
			PassAt1A:       a.PassAt1,
			PassAt1B:       b.PassAt1,
			AvgMsA:         a.AvgDurationMs,
			AvgMsB:         b.AvgDurationMs,
			DeltaMs:        b.AvgDurationMs - a.AvgDurationMs,
			AvgDiffLinesA:  a.AvgDiffLines,
			AvgDiffLinesB:  b.AvgDiffLines,
			DeltaDiffLines: b.AvgDiffLines - a.AvgDiffLines,
		})
	}
	return rows, nil
}

// PassAtK computes the unbiased Chen et al. pass@k estimator: 1 - C(n-c, k) / C(n, k).
func PassAtK(n, c, k int) float64 {
	if n <= 0 || k <= 0 || c <= 0 {
		return 0.0
	}
	if k > n {
		k = n
	}
	if n-c < k {
		return 1.0
	}
	prod := 1.0
	for i := 0; i < k; i++ {
		prod *= float64(n-c-i) / float64(n-i)
	}
	res := 1.0 - prod
	if math.IsNaN(res) || res < 0 {
		return 0.0
	}
	if res > 1 {
		return 1.0
	}
	return res
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(sc rowScanner) (Run, error) {
	var r Run
	var startStr, finStr string
	if err := sc.Scan(
		&r.RunID, &r.SuiteName, &r.Repo, &r.BaseRef, &r.Sandbox,
		&startStr, &finStr, &r.Status, &r.TotalTrials, &r.PassedTrials,
	); err != nil {
		return r, err
	}
	if ts, err := time.Parse(time.RFC3339Nano, startStr); err == nil {
		r.StartedAt = ts
	}
	if finStr != "" {
		if ts, err := time.Parse(time.RFC3339Nano, finStr); err == nil {
			r.FinishedAt = ts
		}
	}
	return r, nil
}

func truncateBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "\n...[truncated]"
}
