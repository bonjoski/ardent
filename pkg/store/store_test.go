package store

import (
	"database/sql"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStore_RecordSummarizeCompareAndRedact(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ardent")
	dbPath := filepath.Join(dir, "evals.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	runA := "ar-20261211-aaaaaaaa"
	runB := "ar-20261211-bbbbbbbb"
	if err := st.CreateRun(Run{RunID: runA, SuiteName: "demo", Repo: "/tmp/repo", BaseRef: "HEAD", Sandbox: "aegisbox"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRun(Run{RunID: runB, SuiteName: "demo", Repo: "/tmp/repo", BaseRef: "HEAD", Sandbox: "aegisbox"}); err != nil {
		t.Fatal(err)
	}

	// Secret smuggling test: OpenAI-like token + custom BYO secret.
	customSecret := "custom-super-secret-value-987654"
	if err := st.RecordTrial(TrialResult{
		RunID:         runA,
		TaskID:        "t1",
		CandidateID:   "gemma3",
		Attempt:       1,
		Passed:        false,
		ExitCode:      1,
		Duration:      2 * time.Second,
		OutputTokens:  100,
		DiffLines:     40,
		FailureReason: "leaked key sk-proj-abcdefghijklmnopqrstuvwxyz123456 and " + customSecret,
	}, customSecret); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrial(TrialResult{
		RunID:        runB,
		TaskID:       "t1",
		CandidateID:  "gemma3",
		Attempt:      1,
		Passed:       true,
		ExitCode:     0,
		Duration:     1 * time.Second,
		OutputTokens: 120,
		DiffLines:    20,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRun(runA, "completed", 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishRun(runB, "completed", 1, 1); err != nil {
		t.Fatal(err)
	}

	trialsA, err := st.ListTrials(runA)
	if err != nil {
		t.Fatal(err)
	}
	if len(trialsA) != 1 {
		t.Fatalf("got %d trials, want 1", len(trialsA))
	}
	if strings.Contains(trialsA[0].FailureReason, "sk-proj-") || strings.Contains(trialsA[0].FailureReason, customSecret) {
		t.Fatalf("secret was not redacted in evals.db: %q", trialsA[0].FailureReason)
	}

	rows, err := st.CompareRuns(runA, runB)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].DeltaPassRate != 1.0 || rows[0].DeltaDiffLines != -20 {
		t.Fatalf("unexpected comparison rows: %+v", rows)
	}
}

func TestOpen_RefusesSymlinkDB(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ardent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "victim.db")
	if err := os.WriteFile(target, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "evals.db")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); err == nil {
		t.Fatal("expected symlink DB file to be rejected fail-closed")
	}
}

func TestPassAtK(t *testing.T) {
	if got := PassAtK(10, 0, 1); got != 0.0 {
		t.Fatalf("PassAtK(10,0,1) = %v, want 0", got)
	}
	if got := PassAtK(10, 5, 1); math.Abs(got-0.5) > 1e-9 {
		t.Fatalf("PassAtK(10,5,1) = %v, want 0.5", got)
	}
	// 1 - C(5,2)/C(10,2) = 1 - 10/45 = 35/45 = 7/9
	want := 7.0 / 9.0
	if got := PassAtK(10, 5, 2); math.Abs(got-want) > 1e-9 {
		t.Fatalf("PassAtK(10,5,2) = %v, want %v", got, want)
	}
	if got := PassAtK(3, 3, 2); got != 1.0 {
		t.Fatalf("PassAtK(3,3,2) = %v, want 1.0", got)
	}
}

func TestStore_MigratesLegacyTrialsTableAndPhaseTelemetry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ardent")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "evals.db")

	// Seed a legacy v0.1.3 schema missing inference_ms and grade_ms.
	dsnURL := &url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(dbPath),
		RawQuery: "_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)",
	}
	rawDB, err := sql.Open("sqlite", dsnURL.String())
	if err != nil {
		t.Fatal(err)
	}
	legacyDDL := `
CREATE TABLE runs (
	run_id        TEXT PRIMARY KEY,
	suite_name    TEXT NOT NULL,
	repo          TEXT NOT NULL,
	base_ref      TEXT NOT NULL,
	sandbox       TEXT NOT NULL,
	started_at    TEXT NOT NULL,
	finished_at   TEXT NOT NULL DEFAULT '',
	status        TEXT NOT NULL DEFAULT 'running',
	total_trials  INTEGER NOT NULL DEFAULT 0,
	passed_trials INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE trials (
	id             INTEGER PRIMARY KEY AUTOINCREMENT,
	run_id         TEXT NOT NULL,
	task_id        TEXT NOT NULL,
	candidate_id   TEXT NOT NULL,
	attempt        INTEGER NOT NULL,
	passed         INTEGER NOT NULL,
	exit_code      INTEGER NOT NULL,
	duration_ms    INTEGER NOT NULL,
	prompt_tokens  INTEGER NOT NULL DEFAULT 0,
	output_tokens  INTEGER NOT NULL DEFAULT 0,
	diff_lines     INTEGER NOT NULL DEFAULT 0,
	trace_id       TEXT NOT NULL DEFAULT '',
	failure_reason TEXT NOT NULL DEFAULT '',
	diff_excerpt   TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL,
	FOREIGN KEY(run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);
INSERT INTO runs (run_id, suite_name, repo, base_ref, sandbox, started_at, status, total_trials, passed_trials)
VALUES ('ar-legacy', 'demo', '/tmp/repo', 'HEAD', 'airlock', '2026-12-16T00:00:00Z', 'completed', 1, 1);
INSERT INTO trials (run_id, task_id, candidate_id, attempt, passed, exit_code, duration_ms, output_tokens, created_at)
VALUES ('ar-legacy', 't1', 'legacy-cand', 1, 1, 0, 2000, 100, '2026-12-16T00:00:02Z');
`
	if _, err := rawDB.Exec(legacyDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy db: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-open twice via store.Open to confirm migration is idempotent.
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first Open (migrate): %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dbPath)
	if err != nil {
		t.Fatalf("second Open (idempotent): %v", err)
	}
	defer st.Close()

	// Historical row falls back to duration_ms for TOK/S (100 / 2.0s = 50.0).
	legacyTrials, err := st.ListTrials("ar-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyTrials) != 1 || legacyTrials[0].InferenceDuration != 0 || legacyTrials[0].GradeDuration != 0 {
		t.Fatalf("unexpected legacy trials: %+v", legacyTrials)
	}
	legacySum, err := st.SummarizeRun("ar-legacy")
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(legacySum[0].TokensPerSec-50.0) > 1e-6 {
		t.Fatalf("legacy TokensPerSec = %v, want 50.0", legacySum[0].TokensPerSec)
	}

	// New row with distinct inference_ms/grade_ms uses inference_ms for TOK/S (100 / 0.5s = 200.0).
	if err := st.CreateRun(Run{RunID: "ar-new", SuiteName: "demo", Repo: "/tmp/repo", BaseRef: "HEAD", Sandbox: "airlock"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrial(TrialResult{
		RunID:             "ar-new",
		TaskID:            "t1",
		CandidateID:       "fast-cand",
		Attempt:           1,
		Passed:            true,
		ExitCode:          0,
		Duration:          2 * time.Second,
		InferenceDuration: 500 * time.Millisecond,
		GradeDuration:     1500 * time.Millisecond,
		OutputTokens:      100,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTrial(TrialResult{
		RunID:             "ar-new",
		TaskID:            "t2",
		CandidateID:       "neg-cand",
		Attempt:           1,
		Passed:            true,
		Duration:          -10 * time.Millisecond,
		InferenceDuration: -5 * time.Millisecond,
		GradeDuration:     -3 * time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}

	newTrials, err := st.ListTrials("ar-new")
	if err != nil {
		t.Fatal(err)
	}
	if len(newTrials) != 2 {
		t.Fatalf("got %d trials, want 2", len(newTrials))
	}
	for _, tr := range newTrials {
		if tr.CandidateID == "fast-cand" {
			if tr.InferenceDuration != 500*time.Millisecond || tr.GradeDuration != 1500*time.Millisecond {
				t.Fatalf("phase durations mismatch: %+v", tr)
			}
		}
		if tr.CandidateID == "neg-cand" {
			if tr.Duration != 0 || tr.InferenceDuration != 0 || tr.GradeDuration != 0 {
				t.Fatalf("negative durations were not clamped to 0: %+v", tr)
			}
		}
	}
	newSum, err := st.SummarizeRun("ar-new")
	if err != nil {
		t.Fatal(err)
	}
	var fastTPS float64
	for _, cs := range newSum {
		if cs.CandidateID == "fast-cand" {
			fastTPS = cs.TokensPerSec
		}
	}
	if math.Abs(fastTPS-200.0) > 1e-6 {
		t.Fatalf("new TokensPerSec = %v, want 200.0", fastTPS)
	}

	// Mixed sub-ms/legacy (inference_ms=0, 500 tok) + measured (inference_ms=500ms, 500 tok) must NOT inflate TOK/S.
	mixedSum := SummarizeTrials([]TrialResult{
		{CandidateID: "mix", TaskID: "t1", Passed: true, Duration: time.Second, InferenceDuration: 0, OutputTokens: 500},
		{CandidateID: "mix", TaskID: "t2", Passed: true, Duration: time.Second, InferenceDuration: 500 * time.Millisecond, OutputTokens: 500},
	})
	if len(mixedSum) != 1 || math.Abs(mixedSum[0].TokensPerSec-1000.0) > 1e-6 {
		t.Fatalf("mixed TokensPerSec = %+v, want 1000.0", mixedSum)
	}
}
