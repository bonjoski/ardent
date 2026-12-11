package store

import (
	"math"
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
