package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/ardent/pkg/store"
)

func TestCLI_PostPositionalFlagsWork(t *testing.T) {
	examplePath := filepath.Join("..", "..", "examples", "eval.yaml")
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"validate", examplePath, "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("validate post-positional --json failed (code=%d): %s", code, errBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil || payload["valid"] != true {
		t.Fatalf("unexpected validate JSON: %s", out.String())
	}

	// Prepare a temp DB with two runs to verify `report` and `compare` post-positional flags.
	dbPath := filepath.Join(t.TempDir(), "ardent", "evals.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.CreateRun(store.Run{RunID: "ar-1", SuiteName: "s", Repo: ".", BaseRef: "HEAD", Sandbox: "airlock"})
	_ = st.RecordTrial(store.TrialResult{RunID: "ar-1", TaskID: "t1", CandidateID: "c1", Attempt: 1, Passed: false})
	_ = st.FinishRun("ar-1", "completed", 1, 0)
	_ = st.CreateRun(store.Run{RunID: "ar-2", SuiteName: "s", Repo: ".", BaseRef: "HEAD", Sandbox: "airlock"})
	_ = st.RecordTrial(store.TrialResult{RunID: "ar-2", TaskID: "t1", CandidateID: "c1", Attempt: 1, Passed: true})
	_ = st.FinishRun("ar-2", "completed", 1, 1)
	_ = st.Close()

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"report", "ar-1", "--db", dbPath, "--markdown"}, &out, &errBuf); code != 0 {
		t.Fatalf("report failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "| `c1` |") {
		t.Fatalf("expected markdown table, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"compare", "ar-1", "ar-2", "--db", dbPath, "--markdown"}, &out, &errBuf); code != 0 {
		t.Fatalf("compare failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "+100.0%") {
		t.Fatalf("expected +100.0%% delta, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"version"}, &out, &errBuf); code != 0 || strings.Contains(out.String(), "vv") {
		t.Fatalf("unexpected version output (code=%d): %q", code, out.String())
	}
}
