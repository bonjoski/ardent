package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bonjoski/ardent/internal/store"
)

func TestCLI_PostPositionalFlagsWork(t *testing.T) {
	examplePath := filepath.Join("..", "..", "examples", "eval.yaml")
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{"validate", examplePath, "--json"}, os.Stdin, &out, &errBuf)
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
	if code := Run(context.Background(), []string{"report", "ar-1", "--db", dbPath, "--markdown"}, os.Stdin, &out, &errBuf); code != 0 {
		t.Fatalf("report failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "| `c1` |") {
		t.Fatalf("expected markdown table, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"compare", "ar-1", "ar-2", "--db", dbPath, "--markdown"}, os.Stdin, &out, &errBuf); code != 0 {
		t.Fatalf("compare failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "+100.0%") {
		t.Fatalf("expected +100.0%% delta, got:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"version"}, os.Stdin, &out, &errBuf); code != 0 || strings.Contains(out.String(), "vv") {
		t.Fatalf("unexpected version output (code=%d): %q", code, out.String())
	}
}

func TestCLI_RunFilterFlagsAndCacheSubcommands(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "--no-gpg-sign", "-m", "init")

	var inferCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/tags" {
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "m1"}}})
			return
		}
		inferCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":           map[string]string{"content": `{"ok":true}`},
			"prompt_eval_count": 10,
			"eval_count":        12,
		})
	}))
	defer srv.Close()

	suitePath := filepath.Join(tmp, "eval.yaml")
	suiteYAML := `version: 1
name: "cli-unit03"
repo: "` + filepath.ToSlash(repo) + `"
base_ref: "HEAD"
sandbox: "airlock"
workers: 1
attempts: 2
candidates:
  - id: "gemma-det"
    provider: "ollama"
    model: "m1"
    endpoint: "` + srv.URL + `"
    temperature: 0
  - id: "other-cand"
    provider: "ollama"
    model: "m1"
    endpoint: "` + srv.URL + `"
    temperature: 0
tasks:
  - id: "t-alpha"
    prompt: "return ok"
    grader:
      type: "json-schema"
      required_json_keys: ["ok"]
  - id: "t-beta"
    prompt: "return ok"
    grader:
      type: "json-schema"
      required_json_keys: ["ok"]
`
	if err := os.WriteFile(suitePath, []byte(suiteYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(tmp, "ardent", "evals.db")
	traceDir := filepath.Join(tmp, "traces")

	// Zero-match / malformed / empty filters must fail closed with exit 2 without creating DB.
	for _, badArgs := range [][]string{
		{"run", suitePath, "--db", dbPath, "--candidate", "does-not-exist"},
		{"run", suitePath, "--db", dbPath, "--task", "does-not-exist"},
		{"run", suitePath, "--db", dbPath, "--candidate", "[bad-glob"},
		{"run", suitePath, "--db", dbPath, "--candidate", ""},
	} {
		var out, errBuf bytes.Buffer
		if code := Run(context.Background(), badArgs, os.Stdin, &out, &errBuf); code != 2 {
			t.Fatalf("args %v: got exit %d, want 2 (stderr=%s)", badArgs, code, errBuf.String())
		}
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("fail-closed filter must not create DB at %q", dbPath)
	}

	// Filtered run with --cache and --fail-fast-attempts: 1 candidate x 1 task x 2 attempts = 1 live inference + 1 cache hit.
	var out, errBuf bytes.Buffer
	code := Run(context.Background(), []string{
		"run", suitePath,
		"--db", dbPath,
		"--trace-dir", traceDir,
		"--candidate", "gemma-*",
		"--task", "t-alpha",
		"--cache",
		"--fail-fast-attempts",
		"--json",
	}, os.Stdin, &out, &errBuf)
	if code != 0 {
		t.Fatalf("filtered cached run failed (code=%d): %s", code, errBuf.String())
	}
	if inferCalls.Load() != 1 {
		t.Fatalf("expected 1 inference call (attempt 1 miss, attempt 2 cache hit), got %d", inferCalls.Load())
	}

	// `ardent cache stats --json` reports 1 entry.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"cache", "stats", "--db", dbPath, "--json"}, os.Stdin, &out, &errBuf); code != 0 {
		t.Fatalf("cache stats failed (code=%d): %s", code, errBuf.String())
	}
	var stats store.CacheStats
	if err := json.Unmarshal(out.Bytes(), &stats); err != nil || stats.Entries != 1 {
		t.Fatalf("unexpected cache stats: err=%v body=%s", err, out.String())
	}

	// `ardent cache clear` without --yes must fail closed (exit 2) without truncating.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"cache", "clear", "--db", dbPath}, os.Stdin, &out, &errBuf); code != 2 {
		t.Fatalf("cache clear without --yes: got exit %d, want 2", code)
	}

	// `ardent cache clear --yes` truncates trial_cache.
	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"cache", "clear", "--db", dbPath, "--yes"}, os.Stdin, &out, &errBuf); code != 0 {
		t.Fatalf("cache clear --yes failed (code=%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run(context.Background(), []string{"cache", "stats", "--db", dbPath, "--json"}, os.Stdin, &out, &errBuf); code != 0 {
		t.Fatalf("cache stats after clear failed: %s", errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &stats); err != nil || stats.Entries != 0 {
		t.Fatalf("expected 0 cache entries after clear, got %s", out.String())
	}
}
