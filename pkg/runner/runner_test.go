package runner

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
	"testing"

	"github.com/bonjoski/ardent/pkg/sandbox"
	"github.com/bonjoski/ardent/pkg/store"
	"github.com/bonjoski/ardent/pkg/suite"
)

func createSampleGitRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/sample\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "calc.go"), []byte("package sample\n\nfunc Add(a, b int) int { return a - b }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "calc_test.go"), []byte("package sample\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 { t.Fatal(\"expected 5\") }\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "--no-gpg-sign", "-m", "init broken calc")
	return repo
}

func TestRun_TwoCandidatesPassAndFailWithTrace(t *testing.T) {
	repo := createSampleGitRepo(t)

	// Mock loopback Ollama server returning a good fix for "good-model" and a broken patch for "bad-model".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model string `json:"model"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		content := "```diff\ndiff --git a/calc.go b/calc.go\n--- a/calc.go\n+++ b/calc.go\n@@ -1,3 +1,3 @@\n package sample\n \n-func Add(a, b int) int { return a - b }\n+func Add(a, b int) int { return a * b }\n```"
		if req.Model == "good-model" {
			content = "```diff\ndiff --git a/calc.go b/calc.go\n--- a/calc.go\n+++ b/calc.go\n@@ -1,3 +1,3 @@\n package sample\n \n-func Add(a, b int) int { return a - b }\n+func Add(a, b int) int { return a + b }\n```"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":           map[string]string{"content": content},
			"prompt_eval_count": 30,
			"eval_count":        25,
		})
	}))
	defer srv.Close()

	s := &suite.Suite{
		Version:    1,
		Name:       "calc-ab",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 120,
		Workers:    2,
		Attempts:   1,
		Candidates: []suite.Candidate{
			{ID: "good", Provider: "ollama", Model: "good-model", Endpoint: srv.URL},
			{ID: "bad", Provider: "ollama", Model: "bad-model", Endpoint: srv.URL},
		},
		Tasks: []suite.Task{
			{
				ID:           "fix-add",
				Prompt:       "Fix Add in calc.go",
				ContextFiles: []string{"calc.go"},
				Grader: suite.GraderConfig{
					Type:           "command",
					AllowlistedCmd: []string{"go", "test", "./..."},
					MaxDiffLines:   20,
				},
			},
		},
	}
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate: %v", err)
	}

	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	traceDir := filepath.Join(tmp, "traces")
	var progress bytes.Buffer
	rep, err := Run(context.Background(), s, Options{
		Store:          st,
		TraceDir:       traceDir,
		SlotDir:        filepath.Join(tmp, "slots"),
		GraderExec:     sandbox.LocalExecutor{},
		ProgressWriter: &progress,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Run.TotalTrials != 2 || rep.Run.PassedTrials != 1 {
		t.Fatalf("unexpected run totals: %+v (trials=%+v)", rep.Run, rep.Trials)
	}
	if len(rep.Summaries) != 2 || rep.Summaries[0].CandidateID != "good" || rep.Summaries[0].PassRate != 1.0 {
		t.Fatalf("unexpected summaries: %+v", rep.Summaries)
	}

	// Failed trial must have emitted a Tinmind trace file.
	foundTrace := false
	for _, tr := range rep.Trials {
		if tr.CandidateID == "bad" {
			if tr.TraceID == "" {
				t.Fatal("expected failed trial to record a Tinmind trace_id")
			}
			if _, err := os.Stat(filepath.Join(traceDir, tr.TraceID+".jsonl")); err != nil {
				t.Fatalf("expected trace file on disk: %v", err)
			}
			foundTrace = true
		}
	}
	if !foundTrace {
		t.Fatal("missing bad candidate trial")
	}

	var ascii bytes.Buffer
	RenderSummaryASCII(&ascii, rep.Run, rep.Summaries)
	if !strings.Contains(ascii.String(), "good") || !strings.Contains(ascii.String(), "100.0%") {
		t.Fatalf("unexpected ASCII summary:\n%s", ascii.String())
	}
}
