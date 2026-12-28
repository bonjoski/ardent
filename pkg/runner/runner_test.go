package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/bonjoski/ardent/pkg/provider"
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

type fakeProviderClient struct {
	preflightFn func(ctx context.Context, model string) error
	generateFn  func(ctx context.Context, req provider.GenerateRequest) (*provider.GenerateResponse, error)
	closed      atomic.Int32
}

func (f *fakeProviderClient) Preflight(ctx context.Context, model string) error {
	if f.preflightFn != nil {
		return f.preflightFn(ctx, model)
	}
	return nil
}

func (f *fakeProviderClient) Generate(ctx context.Context, req provider.GenerateRequest) (*provider.GenerateResponse, error) {
	return f.generateFn(ctx, req)
}

func (f *fakeProviderClient) CloseIdleConnections() {
	f.closed.Add(1)
}

func newJSONSuite(repo string, workers int, cands []suite.Candidate, taskCount int) *suite.Suite {
	tasks := make([]suite.Task, taskCount)
	for i := 0; i < taskCount; i++ {
		tasks[i] = suite.Task{
			ID:     "t-" + string(rune('a'+i)),
			Prompt: "emit ok json",
			Grader: suite.GraderConfig{
				Type:             "json-schema",
				RequiredJSONKeys: []string{"ok"},
			},
		}
	}
	return &suite.Suite{
		Version:    1,
		Name:       "unit01-test",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    workers,
		Attempts:   1,
		Candidates: cands,
		Tasks:      tasks,
	}
}

func TestRun_AllCandidatesFailPreflightWithoutDBPollution(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var genCalls atomic.Int32
	s := newJSONSuite(repo, 2, []suite.Candidate{
		{ID: "dead-1", Provider: "ollama", Model: "m1"},
		{ID: "dead-2", Provider: "mlx", Model: "m2"},
	}, 4)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	_, err = Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				preflightFn: func(_ context.Context, _ string) error { return syscall.ECONNREFUSED },
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					genCalls.Add(1)
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "preflight failed for all candidates") {
		t.Fatalf("expected all-candidates preflight error, got %v", err)
	}
	if genCalls.Load() != 0 {
		t.Fatalf("expected 0 Generate calls on preflight failure, got %d", genCalls.Load())
	}
	runs, err := st.ListRuns(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 0 {
		t.Fatalf("expected 0 DB runs persisted on preflight abort, got %d", len(runs))
	}
}

func TestRun_PersistentClientReuseAndForwardedParamsAndMixedPreflight(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	thinkFalse := false
	s := newJSONSuite(repo, 2, []suite.Candidate{
		{ID: "dead", Provider: "ollama", Model: "missing"},
		{ID: "live", Provider: "ollama", Model: "good", MaxTokens: 333, Think: &thinkFalse, Format: "json", KeepAlive: "5m"},
	}, 3)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var factoryCalls atomic.Int32
	var liveGenCalls atomic.Int32
	var deadGenCalls atomic.Int32
	var liveClient *fakeProviderClient
	var reqCheckMu sync.Mutex
	var lastReq provider.GenerateRequest

	rep, err := Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
			factoryCalls.Add(1)
			if c.ID == "dead" {
				return &fakeProviderClient{
					preflightFn: func(_ context.Context, _ string) error { return errors.New("model missing") },
					generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
						deadGenCalls.Add(1)
						return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
					},
				}, nil
			}
			liveClient = &fakeProviderClient{
				generateFn: func(_ context.Context, req provider.GenerateRequest) (*provider.GenerateResponse, error) {
					liveGenCalls.Add(1)
					reqCheckMu.Lock()
					lastReq = req
					reqCheckMu.Unlock()
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}
			return liveClient, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if factoryCalls.Load() != 2 {
		t.Fatalf("expected 1 persistent client per candidate (2 calls), got %d", factoryCalls.Load())
	}
	if deadGenCalls.Load() != 0 || liveGenCalls.Load() != 3 {
		t.Fatalf("unexpected generate counts: dead=%d live=%d", deadGenCalls.Load(), liveGenCalls.Load())
	}
	if liveClient.closed.Load() != 1 {
		t.Fatalf("expected CloseIdleConnections called once on live client, got %d", liveClient.closed.Load())
	}
	if lastReq.MaxTokens != 333 || lastReq.Think == nil || *lastReq.Think != false || lastReq.Format != "json" || lastReq.KeepAlive != "5m" {
		t.Fatalf("throughput fields not forwarded in GenerateRequest: %+v", lastReq)
	}
	if rep.Run.TotalTrials != 6 || rep.Run.PassedTrials != 3 {
		t.Fatalf("unexpected totals: %+v", rep.Run)
	}
}

func TestRun_TransportCircuitBreakerIsolationAndNonConsecutiveReset(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := newJSONSuite(repo, 1, []suite.Candidate{
		{ID: "flaky-down", Provider: "ollama", Model: "m1"},
		{ID: "non-consec", Provider: "ollama", Model: "m2"},
		{ID: "http-body-spoof", Provider: "ollama", Model: "m3"},
		{ID: "healthy", Provider: "ollama", Model: "m4"},
	}, 6)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var downCalls, nonConsecCalls, spoofCalls, healthyCalls atomic.Int32
	rep, err := Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					switch c.ID {
					case "flaky-down":
						downCalls.Add(1)
						return nil, syscall.ECONNREFUSED
					case "non-consec":
						n := nonConsecCalls.Add(1)
						if n == 3 {
							return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
						}
						return nil, syscall.ECONNRESET
					case "http-body-spoof":
						spoofCalls.Add(1)
						return nil, errors.New("ollama HTTP 400: connection refused")
					default:
						healthyCalls.Add(1)
						return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
					}
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if downCalls.Load() != 3 {
		t.Fatalf("circuit breaker should stop flaky-down after 3 transport errors, got %d calls", downCalls.Load())
	}
	if nonConsecCalls.Load() != 6 {
		t.Fatalf("non-consecutive transport errors must NOT trip breaker, got %d calls", nonConsecCalls.Load())
	}
	if spoofCalls.Load() != 6 {
		t.Fatalf("HTTP 400 body spoofing 'connection refused' must NOT trip breaker, got %d calls", spoofCalls.Load())
	}
	if healthyCalls.Load() != 6 {
		t.Fatalf("healthy candidate must complete all 6 trials, got %d", healthyCalls.Load())
	}

	openTrials := 0
	for _, tr := range rep.Trials {
		if tr.CandidateID == "flaky-down" && strings.Contains(tr.FailureReason, "circuit breaker open") {
			openTrials++
		}
	}
	if openTrials != 3 {
		t.Fatalf("expected 3 circuit-breaker short-circuited trials for flaky-down, got %d", openTrials)
	}
}

func TestRun_LocalGPUCandidateBarrierAndPerCandidateWorkers(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := newJSONSuite(repo, 4, []suite.Candidate{
		{ID: "gpu-a", Provider: "ollama", Model: "big", Workers: 1},
		{ID: "gpu-b", Provider: "mlx", Model: "fast", Workers: 3},
	}, 6)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var (
		mu         sync.Mutex
		activeA    int
		activeB    int
		maxA       int
		maxB       int
		overlapErr bool
	)

	_, err = Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					mu.Lock()
					if c.ID == "gpu-a" {
						activeA++
						if activeA > maxA {
							maxA = activeA
						}
						if activeB > 0 {
							overlapErr = true
						}
					} else {
						activeB++
						if activeB > maxB {
							maxB = activeB
						}
						if activeA > 0 {
							overlapErr = true
						}
					}
					mu.Unlock()

					time.Sleep(25 * time.Millisecond)

					mu.Lock()
					if c.ID == "gpu-a" {
						activeA--
					} else {
						activeB--
					}
					mu.Unlock()
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if overlapErr {
		t.Fatal("local GPU barrier violated: ollama and mlx candidates overlapped in flight")
	}
	if maxA != 1 {
		t.Fatalf("gpu-a workers=1 violated: observed max concurrency %d", maxA)
	}
	if maxB < 2 || maxB > 3 {
		t.Fatalf("gpu-b workers=3 unexpected max concurrency %d (want 2..3)", maxB)
	}
}

func TestRun_NonLocalGroupNoHeadOfLineBlocking(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := newJSONSuite(repo, 2, []suite.Candidate{
		{ID: "remote-a", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "m1", Workers: 1},
		{ID: "remote-b", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "m2", Workers: 2},
	}, 4)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		activeA  int
		activeB  int
		maxA     int
		maxTotal int
		bothLive bool
	)

	_, err = Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					mu.Lock()
					if c.ID == "remote-a" {
						activeA++
						if activeA > maxA {
							maxA = activeA
						}
					} else {
						activeB++
					}
					if activeA+activeB > maxTotal {
						maxTotal = activeA + activeB
					}
					if activeA > 0 && activeB > 0 {
						bothLive = true
					}
					mu.Unlock()

					time.Sleep(25 * time.Millisecond)

					mu.Lock()
					if c.ID == "remote-a" {
						activeA--
					} else {
						activeB--
					}
					mu.Unlock()
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if maxA > 1 {
		t.Fatalf("remote-a workers=1 violated: maxA=%d", maxA)
	}
	if maxTotal > 2 {
		t.Fatalf("global workers=2 violated: maxTotal=%d", maxTotal)
	}
	if !bothLive {
		t.Fatal("expected remote-b to run concurrently alongside workers=1 remote-a without head-of-line blocking")
	}
}

func TestRun_PreflightRunsBeforeLocksmithPrefetch(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := newJSONSuite(repo, 1, []suite.Candidate{
		{ID: "dead-remote", Provider: "openai-compat", Endpoint: "https://api.example.com", Model: "m1", LocksmithKey: "DEAD_KEY"},
		{ID: "live-remote", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "m2", LocksmithKey: "LIVE_KEY"},
	}, 1)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var fetched []string
	var mu sync.Mutex
	_, err = Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		SecretFetcher: func(_ context.Context, keyName string) ([]byte, error) {
			mu.Lock()
			fetched = append(fetched, keyName)
			mu.Unlock()
			return []byte("tok-" + keyName), nil
		},
		ClientFactory: func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
			if c.ID == "dead-remote" {
				return &fakeProviderClient{
					preflightFn: func(_ context.Context, _ string) error { return syscall.ECONNREFUSED },
					generateFn:  func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) { return nil, nil },
				}, nil
			}
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(fetched) != 1 || fetched[0] != "LIVE_KEY" {
		t.Fatalf("expected Locksmith prefetch strictly for reachable candidate [LIVE_KEY], got %v", fetched)
	}
}

func TestRun_StopsDispatchingOnContextCancel(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := newJSONSuite(repo, 1, []suite.Candidate{
		{ID: "gpu-seq", Provider: "ollama", Model: "m1"},
	}, 8)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	rep, err := Run(ctx, s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					if calls.Add(1) == 1 {
						cancel()
					}
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run returned unexpected error: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected scheduler to stop dispatching after context cancel, got %d calls", calls.Load())
	}
	if rep.Run.Status != "cancelled" || rep.Run.TotalTrials != 1 {
		t.Fatalf("expected cancelled run with 1 completed trial, got %+v", rep.Run)
	}
}
