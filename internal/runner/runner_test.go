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

	"github.com/bonjoski/ardent/internal/provider"
	"github.com/bonjoski/ardent/internal/sandbox"
	"github.com/bonjoski/ardent/internal/store"
	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/kit/resilience"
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

					// Real-OS hold window required: keeps flock SlotPool and local GPU barrier occupied
					// long enough for concurrent scheduling overlap or worker-limit violations to surface.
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
		mu        sync.Mutex
		activeA   int
		activeB   int
		maxA      int
		maxTotal  int
		bothLive  bool
		aInFlight = make(chan struct{})
		bInFlight = make(chan struct{})
		aOnce     sync.Once
		bOnce     sync.Once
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

					if c.ID == "remote-a" {
						aOnce.Do(func() { close(aInFlight) })
						select {
						case <-bInFlight:
						case <-time.After(2 * time.Second):
						}
					} else {
						bOnce.Do(func() { close(bInFlight) })
						select {
						case <-aInFlight:
						case <-time.After(2 * time.Second):
						}
					}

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
					generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
						return nil, nil
					},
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

func installGitShim(t *testing.T) string {
	t.Helper()
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("LookPath(git): %v", err)
	}
	shimDir := t.TempDir()
	logPath := filepath.Join(shimDir, "git.log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"" + logPath + "\"\nexec \"" + realGit + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shimDir, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}

func countGitSubcmd(t *testing.T, logPath, subcmd string) int {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0
		}
		t.Fatal(err)
	}
	count := 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.Contains(line, " "+subcmd+" ") || strings.HasPrefix(line, subcmd+" ") {
			count++
		}
	}
	return count
}

func TestRun_ZeroCheckoutFastPathAndSingleSnapshotCounts(t *testing.T) {
	// Case 1: json-schema-only suite with shared context_files => 1 rev-parse, 0 archive, 1 show.
	repo := createSampleGitRepo(t)
	gitLogJSON := installGitShim(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sJSON := &suite.Suite{
		Version:    1,
		Name:       "zero-checkout",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    2,
		Attempts:   2,
		Candidates: []suite.Candidate{
			{ID: "c1", Provider: "ollama", Model: "m1"},
			{ID: "c2", Provider: "ollama", Model: "m2"},
		},
		Tasks: []suite.Task{
			{ID: "t1", Prompt: "check", ContextFiles: []string{"calc.go"}, Grader: suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}}},
			{ID: "t2", Prompt: "check", ContextFiles: []string{"./calc.go"}, Grader: suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}}},
		},
	}
	if err := sJSON.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	var sawContext atomic.Int32
	rep, err := Run(context.Background(), sJSON, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, req provider.GenerateRequest) (*provider.GenerateResponse, error) {
					if strings.Contains(req.UserPrompt, "func Add(a, b int)") {
						sawContext.Add(1)
					}
					return &provider.GenerateResponse{Content: `{"ok":true}`, OutputTokens: 10}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("json-schema Run failed: %v", err)
	}
	if rep.Run.PassedTrials != 8 || sawContext.Load() != 8 {
		t.Fatalf("expected 8/8 passing trials with context injected, passed=%d sawContext=%d", rep.Run.PassedTrials, sawContext.Load())
	}
	if got := countGitSubcmd(t, gitLogJSON, "rev-parse"); got != 1 {
		t.Fatalf("json-schema rev-parse calls = %d, want 1", got)
	}
	if got := countGitSubcmd(t, gitLogJSON, "archive"); got != 0 {
		t.Fatalf("json-schema archive calls = %d, want 0 (zero-checkout violated)", got)
	}
	if got := countGitSubcmd(t, gitLogJSON, "show"); got != 1 {
		t.Fatalf("json-schema show calls = %d, want 1 (shared context cache missed)", got)
	}

	// Case 2: command suite across 8 trials => 1 rev-parse, 1 archive (single base snapshot!).
	gitLogCmd := installGitShim(t)
	sCmd := &suite.Suite{
		Version:    1,
		Name:       "single-snapshot",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    2,
		Attempts:   2,
		Candidates: []suite.Candidate{
			{ID: "c1", Provider: "ollama", Model: "m1"},
			{ID: "c2", Provider: "ollama", Model: "m2"},
		},
		Tasks: []suite.Task{
			{
				ID:           "t1",
				Prompt:       "fix",
				ContextFiles: []string{"calc.go"},
				Grader:       suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"true"}, MaxDiffLines: 20},
			},
			{
				ID:           "t2",
				Prompt:       "fix",
				ContextFiles: []string{"calc.go"},
				Grader:       suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"true"}, MaxDiffLines: 20},
			},
		},
	}
	if err := sCmd.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	fixDiff := "```diff\ndiff --git a/calc.go b/calc.go\n--- a/calc.go\n+++ b/calc.go\n@@ -1,3 +1,3 @@\n package sample\n \n-func Add(a, b int) int { return a - b }\n+func Add(a, b int) int { return a + b }\n```"
	repCmd, err := Run(context.Background(), sCmd, Options{
		Store:      st,
		TraceDir:   filepath.Join(tmp, "traces"),
		SlotDir:    filepath.Join(tmp, "slots"),
		GraderExec: sandbox.LocalExecutor{},
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					return &provider.GenerateResponse{Content: fixDiff, OutputTokens: 12}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("command Run failed: %v", err)
	}
	if repCmd.Run.PassedTrials != 8 {
		t.Fatalf("expected 8/8 passing command trials, got %+v", repCmd.Run)
	}
	if got := countGitSubcmd(t, gitLogCmd, "rev-parse"); got != 1 {
		t.Fatalf("command rev-parse calls = %d, want 1", got)
	}
	if got := countGitSubcmd(t, gitLogCmd, "archive"); got != 1 {
		t.Fatalf("command archive calls = %d, want 1 (single snapshot violated)", got)
	}
}

func TestRun_SlotPoolNotHeldDuringInference(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	slotDir := filepath.Join(tmp, "slots")
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Externally hold both slots while two concurrent remote candidates execute Generate().
	// Both must hit the rendezvous barrier BEFORE we release the slots for command grading.
	pool, err := sandbox.NewSlotPool(slotDir, 2)
	if err != nil {
		t.Fatal(err)
	}
	releaseExt1, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	releaseExt2, err := pool.Acquire(context.Background())
	if err != nil {
		releaseExt1()
		t.Fatal(err)
	}
	releaseAll := func() {
		releaseExt1()
		releaseExt2()
	}

	s := &suite.Suite{
		Version:    1,
		Name:       "slot-scoping",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 5,
		Workers:    2,
		Attempts:   1,
		Candidates: []suite.Candidate{
			{ID: "remote-a", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "m1"},
			{ID: "remote-b", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "m2"},
		},
		Tasks: []suite.Task{
			{ID: "t1", Prompt: "fix", Grader: suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"true"}, MaxDiffLines: 20}},
		},
	}
	if err := s.NormalizeAndValidate(); err != nil {
		releaseAll()
		t.Fatal(err)
	}

	var arrived atomic.Int32
	bothInGenerate := make(chan struct{})
	fixDiff := "```diff\ndiff --git a/calc.go b/calc.go\n--- a/calc.go\n+++ b/calc.go\n@@ -1,3 +1,3 @@\n package sample\n \n-func Add(a, b int) int { return a - b }\n+func Add(a, b int) int { return a + b }\n```"

	go func() {
		select {
		case <-bothInGenerate:
			releaseAll()
		case <-time.After(3 * time.Second):
			releaseAll()
		}
	}()

	rep, err := Run(context.Background(), s, Options{
		Store:      st,
		TraceDir:   filepath.Join(tmp, "traces"),
		SlotDir:    slotDir,
		GraderExec: sandbox.LocalExecutor{},
		Workers:    2,
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					if arrived.Add(1) == 2 {
						close(bothInGenerate)
					}
					select {
					case <-bothInGenerate:
					case <-time.After(2 * time.Second):
						return nil, errors.New("timed out waiting for concurrent Generate (SlotPool blocked inference)")
					}
					return &provider.GenerateResponse{Content: fixDiff, OutputTokens: 5}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if rep.Run.PassedTrials != 2 {
		t.Fatalf("unexpected passed trials: %+v (trials=%+v)", rep.Run, rep.Trials)
	}
}

func TestRun_SharedGraderGoCacheNeverMountedIntoAgentAndPhaseTelemetry(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	shimDir := t.TempDir()
	agentCacheLog := filepath.Join(tmp, "agent-gocache.txt")
	graderCacheLog := filepath.Join(tmp, "grader-gocache.txt")
	sentinelDir := filepath.Join(tmp, "caller-sentinel-gocache")
	if err := os.MkdirAll(sentinelDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agentScript := "#!/bin/sh\nprintf '%s' \"$GOCACHE\" > \"" + agentCacheLog + "\"\nsleep 0.04\nexit 0\n"
	if err := os.WriteFile(filepath.Join(shimDir, "agy"), []byte(agentScript), 0o755); err != nil {
		t.Fatal(err)
	}
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	goScript := "#!/bin/sh\nprintf '%s\\n' \"$GOCACHE\" >> \"" + graderCacheLog + "\"\nsleep 0.04\nexec \"" + realGo + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shimDir, "go"), []byte(goScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// Regression: macOS TMPDIR=/tmp symlink must not break EnsureSafeDir on generated GOCACHE dirs.
	t.Setenv("TMPDIR", "/tmp")

	goScript = "#!/bin/sh\nprintf '%s\\n' \"$PWD|$GOCACHE\" >> \"" + graderCacheLog + "\"\nsleep 0.04\nexec \"" + realGo + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shimDir, "go"), []byte(goScript), 0o755); err != nil {
		t.Fatal(err)
	}

	s := &suite.Suite{
		Version:    1,
		Name:       "gocache-isolation",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    2,
		Attempts:   1,
		Candidates: []suite.Candidate{
			{ID: "llm", Provider: "ollama", Model: "m1"},
			{ID: "llm-b", Provider: "ollama", Model: "m2"},
			{ID: "agent-cand", Provider: "agent", AgentCmd: []string{"agy"}},
		},
		Tasks: []suite.Task{
			{ID: "t1", Prompt: "fix", Grader: suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"go", "test", "./..."}, MaxDiffLines: 20}},
			{ID: "t2", Prompt: "fix", Grader: suite.GraderConfig{Type: "command", AllowlistedCmd: []string{"go", "test", "./..."}, MaxDiffLines: 20}},
		},
	}
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	fixDiff := "```diff\ndiff --git a/calc.go b/calc.go\n--- a/calc.go\n+++ b/calc.go\n@@ -1,3 +1,3 @@\n package sample\n \n-func Add(a, b int) int { return a - b }\n+func Add(a, b int) int { return a + b }\n```"

	rep, err := Run(context.Background(), s, Options{
		Store:      st,
		TraceDir:   filepath.Join(tmp, "traces"),
		SlotDir:    filepath.Join(tmp, "slots"),
		GraderExec: &sandbox.LocalExecutor{},
		AgentExec:  &sandbox.LocalExecutor{GoCacheDir: sentinelDir},
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					// Real wall-clock delay required: Run measures InferenceDuration via time.Since
					// alongside real subprocess grading and asserts >= 30ms.
					time.Sleep(45 * time.Millisecond)
					return &provider.GenerateResponse{Content: fixDiff, OutputTokens: 20}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	graderLinesRaw, err := os.ReadFile(graderCacheLog)
	if err != nil {
		t.Fatalf("read grader gocache log: %v", err)
	}
	graderLines := strings.Split(strings.TrimSpace(string(graderLinesRaw)), "\n")
	if len(graderLines) < 4 {
		t.Fatalf("expected >=4 grader go invocations (2 tasks x 2 llm candidates), got %v", graderLines)
	}
	distinctCaches := make(map[string]int)
	for _, line := range graderLines {
		_, cachePath, ok := strings.Cut(line, "|")
		if !ok || cachePath == "" {
			t.Fatalf("malformed grader log line %q", line)
		}
		distinctCaches[cachePath]++
	}
	if len(distinctCaches) != 2 {
		t.Fatalf("expected exactly 2 per-candidate grader GOCACHE dirs (no cross-candidate sharing), got %v", distinctCaches)
	}
	for cachePath, count := range distinctCaches {
		if count < 2 {
			t.Fatalf("expected each candidate's tasks to share its GOCACHE (%q used %d times)", cachePath, count)
		}
		if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
			t.Fatalf("expected run-scoped grader GOCACHE %q to be cleaned up on exit", cachePath)
		}
	}

	agentCacheRaw, err := os.ReadFile(agentCacheLog)
	if err != nil {
		t.Fatalf("read agent gocache log: %v", err)
	}
	agentCache := strings.TrimSpace(string(agentCacheRaw))
	if agentCache == "" || distinctCaches[agentCache] > 0 || agentCache == sentinelDir {
		t.Fatalf("security failure: agent received unsafe/shared GOCACHE=%q (caches=%v sentinel=%q)", agentCache, distinctCaches, sentinelDir)
	}

	// Verify phase telemetry recorded accurately on llm trials.
	for _, tr := range rep.Trials {
		if tr.CandidateID == "llm" {
			if tr.InferenceDuration < 30*time.Millisecond {
				t.Fatalf("expected llm InferenceDuration >= 30ms, got %v", tr.InferenceDuration)
			}
			if tr.GradeDuration < 30*time.Millisecond {
				t.Fatalf("expected llm GradeDuration >= 30ms, got %v", tr.GradeDuration)
			}
		}
	}
}

func TestRun_ZeroCheckoutSymlinkContextFileFailsClosed(t *testing.T) {
	repo := createSampleGitRepo(t)
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "evil_link")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "-C", repo, "add", "evil_link")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	cmd = exec.Command("git", "-C", repo, "commit", "--no-gpg-sign", "-m", "add symlink")
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v (%s)", err, out)
	}

	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	s := &suite.Suite{
		Version:    1,
		Name:       "symlink-ctx",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    1,
		Attempts:   1,
		Candidates: []suite.Candidate{{ID: "c1", Provider: "ollama", Model: "m1"}},
		Tasks: []suite.Task{{
			ID:           "t1",
			Prompt:       "read file",
			ContextFiles: []string{"evil_link"},
			Grader:       suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}},
		}},
	}
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	var genCalls atomic.Int32
	rep, err := Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					genCalls.Add(1)
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run returned unexpected error: %v", err)
	}
	if genCalls.Load() != 0 {
		t.Fatalf("Generate must not be called for symlink context file, got %d calls", genCalls.Load())
	}
	if len(rep.Trials) != 1 || rep.Trials[0].Passed || !strings.Contains(rep.Trials[0].FailureReason, "build prompt context") {
		t.Fatalf("expected fail-closed prompt context rejection, got %+v", rep.Trials)
	}
}

func TestRun_TrialCacheHitMissEligibilityAndInvalidation(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	tempZero := 0.0
	tempWarm := 0.2
	thinkFalse := false
	s := &suite.Suite{
		Version:    1,
		Name:       "cache-suite",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    2,
		Attempts:   1,
		Candidates: []suite.Candidate{
			{ID: "det", Provider: "ollama", Model: "m1", Temperature: &tempZero, MaxTokens: 256, Think: &thinkFalse, Format: "json"},
			{ID: "warm", Provider: "ollama", Model: "m1", Temperature: &tempWarm},
			{ID: "unset", Provider: "ollama", Model: "m1"},
		},
		Tasks: []suite.Task{
			{
				ID:           "t1",
				Prompt:       "emit ok json",
				ContextFiles: []string{"calc.go"},
				Grader:       suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}},
			},
		},
	}
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var callsByCand sync.Map
	factory := func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
		return &fakeProviderClient{
			generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
				ptr, _ := callsByCand.LoadOrStore(c.ID, new(atomic.Int32))
				ptr.(*atomic.Int32).Add(1)
				return &provider.GenerateResponse{Content: `{"ok":true}`, PromptTokens: 15, OutputTokens: 30}, nil
			},
		}, nil
	}

	// Run 1: populates trial_cache ONLY for temperature == 0 ("det").
	rep1, err := Run(context.Background(), s, Options{
		Store:         st,
		TraceDir:      filepath.Join(tmp, "traces"),
		SlotDir:       filepath.Join(tmp, "slots"),
		Cache:         true,
		ClientFactory: factory,
	})
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if rep1.Run.PassedTrials != 3 {
		t.Fatalf("Run 1 passed = %d, want 3", rep1.Run.PassedTrials)
	}
	stats1, err := st.TrialCacheStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats1.Entries != 1 {
		t.Fatalf("expected exactly 1 cached entry (temperature==0 only), got %d", stats1.Entries)
	}

	// Run 2: "det" hits cache (0 new Generate calls, Cached=true, InferenceDuration=0); "warm" and "unset" bypass cache.
	rep2, err := Run(context.Background(), s, Options{
		Store:         st,
		TraceDir:      filepath.Join(tmp, "traces"),
		SlotDir:       filepath.Join(tmp, "slots"),
		Cache:         true,
		ClientFactory: factory,
	})
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}
	getCalls := func(id string) int32 {
		v, ok := callsByCand.Load(id)
		if !ok {
			return 0
		}
		return v.(*atomic.Int32).Load()
	}
	if getCalls("det") != 1 || getCalls("warm") != 2 || getCalls("unset") != 2 {
		t.Fatalf("unexpected Generate call counts: det=%d warm=%d unset=%d", getCalls("det"), getCalls("warm"), getCalls("unset"))
	}
	for _, tr := range rep2.Trials {
		if tr.CandidateID == "det" {
			if !tr.Cached || tr.InferenceDuration != 0 || !tr.Passed || tr.OutputTokens != 30 || tr.PromptTokens != 15 {
				t.Fatalf("unexpected cached trial result for det: %+v", tr)
			}
		} else if tr.Cached {
			t.Fatalf("non-deterministic candidate %s must not hit cache", tr.CandidateID)
		}
	}

	// Run 3: advancing commitSHA invalidates cache cleanly (new Generate call).
	if err := os.WriteFile(filepath.Join(repo, "calc.go"), []byte("package sample\n\nfunc Add(a, b int) int { return a + b }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commitCmd := exec.Command("git", "-C", repo, "commit", "--no-gpg-sign", "-a", "-m", "fix calc")
	commitCmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
	)
	if out, err := commitCmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v (%s)", err, out)
	}
	rep3, err := Run(context.Background(), s, Options{
		Store:         st,
		TraceDir:      filepath.Join(tmp, "traces"),
		SlotDir:       filepath.Join(tmp, "slots"),
		Cache:         true,
		ClientFactory: factory,
	})
	if err != nil {
		t.Fatalf("Run 3 failed: %v", err)
	}
	if getCalls("det") != 2 {
		t.Fatalf("commit change must invalidate cache for det, got %d calls", getCalls("det"))
	}
	for _, tr := range rep3.Trials {
		if tr.CandidateID == "det" && tr.Cached {
			t.Fatalf("expected cache miss on new commitSHA, got Cached=true")
		}
	}

	// Distinct endpoints with the same generic model name must produce distinct cache keys.
	k1, err := ComputeTrialCacheKey(strings.Repeat("a", 40), suite.Candidate{
		Provider: "mlx", Endpoint: "http://127.0.0.1:8080", Model: "default", Temperature: &tempZero,
	}, s.Tasks[0], "prompt", map[string]cachedContextFile{"calc.go": {data: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	k2, err := ComputeTrialCacheKey(strings.Repeat("a", 40), suite.Candidate{
		Provider: "mlx", Endpoint: "http://127.0.0.1:8081", Model: "default", Temperature: &tempZero,
	}, s.Tasks[0], "prompt", map[string]cachedContextFile{"calc.go": {data: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	if k1 == k2 {
		t.Fatalf("expected distinct cache keys for distinct endpoints, got identical %s", k1)
	}
}

func TestRun_TrialCacheNeverCachesTransientFailures(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	tempZero := 0.0
	s := newJSONSuite(repo, 1, []suite.Candidate{
		{ID: "det", Provider: "ollama", Model: "m1", Temperature: &tempZero},
	}, 1)
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	rep, err := Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		Cache:    true,
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					if calls.Add(1) == 1 {
						return nil, errors.New("http 503 temporary outage")
					}
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if rep.Trials[0].Passed {
		t.Fatal("expected trial 1 to fail")
	}
	stats, err := st.TrialCacheStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Entries != 0 {
		t.Fatalf("transient Generate failure must NOT be cached, got %d cache entries", stats.Entries)
	}

	rep2, err := Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		Cache:    true,
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					calls.Add(1)
					return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}
	if !rep2.Trials[0].Passed || calls.Load() != 2 {
		t.Fatalf("expected Run 2 to recover cleanly after uncached transient error, passed=%v calls=%d", rep2.Trials[0].Passed, calls.Load())
	}
}

func TestRun_FailFastAttemptsStopsRemainingAttemptsPerPair(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Exercise both local-GPU barrier wave (ollama) and non-local group (openai-compat) with workers > 1 and attempts = 4.
	s := &suite.Suite{
		Version:    1,
		Name:       "fail-fast-attempts",
		Repo:       repo,
		BaseRef:    "HEAD",
		Sandbox:    "airlock",
		TimeoutSec: 30,
		Workers:    3,
		Attempts:   4,
		Candidates: []suite.Candidate{
			{ID: "gpu", Provider: "ollama", Model: "m1", Workers: 2},
			{ID: "remote", Provider: "openai-compat", Endpoint: "http://127.0.0.1:8080", Model: "m2", Workers: 3},
		},
		Tasks: []suite.Task{
			{ID: "fail-first", Prompt: "task-fail-1", Grader: suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}}},
			{ID: "fail-second", Prompt: "task-fail-2", Grader: suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}}},
			{ID: "pass-all", Prompt: "task-pass-all", Grader: suite.GraderConfig{Type: "json-schema", RequiredJSONKeys: []string{"ok"}}},
		},
	}
	if err := s.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	counts := make(map[string]int)
	rep, err := Run(context.Background(), s, Options{
		Store:            st,
		TraceDir:         filepath.Join(tmp, "traces"),
		SlotDir:          filepath.Join(tmp, "slots"),
		FailFastAttempts: true,
		ClientFactory: func(c suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, req provider.GenerateRequest) (*provider.GenerateResponse, error) {
					mu.Lock()
					counts[c.ID+":"+req.UserPrompt]++
					n := counts[c.ID+":"+req.UserPrompt]
					mu.Unlock()
					switch req.UserPrompt {
					case "task-fail-1":
						return &provider.GenerateResponse{Content: `{}`}, nil // fails attempt 1
					case "task-fail-2":
						if n == 2 {
							return &provider.GenerateResponse{Content: `{}`}, nil // fails attempt 2
						}
						return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
					default:
						return &provider.GenerateResponse{Content: `{"ok":true}`}, nil // passes all 4
					}
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	for _, cid := range []string{"gpu", "remote"} {
		if got := counts[cid+":task-fail-1"]; got != 1 {
			t.Fatalf("%s/fail-first attempts executed = %d, want 1", cid, got)
		}
		if got := counts[cid+":task-fail-2"]; got != 2 {
			t.Fatalf("%s/fail-second attempts executed = %d, want 2", cid, got)
		}
		if got := counts[cid+":task-pass-all"]; got != 4 {
			t.Fatalf("%s/pass-all attempts executed = %d, want 4", cid, got)
		}
	}
	// Total executed trials = 2 candidates * (1 + 2 + 4) = 14 (not 24).
	if rep.Run.TotalTrials != 14 || rep.Run.PassedTrials != 10 {
		t.Fatalf("unexpected run totals: %+v", rep.Run)
	}
}

func TestRunner_CircuitOpenDoesNotResetTransportBreaker(t *testing.T) {
	repo := createSampleGitRepo(t)
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "ardent", "evals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	s := newJSONSuite(repo, 1, []suite.Candidate{
		{ID: "cand", Provider: "ollama", Model: "m1"},
	}, 6)
	if normErr := s.NormalizeAndValidate(); normErr != nil {
		t.Fatal(normErr)
	}

	var calls atomic.Int32
	rep, err := Run(context.Background(), s, Options{
		Store:    st,
		TraceDir: filepath.Join(tmp, "traces"),
		SlotDir:  filepath.Join(tmp, "slots"),
		ClientFactory: func(_ suite.Candidate, _ time.Duration) (provider.Client, error) {
			return &fakeProviderClient{
				generateFn: func(_ context.Context, _ provider.GenerateRequest) (*provider.GenerateResponse, error) {
					n := calls.Add(1)
					switch n {
					case 1, 2:
						return nil, syscall.ECONNREFUSED
					case 3:
						// Provider resilience.Breaker open must NOT reset transport breaker's consecutive count.
						return nil, resilience.ErrCircuitOpen
					case 4:
						return nil, syscall.ECONNREFUSED
					default:
						return &provider.GenerateResponse{Content: `{"ok":true}`}, nil
					}
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if calls.Load() != 4 {
		t.Fatalf("expected transport breaker to trip on 4th call (3rd transport error), got %d calls", calls.Load())
	}
	openTrials := 0
	for _, tr := range rep.Trials {
		if strings.Contains(tr.FailureReason, "circuit breaker open") {
			openTrials++
		}
	}
	if openTrials != 2 {
		t.Fatalf("expected 2 transport-breaker short-circuited trials, got %d", openTrials)
	}
}
