package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestOllamaClient_LoopbackSuccessAndSSRFBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":           map[string]string{"content": "```diff\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-old\n+new\n```"},
			"prompt_eval_count": 42,
			"eval_count":        18,
		})
	}))
	defer srv.Close()

	client, err := NewOllamaClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewOllamaClient loopback: %v", err)
	}
	resp, err := client.Generate(context.Background(), GenerateRequest{
		Model:      "gemma3:12b",
		UserPrompt: "fix bug",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if resp.PromptTokens != 42 || resp.OutputTokens != 18 {
		t.Fatalf("unexpected token counts: %+v", resp)
	}
	diff := ExtractUnifiedDiff(resp.Content)
	if diff == "" {
		t.Fatalf("expected extracted diff from %q", resp.Content)
	}

	// Non-loopback endpoints must fail closed.
	for _, bad := range []string{
		"http://169.254.169.254",
		"http://10.0.0.1:11434",
		"http://example.com:11434",
		"http://[::ffff:169.254.169.254]:80",
	} {
		if _, err := NewOllamaClient(bad, time.Second); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for %q, got %v", bad, err)
		}
	}
}

func TestLoopbackHTTPClient_BlocksRedirectSSRF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	client, err := NewOllamaClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Generate(context.Background(), GenerateRequest{Model: "m", UserPrompt: "u"})
	if err == nil {
		t.Fatal("expected 302 redirect to fail closed without following")
	}
}

func TestLeaseCache_AmortizesAndZeroizes(t *testing.T) {
	var calls atomic.Int32
	lc := NewLeaseCache(func(_ context.Context, keyName string) ([]byte, error) {
		calls.Add(1)
		return []byte("secret-for-" + keyName), nil
	})
	if err := lc.Prefetch(context.Background(), []string{"API_KEY", "API_KEY", "API_KEY"}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 amortized fetch, got %d", calls.Load())
	}
	if got := lc.Get("API_KEY"); got != "secret-for-API_KEY" {
		t.Fatalf("got %q", got)
	}
	lc.Zeroize()
	if got := lc.Get("API_KEY"); got != "" {
		t.Fatalf("expected empty after Zeroize, got %q", got)
	}
}
