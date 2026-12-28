package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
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

func TestOllamaClient_ThroughputPayloadFields(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":           map[string]string{"content": `{"ok":true}`},
			"prompt_eval_count": 5,
			"eval_count":        3,
		})
	}))
	defer srv.Close()

	client, err := NewOllamaClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	thinkFalse := false
	temp := 0.0
	if _, err := client.Generate(context.Background(), GenerateRequest{
		Model:       "gemma4:e4b",
		UserPrompt:  "hi",
		Temperature: &temp,
		MaxTokens:   512,
		Think:       &thinkFalse,
		Format:      "json",
		KeepAlive:   "5m",
	}); err != nil {
		t.Fatal(err)
	}
	if captured["format"] != "json" || captured["think"] != false || captured["keep_alive"] != "5m" {
		t.Fatalf("unexpected ollama payload fields: %+v", captured)
	}
	opts, ok := captured["options"].(map[string]any)
	if !ok || opts["num_predict"] != float64(512) || opts["temperature"] != float64(0) {
		t.Fatalf("unexpected ollama options: %+v", captured["options"])
	}

	captured = nil
	if _, err := client.Generate(context.Background(), GenerateRequest{
		Model:      "gemma4:e4b",
		UserPrompt: "hi",
		Format:     "none",
	}); err != nil {
		t.Fatal(err)
	}
	for _, omitted := range []string{"format", "think", "keep_alive", "options"} {
		if _, exists := captured[omitted]; exists {
			t.Fatalf("expected %q to be omitted when unset, got %+v", omitted, captured)
		}
	}
}

func TestOpenAICompatClient_ThroughputPayloadFields(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": `{"ok":true}`}}},
			"usage":   map[string]int{"prompt_tokens": 5, "completion_tokens": 3},
		})
	}))
	defer srv.Close()

	client, err := NewMLXClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}

	thinkFalse := false
	if _, err := client.Generate(context.Background(), GenerateRequest{
		Model:      "mlx-qwen",
		UserPrompt: "hi",
		MaxTokens:  256,
		Think:      &thinkFalse,
		Format:     "json",
		KeepAlive:  "5m",
	}); err != nil {
		t.Fatal(err)
	}
	rf, ok := captured["response_format"].(map[string]any)
	if !ok || rf["type"] != "json_object" {
		t.Fatalf("expected response_format=json_object, got %+v", captured["response_format"])
	}
	if captured["max_tokens"] != float64(256) {
		t.Fatalf("expected max_tokens=256, got %+v", captured["max_tokens"])
	}
	if _, hasThink := captured["think"]; hasThink {
		t.Fatalf("openai-compat must not send think field: %+v", captured)
	}
	if _, hasKA := captured["keep_alive"]; hasKA {
		t.Fatalf("openai-compat must not send keep_alive field: %+v", captured)
	}

	captured = nil
	if _, err := client.Generate(context.Background(), GenerateRequest{
		Model:      "mlx-qwen",
		UserPrompt: "hi",
		Format:     "none",
	}); err != nil {
		t.Fatal(err)
	}
	if _, exists := captured["response_format"]; exists {
		t.Fatalf("expected response_format omitted for format=none: %+v", captured)
	}
}

func TestOllamaClient_Preflight(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		model   string
		wantErr bool
		wantIs  error
	}{
		{
			name: "exact_model_match",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/tags" || r.Method != http.MethodGet {
					t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "gemma4:e4b"}}})
			},
			model: "gemma4:e4b",
		},
		{
			name: "implicit_latest_tag_match",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "gemma3:latest"}}})
			},
			model: "gemma3",
		},
		{
			name: "no_models_key_treated_as_reachable",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
			},
			model: "gemma3",
		},
		{
			name: "empty_models_array_rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"models": []any{}})
			},
			model:   "gemma3",
			wantErr: true,
		},
		{
			name: "missing_model_rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"models": []map[string]string{{"name": "other:7b"}}})
			},
			model:   "gemma4:e4b",
			wantErr: true,
		},
		{
			name: "non_json_200_rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("<html>not ollama</html>"))
			},
			model:   "gemma4:e4b",
			wantErr: true,
		},
		{
			name: "redirect_ssrf_refused",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			},
			model:   "gemma4:e4b",
			wantErr: true,
			wantIs:  ErrSSRFBlocked,
		},
		{
			name: "http_500_rejected",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "internal secret details", http.StatusInternalServerError)
			},
			model:   "gemma4:e4b",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c, err := NewOllamaClient(srv.URL, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			err = c.Preflight(context.Background(), tc.model)
			if tc.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("expected errors.Is(%v), got %v", tc.wantIs, err)
			}
		})
	}

	// Closed local port must fail with a transport error.
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := srv.URL
	srv.Close()
	c, err := NewOllamaClient(closedURL, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	err = c.Preflight(context.Background(), "m")
	if err == nil || !IsTransportError(err) {
		t.Fatalf("expected transport error on closed port, got %v", err)
	}
}

func TestOpenAICompatClient_PreflightAndEndpointNormalization(t *testing.T) {
	if got := openaiModelsEndpoint("http://127.0.0.1:8080"); got != "http://127.0.0.1:8080/v1/models" {
		t.Fatalf("got %q", got)
	}
	if got := openaiModelsEndpoint("http://127.0.0.1:8080/v1"); got != "http://127.0.0.1:8080/v1/models" {
		t.Fatalf("got %q", got)
	}
	if got := openaiModelsEndpoint("http://127.0.0.1:8080/v1/chat/completions"); got != "http://127.0.0.1:8080/v1/models" {
		t.Fatalf("got %q", got)
	}

	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/models" {
				t.Errorf("unexpected path %q", r.URL.Path)
			}
			if r.Header.Get("Authorization") != "" {
				t.Errorf("preflight must not transmit Authorization header")
			}
			w.WriteHeader(status)
		}))
		c, err := NewOpenAICompatClient(srv.URL+"/v1/chat/completions", 5*time.Second)
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		if err := c.Preflight(context.Background(), "m"); err != nil {
			srv.Close()
			t.Fatalf("status %d should be treated as reachable, got %v", status, err)
		}
		srv.Close()
	}

	// Redirect must fail closed with ErrSSRFBlocked.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()
	rc, err := NewMLXClient(redir.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := rc.Preflight(context.Background(), "m"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on redirect, got %v", err)
	}

	// HTTP 502 fails preflight.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer bad.Close()
	bc, err := NewMLXClient(bad.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := bc.Preflight(context.Background(), "m"); err == nil {
		t.Fatal("expected HTTP 502 to fail preflight")
	}

	// Struct literal targeting non-loopback IP on loopback client must still be blocked by dialPinned.
	pinned := &OllamaClient{Endpoint: "http://169.254.169.254", HTTP: NewLoopbackHTTPClient(time.Second)}
	if err := pinned.Preflight(context.Background(), "m"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected dialPinned SSRF block in Preflight, got %v", err)
	}
}

func TestIsTransportError(t *testing.T) {
	positives := []error{
		&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED},
		&net.DNSError{Err: "no such host", Name: "bad.local"},
		syscall.ECONNREFUSED,
		syscall.ECONNRESET,
		io.EOF,
		io.ErrUnexpectedEOF,
		ErrSSRFBlocked,
		tls.RecordHeaderError{Msg: "not tls"},
		x509.UnknownAuthorityError{},
	}
	for _, err := range positives {
		if !IsTransportError(err) {
			t.Fatalf("expected IsTransportError(%T %v) == true", err, err)
		}
	}

	negatives := []error{
		nil,
		context.Canceled,
		errors.New("ollama HTTP 400: connection refused"),
		errors.New("openai-compat HTTP 500: dial tcp timeout"),
		errors.New("decode ollama response: unexpected EOF text"),
	}
	for _, err := range negatives {
		if IsTransportError(err) {
			t.Fatalf("expected IsTransportError(%v) == false", err)
		}
	}
}

func TestOllamaClient_KeepAliveNumericEncoding(t *testing.T) {
	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = nil
		_ = json.NewDecoder(r.Body).Decode(&captured)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]string{"content": `{"ok":true}`},
		})
	}))
	defer srv.Close()

	c, err := NewOllamaClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		in   string
		want any
	}{
		{in: "0", want: float64(0)},
		{in: "-1", want: float64(-1)},
		{in: "5m", want: "5m"},
	}
	for _, tc := range cases {
		if _, err := c.Generate(context.Background(), GenerateRequest{
			Model: "m", UserPrompt: "u", KeepAlive: tc.in,
		}); err != nil {
			t.Fatal(err)
		}
		if captured["keep_alive"] != tc.want {
			t.Fatalf("keep_alive=%q encoded as %T(%v), want %T(%v)", tc.in, captured["keep_alive"], captured["keep_alive"], tc.want, tc.want)
		}
	}
}

func TestPreflight_ChecksStatusBeforeReadingBody(t *testing.T) {
	// Serve HTTP 302 and HTTP 500 with Content-Length > 0 and hold the body open via channel;
	// Preflight must return immediately after inspecting StatusCode without stalling on the body.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1048576")
		if r.URL.Path == "/api/tags" {
			w.Header().Set("Location", "http://169.254.169.254/")
			w.WriteHeader(http.StatusFound)
		} else {
			w.WriteHeader(http.StatusBadGateway)
		}
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-release
	}))
	defer srv.Close()
	defer close(release)

	oc, err := NewOllamaClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := oc.Preflight(context.Background(), "m"); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on 302, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("ollama Preflight waited on response body instead of returning on 302 (%v)", elapsed)
	}

	mc, err := NewMLXClient(srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if err := mc.Preflight(context.Background(), "m"); err == nil {
		t.Fatal("expected HTTP 502 error")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("openai-compat Preflight waited on response body instead of returning on 502 (%v)", elapsed)
	}
}
