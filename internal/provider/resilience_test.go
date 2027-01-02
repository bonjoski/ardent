package provider

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bonjoski/kit/resilience"
	"github.com/bonjoski/kit/safehttp"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type trackingBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestProvider_Retry429And503WithJitteredBackoff_Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		var bodies []*trackingBody
		var seenPayloads []string

		c := &OllamaClient{
			Endpoint: "http://127.0.0.1:11434",
			HTTP: &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					reqBody, err := io.ReadAll(r.Body)
					if err != nil {
						t.Fatalf("read request body: %v", err)
					}
					seenPayloads = append(seenPayloads, string(reqBody))

					n := attempts.Add(1)
					switch n {
					case 1:
						tb := &trackingBody{Reader: bytes.NewBufferString(`{"error":"rate limited"}`)}
						bodies = append(bodies, tb)
						return &http.Response{
							StatusCode: http.StatusTooManyRequests,
							Header:     http.Header{"Retry-After": []string{"1"}},
							Body:       tb,
						}, nil
					case 2:
						tb := &trackingBody{Reader: bytes.NewBufferString(`{"error":"unavailable"}`)}
						bodies = append(bodies, tb)
						return &http.Response{
							StatusCode: http.StatusServiceUnavailable,
							Header:     make(http.Header),
							Body:       tb,
						}, nil
					default:
						tb := &trackingBody{Reader: bytes.NewBufferString(`{"message":{"content":"ok"},"prompt_eval_count":5,"eval_count":2}`)}
						bodies = append(bodies, tb)
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       tb,
						}, nil
					}
				}),
			},
			breaker: newProviderBreaker(),
			retryCfg: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   100 * time.Millisecond,
				MaxDelay:    2 * time.Second,
				Jitter:      resilience.JitterFull,
				RandFloat64: func() float64 { return 0.5 },
			},
		}

		start := time.Now()
		resp, err := c.Generate(context.Background(), GenerateRequest{
			Model:      "gemma3:12b",
			UserPrompt: "hello",
		})
		if err != nil {
			t.Fatalf("expected retry recovery, got %v", err)
		}
		if resp.Content != "ok" || attempts.Load() != 3 {
			t.Fatalf("unexpected response=%+v attempts=%d", resp, attempts.Load())
		}
		// 1s Retry-After (no stacked backoff) + 100ms (attempt 1 full jitter 0.5*200ms) = 1.10s.
		if elapsed := time.Since(start); elapsed < 1100*time.Millisecond || elapsed >= 1200*time.Millisecond {
			t.Fatalf("expected virtual elapsed in [1.10s, 1.20s), got %v", elapsed)
		}
		for i, tb := range bodies {
			if !tb.closed.Load() {
				t.Fatalf("response body %d was not closed", i)
			}
		}
		if len(seenPayloads) != 3 || seenPayloads[0] != seenPayloads[1] || seenPayloads[1] != seenPayloads[2] {
			t.Fatalf("request body was not replayed identically across retries: %v", seenPayloads)
		}
	})
}

func TestProvider_DoesNotRetryNon429ClientErrorsOr502_Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, status := range []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
			http.StatusUnprocessableEntity,
			http.StatusBadGateway,
		} {
			var calls atomic.Int32
			c := &OpenAICompatClient{
				Endpoint: "https://api.example.com",
				HTTP: &http.Client{
					Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						calls.Add(1)
						return &http.Response{
							StatusCode: status,
							Header:     make(http.Header),
							Body:       io.NopCloser(bytes.NewBufferString("err")),
						}, nil
					}),
				},
				breaker: newProviderBreaker(),
				retryCfg: resilience.RetryConfig{
					MaxAttempts: 3,
					BaseDelay:   50 * time.Millisecond,
					MaxDelay:    500 * time.Millisecond,
					RandFloat64: func() float64 { return 0.5 },
				},
			}

			_, err := c.Generate(context.Background(), GenerateRequest{Model: "m", UserPrompt: "u"})
			if err == nil {
				t.Fatalf("expected error for HTTP %d", status)
			}
			if calls.Load() != 1 {
				t.Fatalf("HTTP %d should not retry, got %d calls", status, calls.Load())
			}
			if status < 500 && c.breaker.Counts().ConsecutiveFailures != 0 {
				t.Fatalf("HTTP %d must not trip breaker, got %+v", status, c.breaker.Counts())
			}
		}
	})
}

func TestProvider_RetryAbortsOnContextCancel_Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		c := &OllamaClient{
			Endpoint: "http://127.0.0.1:11434",
			HTTP: &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					calls.Add(1)
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Header:     make(http.Header),
						Body:       io.NopCloser(bytes.NewBufferString("busy")),
					}, nil
				}),
			},
			breaker: newProviderBreaker(),
			retryCfg: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   2 * time.Second,
				MaxDelay:    5 * time.Second,
				RandFloat64: func() float64 { return 0.5 },
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()

		_, err := c.Generate(ctx, GenerateRequest{Model: "m", UserPrompt: "u"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 attempt before cancel, got %d", calls.Load())
		}
		if c.breaker.Counts().ConsecutiveFailures != 0 {
			t.Fatalf("context.Canceled must not trip breaker, got %+v", c.breaker.Counts())
		}
	})
}

func TestProvider_BreakerOpenHalfOpenCloseRecovery_Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var failMode atomic.Bool
		failMode.Store(true)
		var calls atomic.Int32

		c := &OpenAICompatClient{
			Endpoint: "https://api.example.com",
			HTTP: &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					calls.Add(1)
					if failMode.Load() {
						return &http.Response{
							StatusCode: http.StatusServiceUnavailable,
							Header:     make(http.Header),
							Body:       io.NopCloser(bytes.NewBufferString("down")),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(bytes.NewBufferString(`{"choices":[{"message":{"content":"recovered"}}]}`)),
					}, nil
				}),
			},
			breaker: newProviderBreaker(),
			retryCfg: resilience.RetryConfig{
				MaxAttempts: 2,
				BaseDelay:   10 * time.Millisecond,
				MaxDelay:    50 * time.Millisecond,
				RandFloat64: func() float64 { return 0.5 },
			},
		}

		// FailureThreshold is 5; 5 logical Generate calls open the breaker.
		for i := 0; i < 5; i++ {
			if _, err := c.Generate(context.Background(), GenerateRequest{Model: "m", UserPrompt: "u"}); err == nil {
				t.Fatalf("call %d expected 503 failure", i)
			}
		}
		if state := c.breaker.State(); state != resilience.StateOpen {
			t.Fatalf("expected StateOpen, got %s", state)
		}

		beforeShortCircuit := calls.Load()
		_, err := c.Generate(context.Background(), GenerateRequest{Model: "m", UserPrompt: "u"})
		if !errors.Is(err, resilience.ErrCircuitOpen) {
			t.Fatalf("expected ErrCircuitOpen, got %v", err)
		}
		if calls.Load() != beforeShortCircuit {
			t.Fatalf("open breaker must short-circuit without calling transport")
		}

		// Advance virtual time past ResetTimeout (30s) -> HalfOpen -> Closed on success.
		time.Sleep(31 * time.Second)
		if state := c.breaker.State(); state != resilience.StateHalfOpen {
			t.Fatalf("expected StateHalfOpen after ResetTimeout, got %s", state)
		}

		failMode.Store(false)
		resp, err := c.Generate(context.Background(), GenerateRequest{Model: "m", UserPrompt: "u"})
		if err != nil {
			t.Fatalf("half-open probe failed: %v", err)
		}
		if resp.Content != "recovered" {
			t.Fatalf("unexpected probe response: %+v", resp)
		}
		if state := c.breaker.State(); state != resilience.StateClosed {
			t.Fatalf("expected StateClosed after successful probe, got %s", state)
		}
	})
}

func TestParseRetryAfter_OverflowAndBounds(t *testing.T) {
	maxDelay := 2 * time.Second
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"", 0},
		{"-5", 0},
		{"0", 0},
		{"1", time.Second},
		{"9223372037", maxDelay},
		{"18446744074", maxDelay},
		{"99999999999999999999999", maxDelay},
	} {
		if got := parseRetryAfter(tc.raw, maxDelay); got != tc.want {
			t.Fatalf("parseRetryAfter(%q, %v) = %v, want %v", tc.raw, maxDelay, got, tc.want)
		}
	}
}

type failAfterLimitReader struct {
	limit     int64
	readBytes atomic.Int64
	closed    atomic.Bool
}

func (r *failAfterLimitReader) Read(p []byte) (int, error) {
	cur := r.readBytes.Load()
	if cur > r.limit+1024 {
		return 0, errors.New("unexpected extra drain after limit exceeded")
	}
	n := len(p)
	if n > 4096 {
		n = 4096
	}
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	r.readBytes.Add(int64(n))
	return n, nil
}

func (r *failAfterLimitReader) Close() error {
	r.closed.Store(true)
	return nil
}

func TestProvider_OversizedBodyDoesNotDoubleDrain(t *testing.T) {
	body := &failAfterLimitReader{limit: MaxResponseBytes}
	c := &OllamaClient{
		Endpoint: "http://127.0.0.1:11434",
		HTTP: &http.Client{
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		},
		breaker:  newProviderBreaker(),
		retryCfg: defaultRetryConfig(),
	}

	_, err := c.Generate(context.Background(), GenerateRequest{Model: "m", UserPrompt: "u"})
	if err == nil {
		t.Fatal("expected oversized response error")
	}
	if !body.closed.Load() {
		t.Fatal("expected oversized response body to be closed")
	}
	if got := body.readBytes.Load(); got > MaxResponseBytes+4096 {
		t.Fatalf("unexpected extra drain bytes=%d beyond cap=%d", got, MaxResponseBytes)
	}
}

func TestProvider_RetryAfterAbortsOnContextCancel_Synctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		c := &OllamaClient{
			Endpoint: "http://127.0.0.1:11434",
			HTTP: &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					calls.Add(1)
					return &http.Response{
						StatusCode: http.StatusTooManyRequests,
						Header:     http.Header{"Retry-After": []string{"10"}},
						Body:       io.NopCloser(bytes.NewBufferString("rate limited")),
					}, nil
				}),
			},
			breaker: newProviderBreaker(),
			retryCfg: resilience.RetryConfig{
				MaxAttempts: 3,
				BaseDelay:   100 * time.Millisecond,
				MaxDelay:    10 * time.Second,
				Jitter:      resilience.JitterFull,
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(100 * time.Millisecond)
			cancel()
		}()

		start := time.Now()
		_, err := c.Generate(ctx, GenerateRequest{Model: "m", UserPrompt: "u"})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Retry-After wait did not abort on cancel: elapsed=%v", elapsed)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 call before cancel, got %d", calls.Load())
		}
	})
}

func TestShouldTripProviderBreaker_ExcludesSafeHTTPErrors(t *testing.T) {
	for _, err := range []error{
		safehttp.ErrBlockedIP,
		safehttp.ErrNonLoopback,
		ErrSSRFBlocked,
		context.Canceled,
	} {
		if shouldTripProviderBreaker(err) {
			t.Fatalf("expected shouldTripProviderBreaker(%v) == false", err)
		}
	}
}
