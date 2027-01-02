package provider

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/kit/resilience"
	"github.com/bonjoski/kit/safehttp"
)

type httpStatusError struct {
	Provider   string
	StatusCode int
	Body       string
	RetryAfter time.Duration
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("%s HTTP %d: %s", e.Provider, e.StatusCode, e.Body)
}

func defaultRetryConfig() resilience.RetryConfig {
	return resilience.RetryConfig{
		MaxAttempts: 3,
		BaseDelay:   100 * time.Millisecond,
		MaxDelay:    2 * time.Second,
		Jitter:      resilience.JitterFull,
	}
}

func newProviderBreaker() *resilience.Breaker {
	b, err := resilience.NewBreaker(resilience.BreakerConfig{
		FailureThreshold:  5,
		ResetTimeout:      30 * time.Second,
		HalfOpenMaxProbes: 1,
		SuccessThreshold:  1,
		ShouldTrip:        shouldTripProviderBreaker,
	})
	if err != nil {
		panic(fmt.Sprintf("provider: invalid breaker config: %v", err))
	}
	return b
}

func shouldTripProviderBreaker(err error) bool {
	if err == nil ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrSSRFBlocked) ||
		errors.Is(err, safehttp.ErrBlockedIP) ||
		errors.Is(err, safehttp.ErrNonLoopback) {
		return false
	}
	if statusErr, ok := errors.AsType[*httpStatusError](err); ok {
		return resilience.IsTransientHTTPStatus(statusErr.StatusCode)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return IsTransportError(err)
}

func parseRetryAfter(raw string, maxDelay time.Duration) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	maxSecs := int64(math.MaxInt64 / int64(time.Second))
	if maxDelay > 0 {
		if capSecs := int64(maxDelay / time.Second); capSecs < maxSecs {
			maxSecs = capSecs
		}
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		if secs > maxSecs {
			if maxDelay > 0 {
				return maxDelay
			}
			return time.Duration(maxSecs) * time.Second
		}
		d := time.Duration(secs) * time.Second
		if maxDelay > 0 && d > maxDelay {
			return maxDelay
		}
		return d
	} else if numErr, ok := errors.AsType[*strconv.NumError](err); ok && errors.Is(numErr.Err, strconv.ErrRange) {
		if !strings.HasPrefix(raw, "-") {
			if maxDelay > 0 {
				return maxDelay
			}
			return time.Duration(maxSecs) * time.Second
		}
		return 0
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 0
		}
		if maxDelay > 0 && d > maxDelay {
			return maxDelay
		}
		return d
	}
	return 0
}

func cryptoRandFloat64() float64 {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0.5
	}
	// Top 53 bits for uniform [0.0, 1.0).
	u := binary.BigEndian.Uint64(buf[:]) >> 11
	return float64(u) / (1 << 53)
}

func waitRetryAfter(ctx context.Context, d, maxDelay time.Duration) error {
	if d <= 0 {
		return nil
	}
	if maxDelay > 0 && d > maxDelay {
		d = maxDelay
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func readBoundedBody(body io.Reader) ([]byte, error) {
	raw, err := safehttp.ReadBounded(body, MaxResponseBytes)
	if err != nil {
		if errors.Is(err, safehttp.ErrBodyTooLarge) {
			return nil, fmt.Errorf("provider response exceeded %d byte cap", MaxResponseBytes)
		}
		return nil, err
	}
	return raw, nil
}

func doResilientPostJSON(
	ctx context.Context,
	client *http.Client,
	breaker *resilience.Breaker,
	retryCfg resilience.RetryConfig,
	providerName, endpoint string,
	bodyBytes []byte,
	apiKey string,
) ([]byte, error) {
	if client == nil {
		return nil, fmt.Errorf("%s: HTTP client is nil", providerName)
	}
	if retryCfg.MaxAttempts < 1 {
		retryCfg = defaultRetryConfig()
	}

	var result []byte
	run := func(runCtx context.Context) error {
		var (
			pendingRetryAfter atomic.Bool
			waitCancelErr     error
		)
		cfg := retryCfg
		origRand := cfg.RandFloat64
		if cfg.Jitter == resilience.JitterFull {
			cfg.RandFloat64 = func() float64 {
				if pendingRetryAfter.Swap(false) {
					return 0
				}
				if origRand != nil {
					return origRand()
				}
				return cryptoRandFloat64()
			}
		}

		isTransient := func(err error) bool {
			statusErr, ok := errors.AsType[*httpStatusError](err)
			if !ok {
				return false
			}
			// Only retry 429/503 on POST: both signal rejection before processing, with replayable bodyBytes.
			if statusErr.StatusCode != http.StatusTooManyRequests &&
				statusErr.StatusCode != http.StatusServiceUnavailable {
				return false
			}
			if statusErr.RetryAfter > 0 {
				if wErr := waitRetryAfter(runCtx, statusErr.RetryAfter, cfg.MaxDelay); wErr != nil {
					waitCancelErr = wErr
					return false
				}
				pendingRetryAfter.Store(true)
			}
			return true
		}

		err := resilience.Retry(runCtx, cfg, isTransient, func(attemptCtx context.Context) error {
			httpReq, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
			if err != nil {
				return err
			}
			httpReq.Header.Set("Content-Type", "application/json")
			if trimmedKey := strings.TrimSpace(apiKey); trimmedKey != "" {
				httpReq.Header.Set("Authorization", "Bearer "+trimmedKey)
			}

			resp, err := client.Do(httpReq)
			if err != nil {
				return err
			}
			raw, readErr := readBoundedBody(resp.Body)
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			if readErr != nil {
				return readErr
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return &httpStatusError{
					Provider:   providerName,
					StatusCode: resp.StatusCode,
					Body:       strings.TrimSpace(string(raw)),
					RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), cfg.MaxDelay),
				}
			}
			result = raw
			return nil
		})
		if waitCancelErr != nil {
			return waitCancelErr
		}
		return err
	}

	var err error
	if breaker != nil {
		err = breaker.Do(ctx, run)
	} else {
		err = run(ctx)
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

// OllamaClient talks to a loopback-pinned local Ollama daemon (/api/chat).
type OllamaClient struct {
	Endpoint string
	HTTP     *http.Client
	breaker  *resilience.Breaker
	retryCfg resilience.RetryConfig
}

// NewOllamaClient creates a strictly loopback-pinned Ollama client.
func NewOllamaClient(endpoint string, timeout time.Duration) (*OllamaClient, error) {
	if err := suite.ValidateLocalEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
	}
	return &OllamaClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTP:     NewLoopbackHTTPClient(timeout),
		breaker:  newProviderBreaker(),
		retryCfg: defaultRetryConfig(),
	}, nil
}

// CloseIdleConnections releases idle keep-alive connections held by the underlying HTTP client.
func (c *OllamaClient) CloseIdleConnections() {
	if c != nil && c.HTTP != nil {
		c.HTTP.CloseIdleConnections()
	}
}

// Preflight checks loopback Ollama reachability via GET /api/tags and verifies model presence
// when the server returns a models array.
func (c *OllamaClient) Preflight(ctx context.Context, model string) error {
	if c == nil || c.HTTP == nil {
		return errors.New("ollama preflight: HTTP client is nil")
	}
	pfCtx, cancel := context.WithTimeout(ctx, PreflightTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(pfCtx, http.MethodGet, c.Endpoint+"/api/tags", nil)
	if err != nil {
		return fmt.Errorf("ollama preflight request: %w", err)
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return fmt.Errorf("ollama preflight: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: ollama preflight redirect HTTP %d refused", ErrSSRFBlocked, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("ollama preflight HTTP %d", resp.StatusCode)
	}

	raw, err := safehttp.ReadBounded(resp.Body, MaxResponseBytes)
	if err != nil {
		if errors.Is(err, safehttp.ErrBodyTooLarge) {
			return fmt.Errorf("ollama preflight response exceeded %d byte cap", MaxResponseBytes)
		}
		return fmt.Errorf("ollama preflight read: %w", err)
	}

	var parsed struct {
		Models []struct {
			Name  string `json:"name"`
			Model string `json:"model"`
		} `json:"models"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fmt.Errorf("decode ollama preflight /api/tags: %w", err)
	}
	want := strings.TrimSpace(model)
	if want != "" && parsed.Models != nil {
		for _, m := range parsed.Models {
			if ollamaModelMatches(m.Name, want) || ollamaModelMatches(m.Model, want) {
				return nil
			}
		}
		return fmt.Errorf("ollama preflight: model %q not found in /api/tags (%d models available)", want, len(parsed.Models))
	}
	return nil
}

func ollamaModelMatches(have, want string) bool {
	if have == "" {
		return false
	}
	if have == want {
		return true
	}
	return !strings.Contains(want, ":") && have == want+":latest"
}

// Generate invokes Ollama /api/chat (stream=false).
func (c *OllamaClient) Generate(ctx context.Context, req GenerateRequest) (*GenerateResponse, error) {
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	msgs := make([]msg, 0, 2)
	if strings.TrimSpace(req.SystemPrompt) != "" {
		msgs = append(msgs, msg{Role: "system", Content: req.SystemPrompt})
	}
	msgs = append(msgs, msg{Role: "user", Content: req.UserPrompt})

	payload := map[string]any{
		"model":    req.Model,
		"messages": msgs,
		"stream":   false,
	}
	options := map[string]any{}
	if req.Temperature != nil {
		options["temperature"] = *req.Temperature
	}
	if req.MaxTokens > 0 {
		options["num_predict"] = req.MaxTokens
	}
	if len(options) > 0 {
		payload["options"] = options
	}
	if req.Format == "json" {
		payload["format"] = "json"
	}
	if req.Think != nil {
		payload["think"] = *req.Think
	}
	if req.KeepAlive != "" {
		// Ollama's Duration.UnmarshalJSON parses unitless integers (0, -1) as numbers,
		// whereas quoted "-1" fails time.ParseDuration with "missing unit".
		switch req.KeepAlive {
		case "0":
			payload["keep_alive"] = 0
		case "-1":
			payload["keep_alive"] = -1
		default:
			payload["keep_alive"] = req.KeepAlive
		}
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	start := time.Now()
	raw, err := doResilientPostJSON(ctx, c.HTTP, c.breaker, c.retryCfg, "ollama", c.Endpoint+"/api/chat", bodyBytes, "")
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		PromptEvalCount int `json:"prompt_eval_count"`
		EvalCount       int `json:"eval_count"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("decode ollama response: %w", err)
	}
	return &GenerateResponse{
		Content:      parsed.Message.Content,
		PromptTokens: parsed.PromptEvalCount,
		OutputTokens: parsed.EvalCount,
		Duration:     time.Since(start),
	}, nil
}

// OpenAICompatClient talks to MLX local servers or HTTPS BYO-key OpenAI-compatible endpoints.
type OpenAICompatClient struct {
	Endpoint string
	HTTP     *http.Client
	breaker  *resilience.Breaker
	retryCfg resilience.RetryConfig
}

// NewMLXClient creates a strictly loopback-pinned MLX / llama.cpp OpenAI-compatible client.
func NewMLXClient(endpoint string, timeout time.Duration) (*OpenAICompatClient, error) {
	if err := suite.ValidateLocalEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
	}
	return &OpenAICompatClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTP:     NewLoopbackHTTPClient(timeout),
		breaker:  newProviderBreaker(),
		retryCfg: defaultRetryConfig(),
	}, nil
}

// NewOpenAICompatClient creates a TLS 1.3 remote (or loopback test) OpenAI-compatible client.
func NewOpenAICompatClient(endpoint string, timeout time.Duration) (*OpenAICompatClient, error) {
	if err := suite.ValidateRemoteOrLoopbackEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
	}
	return &OpenAICompatClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTP:     NewRemoteHTTPClient(timeout),
		breaker:  newProviderBreaker(),
		retryCfg: defaultRetryConfig(),
	}, nil
}

// CloseIdleConnections releases idle keep-alive connections held by the underlying HTTP client.
func (c *OpenAICompatClient) CloseIdleConnections() {
	if c != nil && c.HTTP != nil {
		c.HTTP.CloseIdleConnections()
	}
}

func openaiModelsEndpoint(base string) string {
	endpoint := strings.TrimRight(base, "/")
	if strings.HasSuffix(endpoint, "/v1/chat/completions") {
		return strings.TrimSuffix(endpoint, "/chat/completions") + "/models"
	}
	if strings.HasSuffix(endpoint, "/v1") {
		return endpoint + "/models"
	}
	return endpoint + "/v1/models"
}

// Preflight checks OpenAI-compatible/MLX reachability via GET /v1/models on the pinned client.
// Auth-required responses (401/403) and non-3xx/non-5xx HTTP statuses confirm reachability
// without transmitting API credentials; redirects (3xx), 5xx, and transport/dial failures fail closed.
func (c *OpenAICompatClient) Preflight(ctx context.Context, _ string) error {
	if c == nil || c.HTTP == nil {
		return errors.New("openai-compat preflight: HTTP client is nil")
	}
	pfCtx, cancel := context.WithTimeout(ctx, PreflightTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(pfCtx, http.MethodGet, openaiModelsEndpoint(c.Endpoint), nil)
	if err != nil {
		return fmt.Errorf("openai-compat preflight request: %w", err)
	}
	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return fmt.Errorf("openai-compat preflight: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: openai-compat preflight redirect HTTP %d refused", ErrSSRFBlocked, resp.StatusCode)
	}
	if resp.StatusCode >= 500 {
		return fmt.Errorf("openai-compat preflight HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseBytes))
	return nil
}

// Generate invokes /v1/chat/completions.
func (c *OpenAICompatClient) Generate(ctx context.Context, req GenerateRequest) (*GenerateResponse, error) {
	type msg struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	msgs := make([]msg, 0, 2)
	if strings.TrimSpace(req.SystemPrompt) != "" {
		msgs = append(msgs, msg{Role: "system", Content: req.SystemPrompt})
	}
	msgs = append(msgs, msg{Role: "user", Content: req.UserPrompt})

	payload := map[string]any{
		"model":    req.Model,
		"messages": msgs,
		"stream":   false,
	}
	if req.Temperature != nil {
		payload["temperature"] = *req.Temperature
	}
	if req.Format == "json" {
		payload["response_format"] = map[string]string{"type": "json_object"}
	}
	if req.MaxTokens > 0 {
		payload["max_tokens"] = req.MaxTokens
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	endpoint := c.Endpoint
	if !strings.HasSuffix(endpoint, "/v1/chat/completions") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/chat/completions"
		} else {
			endpoint += "/v1/chat/completions"
		}
	}

	start := time.Now()
	raw, err := doResilientPostJSON(ctx, c.HTTP, c.breaker, c.retryCfg, "openai-compat", endpoint, bodyBytes, req.APIKey)
	if err != nil {
		return nil, err
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("decode openai-compat response: %w", err)
	}
	content := ""
	if len(parsed.Choices) > 0 {
		content = parsed.Choices[0].Message.Content
	}
	return &GenerateResponse{
		Content:      content,
		PromptTokens: parsed.Usage.PromptTokens,
		OutputTokens: parsed.Usage.CompletionTokens,
		Duration:     time.Since(start),
	}, nil
}
