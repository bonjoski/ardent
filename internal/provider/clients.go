package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/kit/safehttp"
)

// OllamaClient talks to a loopback-pinned local Ollama daemon (/api/chat).
type OllamaClient struct {
	Endpoint string
	HTTP     *http.Client
}

// NewOllamaClient creates a strictly loopback-pinned Ollama client.
func NewOllamaClient(endpoint string, timeout time.Duration) (*OllamaClient, error) {
	if err := suite.ValidateLocalEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
	}
	return &OllamaClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTP:     NewLoopbackHTTPClient(timeout),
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
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint+"/api/chat", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := safehttp.ReadBounded(resp.Body, MaxResponseBytes)
	if err != nil {
		if errors.Is(err, safehttp.ErrBodyTooLarge) {
			return nil, fmt.Errorf("provider response exceeded %d byte cap", MaxResponseBytes)
		}
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ollama HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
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
}

// NewMLXClient creates a strictly loopback-pinned MLX / llama.cpp OpenAI-compatible client.
func NewMLXClient(endpoint string, timeout time.Duration) (*OpenAICompatClient, error) {
	if err := suite.ValidateLocalEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSSRFBlocked, err)
	}
	return &OpenAICompatClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTP:     NewLoopbackHTTPClient(timeout),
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
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(req.APIKey) != "" {
		httpReq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(req.APIKey))
	}

	resp, err := c.HTTP.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := safehttp.ReadBounded(resp.Body, MaxResponseBytes)
	if err != nil {
		if errors.Is(err, safehttp.ErrBodyTooLarge) {
			return nil, fmt.Errorf("provider response exceeded %d byte cap", MaxResponseBytes)
		}
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("openai-compat HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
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
