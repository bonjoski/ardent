package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bonjoski/ardent/pkg/suite"
	"github.com/bonjoski/kit/safehttp"
)

const (
	// MaxResponseBytes caps model API responses at 4 MiB to defend against DoS payloads.
	MaxResponseBytes int64 = 4 * 1024 * 1024
	// PreflightTimeout caps upfront provider reachability probes.
	PreflightTimeout = 3 * time.Second
)

var (
	ErrSSRFBlocked = errors.New("security violation: SSRF blocked fail-closed")
)

// GenerateRequest carries prompt inputs to a model provider.
type GenerateRequest struct {
	Model        string
	SystemPrompt string
	UserPrompt   string
	Temperature  *float64
	APIKey       string
	MaxTokens    int
	Think        *bool
	Format       string
	KeepAlive    string
}

// GenerateResponse captures the model text output and token accounting.
type GenerateResponse struct {
	Content      string
	PromptTokens int
	OutputTokens int
	Duration     time.Duration
}

// Client is implemented by local (Ollama, MLX) and BYO-key OpenAI-compatible providers.
type Client interface {
	Generate(ctx context.Context, req GenerateRequest) (*GenerateResponse, error)
}

// Preflighter is optionally implemented by providers supporting fast upfront reachability checks.
type Preflighter interface {
	Preflight(ctx context.Context, model string) error
}

// IsTransportError reports whether err represents a dial, DNS, TLS, reset, or SSRF transport
// failure rather than an HTTP status error, decode error, or caller cancellation.
func IsTransportError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, ErrSSRFBlocked) || errors.Is(err, safehttp.ErrBlockedIP) || errors.Is(err, safehttp.ErrNonLoopback) {
		return true
	}
	var netOpErr *net.OpError
	if errors.As(err, &netOpErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var tlsRecordErr tls.RecordHeaderError
	if errors.As(err, &tlsRecordErr) {
		return true
	}
	var certUnknownErr x509.UnknownAuthorityError
	if errors.As(err, &certUnknownErr) {
		return true
	}
	var certInvalidErr x509.CertificateInvalidError
	if errors.As(err, &certInvalidErr) {
		return true
	}
	var certHostErr x509.HostnameError
	if errors.As(err, &certHostErr) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	return false
}

// NewLoopbackHTTPClient returns an HTTP client built via bonjoski/kit/safehttp whose DialContext
// enforces pre-dial loopback IP pinning (blocking DNS rebinding, external hosts, IPv4-mapped
// non-loopback IPv6, redirects, and env proxies).
func NewLoopbackHTTPClient(timeout time.Duration) *http.Client {
	reqTimeout := timeout
	if reqTimeout <= 0 {
		reqTimeout = 30 * time.Second
	}
	client, err := safehttp.NewLoopbackClientWithOptions(
		safehttp.WithTimeout(reqTimeout),
		safehttp.WithDialTimeout(10*time.Second),
		safehttp.WithResponseHeaderTimeout(reqTimeout),
	)
	if err != nil {
		client = safehttp.NewLoopbackClient(reqTimeout)
	}
	if tr, ok := client.Transport.(*http.Transport); ok && tr != nil {
		tr.ForceAttemptHTTP2 = false
		tr.MaxIdleConns = 8
		tr.MaxIdleConnsPerHost = 8
		tr.IdleConnTimeout = 30 * time.Second
		if baseDial := tr.DialContext; baseDial != nil {
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				conn, dErr := baseDial(ctx, network, addr)
				if dErr != nil {
					var dnsErr *net.DNSError
					if errors.Is(dErr, safehttp.ErrNonLoopback) ||
						errors.Is(dErr, safehttp.ErrBlockedIP) ||
						errors.As(dErr, &dnsErr) ||
						strings.HasPrefix(dErr.Error(), "safehttp:") {
						return nil, fmt.Errorf("%w: %w", ErrSSRFBlocked, dErr)
					}
				}
				return conn, dErr
			}
		}
	}
	return client
}

// NewRemoteHTTPClient returns an HTTP client enforcing TLS 1.3 (PQC hybrid curves), no redirects,
// and pre-dial IP validation rejecting private/link-local/IMDS addresses on remote hosts.
func NewRemoteHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialPinned(ctx, dialer, network, addr, false)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{
				tls.SecP384r1MLKEM1024,
				tls.X25519MLKEM768,
				tls.X25519,
				tls.CurveP384,
				tls.CurveP256,
			},
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func dialPinned(ctx context.Context, dialer *net.Dialer, network, addr string, requireLoopback bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, addr)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("%w: invalid port %q", ErrSSRFBlocked, portStr)
	}

	var ips []netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{parsed}
	} else {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("%w: DNS lookup %q failed: %w", ErrSSRFBlocked, host, err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: host %q resolved to zero IPs", ErrSSRFBlocked, host)
	}

	// Verify EVERY resolved IP before dialing so dual-stack / DNS-rebinding records cannot bypass policy.
	// Loopback IPs are permitted on remote clients ONLY when the URL host was an explicit loopback literal.
	explicitLoopback := suite.IsExplicitLoopbackHost(host)
	pinned := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if requireLoopback {
			if !safehttp.IsLoopbackAddr(raw) {
				return nil, fmt.Errorf("%w: host %q resolved to non-loopback IP %s", ErrSSRFBlocked, host, ip)
			}
		} else if explicitLoopback {
			if !safehttp.IsLoopbackAddr(raw) {
				return nil, fmt.Errorf("%w: loopback host %q resolved to non-loopback IP %s", ErrSSRFBlocked, host, ip)
			}
		} else {
			if safehttp.IsBlockedAddr(raw) {
				return nil, fmt.Errorf("%w: remote host %q resolved to restricted IP %s", ErrSSRFBlocked, host, ip)
			}
		}
		pinned = append(pinned, ip)
	}

	var lastErr error
	for _, ip := range pinned {
		target := netip.AddrPortFrom(ip, uint16(portNum)).String()
		conn, err := dialer.DialContext(ctx, network, target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// OllamaClient talks to a loopback-pinned local Ollama daemon (/api/chat).
type OllamaClient struct {
	Endpoint string
	HTTP     *http.Client
}

// NewOllamaClient creates a strictly loopback-pinned Ollama client.
func NewOllamaClient(endpoint string, timeout time.Duration) (*OllamaClient, error) {
	if err := suite.ValidateLocalEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSSRFBlocked, err)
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
	defer resp.Body.Close()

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
	defer resp.Body.Close()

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
		return nil, fmt.Errorf("%w: %v", ErrSSRFBlocked, err)
	}
	return &OpenAICompatClient{
		Endpoint: strings.TrimRight(endpoint, "/"),
		HTTP:     NewLoopbackHTTPClient(timeout),
	}, nil
}

// NewOpenAICompatClient creates a TLS 1.3 remote (or loopback test) OpenAI-compatible client.
func NewOpenAICompatClient(endpoint string, timeout time.Duration) (*OpenAICompatClient, error) {
	if err := suite.ValidateRemoteOrLoopbackEndpoint(endpoint); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSSRFBlocked, err)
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
	defer resp.Body.Close()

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
	defer resp.Body.Close()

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

// SecretFetcher resolves a single key name via Locksmith (or test double).
type SecretFetcher func(ctx context.Context, keyName string) ([]byte, error)

// ErrLeaseCacheZeroized is returned when Zeroize runs while a Prefetch or coalesced wait is active.
var ErrLeaseCacheZeroized = errors.New("lease cache zeroized during prefetch")

type inflightFetch struct {
	done     chan struct{}
	err      error
	zeroized bool
}

// LeaseCache amortizes Locksmith biometric secret retrieval once per unique key across a matrix run.
type LeaseCache struct {
	mu       sync.Mutex
	secrets  map[string][]byte
	inflight map[string]*inflightFetch
	gen      uint64
	fetcher  SecretFetcher
}

// NewLeaseCache creates an amortized secret lease cache backed by `locksmith get <key>`.
func NewLeaseCache(fetcher SecretFetcher) *LeaseCache {
	if fetcher == nil {
		fetcher = defaultLocksmithFetcher
	}
	return &LeaseCache{
		secrets:  make(map[string][]byte),
		inflight: make(map[string]*inflightFetch),
		fetcher:  fetcher,
	}
}

func defaultLocksmithFetcher(ctx context.Context, keyName string) ([]byte, error) {
	if !suite.ValidateLocksmithKey(keyName) {
		return nil, fmt.Errorf("invalid locksmith key name %q", keyName)
	}
	cmd := exec.CommandContext(ctx, "locksmith", "get", keyName)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	defer func() {
		raw := out.Bytes()
		for i := range raw {
			raw[i] = 0
		}
		out.Reset()
	}()
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("locksmith get %q failed: %w (%s)", keyName, err, strings.TrimSpace(errBuf.String()))
	}
	val := bytes.TrimSpace(out.Bytes())
	if len(val) == 0 {
		return nil, fmt.Errorf("locksmith returned empty secret for %q", keyName)
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, nil
}

// Prefetch retrieves each unique non-empty locksmith key once upfront before spawning workers,
// releasing l.mu during blocking fetcher I/O while coalescing concurrent fetches per key.
func (l *LeaseCache) Prefetch(ctx context.Context, keys []string) error {
	for _, rawKey := range keys {
		k := strings.TrimSpace(rawKey)
		if k == "" {
			continue
		}
		if err := l.prefetchOne(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

func (l *LeaseCache) prefetchOne(ctx context.Context, k string) error {
	l.mu.Lock()
	if _, exists := l.secrets[k]; exists {
		l.mu.Unlock()
		return nil
	}
	entryGen := l.gen
	if call, busy := l.inflight[k]; busy {
		l.mu.Unlock()
		select {
		case <-call.done:
			l.mu.Lock()
			genChanged := l.gen != entryGen
			l.mu.Unlock()
			if call.zeroized || genChanged {
				return ErrLeaseCacheZeroized
			}
			return call.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		l.mu.Unlock()
		return err
	}
	call := &inflightFetch{done: make(chan struct{})}
	l.inflight[k] = call
	l.mu.Unlock()

	var (
		val []byte
		err error
	)
	finished := false
	defer func() {
		for i := range val {
			val[i] = 0
		}
		l.mu.Lock()
		if !finished {
			call.err = errors.New("lease cache fetcher panicked")
		}
		delete(l.inflight, k)
		close(call.done)
		l.mu.Unlock()
	}()

	val, err = l.fetcher(ctx, k)
	finished = true

	l.mu.Lock()
	if l.gen != entryGen {
		call.zeroized = true
		call.err = ErrLeaseCacheZeroized
		l.mu.Unlock()
		return ErrLeaseCacheZeroized
	}
	if err != nil {
		call.err = err
		l.mu.Unlock()
		return err
	}
	if _, exists := l.secrets[k]; !exists {
		l.secrets[k] = val
		val = nil
	}
	l.mu.Unlock()
	return nil
}

// Get returns a copy of the prefetched secret string for keyName.
func (l *LeaseCache) Get(keyName string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.secrets[keyName]; ok {
		return string(b)
	}
	return ""
}

// Secrets returns all loaded secret values so downstream stores and traces scrub them.
func (l *LeaseCache) Secrets() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]string, 0, len(l.secrets))
	for _, b := range l.secrets {
		if len(b) > 0 {
			out = append(out, string(b))
		}
	}
	return out
}

// Zeroize overwrites cached secret buffers in memory.
func (l *LeaseCache) Zeroize() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gen++
	for k, b := range l.secrets {
		for i := range b {
			b[i] = 0
		}
		delete(l.secrets, k)
	}
}

// ExtractUnifiedDiff extracts a unified diff from fenced markdown blocks or raw model text.
func ExtractUnifiedDiff(text string) string {
	normalized := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var inFence bool
	var fenceKind string
	var buf []string
	var best string

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			if !inFence {
				inFence = true
				fenceKind = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
				buf = buf[:0]
			} else {
				inFence = false
				block := strings.Join(buf, "\n")
				if (fenceKind == "diff" || fenceKind == "patch" || looksLikeUnifiedDiff(block)) && len(block) > len(best) {
					best = block
				}
				buf = buf[:0]
			}
			continue
		}
		if inFence {
			buf = append(buf, line)
		}
	}
	if best != "" {
		return strings.TrimSpace(best) + "\n"
	}
	if looksLikeUnifiedDiff(normalized) {
		idx := strings.Index(normalized, "diff --git ")
		if idx < 0 {
			idx = strings.Index(normalized, "--- ")
		}
		if idx >= 0 {
			return strings.TrimSpace(normalized[idx:]) + "\n"
		}
	}
	return ""
}

func looksLikeUnifiedDiff(s string) bool {
	return (strings.Contains(s, "\n--- ") || strings.HasPrefix(s, "--- ") || strings.Contains(s, "diff --git ")) &&
		strings.Contains(s, "\n+++ ") &&
		strings.Contains(s, "\n@@ ")
}
