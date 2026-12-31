package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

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
