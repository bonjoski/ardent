package provider

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/ardent/internal/suite"
	"github.com/bonjoski/kit/safehttp"
)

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
					_, isDNSErr := errors.AsType[*net.DNSError](dErr)
					if errors.Is(dErr, safehttp.ErrNonLoopback) ||
						errors.Is(dErr, safehttp.ErrBlockedIP) ||
						isDNSErr ||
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
