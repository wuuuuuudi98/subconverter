package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultUserAgent = "subconverter/1.0"
	maxRedirects     = 5
)

var (
	ErrTooLarge         = errors.New("upstream response exceeds size limit")
	ErrInvalidScheme    = errors.New("only http and https URLs are allowed")
	ErrUpstreamStatus   = errors.New("upstream returned non-success status")
	ErrTooManyRedirects = errors.New("too many redirects")
	ErrPrivateIP        = errors.New("upstream resolved to a blocked private or local IP")
)

var (
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	publicTransport  = newPooledTransport(false)
	privateTransport = newPooledTransport(true)
)

func newPooledTransport(allowPrivate bool) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy:                 nil, // Never silently route through proxy when enforcing SSRF IP checks
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(dialCtx context.Context, network, address string) (net.Conn, error) {
			if allowPrivate {
				return dialer.DialContext(dialCtx, network, address)
			}
			host, port, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				return nil, ErrInvalidScheme
			}
			ips, lookupErr := net.DefaultResolver.LookupIPAddr(dialCtx, host)
			if lookupErr != nil || len(ips) == 0 {
				return nil, errors.New("upstream DNS lookup failed")
			}
			var allowed []netip.Addr
			for _, ipAddr := range ips {
				addr, ok := netip.AddrFromSlice(ipAddr.IP)
				if !ok {
					continue
				}
				addr = addr.Unmap()
				if isBlockedIP(addr) {
					return nil, ErrPrivateIP
				}
				allowed = append(allowed, addr)
			}
			if len(allowed) == 0 {
				return nil, ErrPrivateIP
			}
			var lastErr error
			for _, addr := range allowed {
				conn, dialErr := dialer.DialContext(dialCtx, network, net.JoinHostPort(addr.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			return nil, lastErr
		},
	}
}

type Result struct {
	Body       []byte
	UserInfo   string
	StatusCode int
	Elapsed    time.Duration
}

// Options configures optional behavior for FetchWithOptions.
type Options struct {
	AllowPrivate bool
}

// Fetch retrieves a remote subscription strictly in memory with private/local IP blocking enabled.
func Fetch(ctx context.Context, rawURL, userAgent string, timeout time.Duration, maxBytes int64) (Result, error) {
	return FetchWithOptions(ctx, rawURL, userAgent, timeout, maxBytes, Options{})
}

// FetchWithOptions retrieves a remote subscription strictly in memory.
func FetchWithOptions(ctx context.Context, rawURL, userAgent string, timeout time.Duration, maxBytes int64, opts Options) (Result, error) {
	start := time.Now()
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return Result{Elapsed: time.Since(start)}, fmt.Errorf("%w", ErrInvalidScheme)
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return Result{Elapsed: time.Since(start)}, fmt.Errorf("%w", ErrInvalidScheme)
	}

	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 20 * 1024 * 1024
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = DefaultUserAgent
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	transport := publicTransport
	if opts.AllowPrivate {
		transport = privateTransport
	}

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return ErrTooManyRedirects
			}
			if req.URL == nil || req.URL.Host == "" {
				return ErrInvalidScheme
			}
			if s := strings.ToLower(req.URL.Scheme); s != "http" && s != "https" {
				return ErrInvalidScheme
			}
			req.Header.Del("Cookie")
			req.Header.Del("Authorization")
			req.Header.Del("Referer")
			req.Header.Set("User-Agent", userAgent)
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Result{Elapsed: time.Since(start)}, fmt.Errorf("%w", ErrInvalidScheme)
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		elapsed := time.Since(start)
		if errors.Is(err, ErrInvalidScheme) {
			return Result{Elapsed: elapsed}, ErrInvalidScheme
		}
		if errors.Is(err, ErrTooManyRedirects) {
			return Result{Elapsed: elapsed}, ErrTooManyRedirects
		}
		if errors.Is(err, ErrPrivateIP) {
			return Result{Elapsed: elapsed}, ErrPrivateIP
		}
		return Result{Elapsed: elapsed}, safeUpstreamError(ctx)
	}
	defer resp.Body.Close()

	elapsed := time.Since(start)
	res := Result{
		StatusCode: resp.StatusCode,
		UserInfo:   resp.Header.Get("Subscription-UserInfo"),
		Elapsed:    elapsed,
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		res.Elapsed = time.Since(start)
		return res, fmt.Errorf("%w: %d", ErrUpstreamStatus, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	res.Elapsed = time.Since(start)
	if err != nil {
		return res, errors.New("failed to read upstream response body")
	}
	if int64(len(body)) > maxBytes {
		return res, ErrTooLarge
	}
	res.Body = body
	return res, nil
}

func isBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if addr.Is4() && cgnatPrefix.Contains(addr) {
		return true
	}
	return false
}

func safeUpstreamError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("upstream request timed out")
	}
	return errors.New("upstream request failed")
}
