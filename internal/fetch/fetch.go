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

const DefaultUserAgent = "subconverter/1.0"
const maxRedirects = 5

var ErrTooLarge = errors.New("upstream response exceeds size limit")
var ErrInvalidScheme = errors.New("only http and https URLs are allowed")
var ErrUpstreamStatus = errors.New("upstream returned non-success status")
var ErrTooManyRedirects = errors.New("too many redirects")
var ErrPrivateIP = errors.New("upstream resolved to a blocked private or local IP")

var blockedNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/32"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("fec0::/10"), netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("::/96"),
}

var nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
var publicTransport = newPooledTransport(false)
var privateTransport = newPooledTransport(true)

func newPooledTransport(allowPrivate bool) *http.Transport {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	dial := d.DialContext
	if !allowPrivate {
		dial = secureDial(d)
	}
	return &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, MaxIdleConns: 32, MaxIdleConnsPerHost: 8, IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second, DialContext: dial}
}
func secureDial(d *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, ErrInvalidScheme
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, errors.New("upstream DNS lookup failed")
		}
		var addrs []netip.Addr
		for _, ip := range ips {
			if a, ok := netip.AddrFromSlice(ip.IP); ok {
				if a = a.Unmap(); isBlockedIP(a) {
					return nil, ErrPrivateIP
				}
				addrs = append(addrs, a)
			}
		}
		lastErr := ErrPrivateIP
		for _, a := range addrs {
			c, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

type Result struct {
	Body       []byte
	UserInfo   string
	StatusCode int
	BytesRead  int64
	Elapsed    time.Duration
}
type Options struct {
	AllowPrivate bool
	Reserve      func(n int64) bool
}

func Fetch(ctx context.Context, rawURL, userAgent string, timeout time.Duration, maxBytes int64) (Result, error) {
	return FetchWithOptions(ctx, rawURL, userAgent, timeout, maxBytes, Options{})
}
func okURL(u *url.URL) bool {
	return u != nil && u.Host != "" && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https"))
}
func redirCheck(ua string) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return ErrTooManyRedirects
		}
		if !okURL(req.URL) {
			return ErrInvalidScheme
		}
		req.URL.User = nil
		for _, h := range []string{"Cookie", "Authorization", "Referer"} {
			req.Header.Del(h)
		}
		req.Header.Set("User-Agent", ua)
		return nil
	}
}
func FetchWithOptions(ctx context.Context, rawURL, ua string, timeout time.Duration, maxBytes int64, opts Options) (Result, error) {
	start := time.Now()
	done := func(res Result, err error) (Result, error) {
		res.Elapsed = time.Since(start)
		return res, err
	}
	u, uerr := url.Parse(strings.TrimSpace(rawURL))
	if uerr != nil || !okURL(u) {
		return done(Result{}, ErrInvalidScheme)
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if maxBytes <= 0 {
		maxBytes = 20 << 20
	}
	if strings.TrimSpace(ua) == "" {
		ua = DefaultUserAgent
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tr := publicTransport
	if opts.AllowPrivate {
		tr = privateTransport
	}
	req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if rerr != nil {
		return done(Result{}, ErrInvalidScheme)
	}
	req.Header.Set("User-Agent", ua)
	resp, err := (&http.Client{Timeout: timeout, Transport: tr, CheckRedirect: redirCheck(ua)}).Do(req)
	if err != nil {
		return done(Result{}, mapDoErr(ctx, err))
	}
	defer resp.Body.Close()
	res := Result{StatusCode: resp.StatusCode, UserInfo: resp.Header.Get("Subscription-UserInfo")}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.BytesRead, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if opts.Reserve != nil {
			opts.Reserve(res.BytesRead)
		}
		return done(res, fmt.Errorf("%w: %d", ErrUpstreamStatus, resp.StatusCode))
	}
	res.Body, res.BytesRead, err = readLimited(resp.Body, maxBytes, opts.Reserve)
	return done(res, err)
}
func readLimited(rc io.Reader, maxBytes int64, reserve func(int64) bool) ([]byte, int64, error) {
	var body []byte
	var total int64
	buf := make([]byte, 32*1024)
	for {
		n, rerr := rc.Read(buf)
		if n > 0 {
			total += int64(n)
			withinBudget := reserve == nil || reserve(int64(n))
			if total > maxBytes || !withinBudget {
				return nil, total, ErrTooLarge
			}
			body = append(body, buf[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return body, total, nil
			}
			return nil, total, errors.New("failed to read upstream response body")
		}
	}
}
func mapDoErr(ctx context.Context, err error) error {
	for _, k := range []error{ErrInvalidScheme, ErrTooManyRedirects, ErrPrivateIP} {
		if errors.Is(err, k) {
			return k
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("upstream request timed out")
	}
	return errors.New("upstream request failed")
}
func isBlockedIP(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	if nat64Prefix.Contains(a) {
		v6 := a.As16()
		var v4 [4]byte
		copy(v4[:], v6[12:])
		return isBlockedIP(netip.AddrFrom4(v4))
	}
	for _, p := range blockedNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
