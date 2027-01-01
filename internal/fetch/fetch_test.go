package fetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func TestIsBlockedIPClassification(t *testing.T) {
	cases := []struct {
		ip      string
		blocked bool
	}{
		{"8.8.8.8", false},
		{"127.0.0.1", true},
		{"10.0.0.1", true},
		{"172.16.0.1", true},
		{"192.168.1.1", true},
		{"169.254.1.1", true},
		{"0.0.0.0", true},
		{"100.64.0.1", true},
		{"192.0.0.1", true},
		{"192.0.0.170", true},
		{"192.0.2.1", true},
		{"198.18.0.1", true},
		{"198.51.100.1", true},
		{"203.0.113.1", true},
		{"224.0.0.1", true},
		{"240.0.0.1", true},
		{"64:ff9b::8.8.8.8", false},
		{"64:ff9b::127.0.0.1", true},
		{"64:ff9b::10.0.0.1", true},
		{"64:ff9b::192.168.1.1", true},
		{"64:ff9b::192.0.0.1", true},
		{"64:ff9b:1::8.8.8.8", true},
		{"2002:808:808::1", true},
		{"2001:0:808:808::1", true},
		{"2001::808:808", true},
		{"::8.8.8.8", true},
		{"::ffff:8.8.8.8", false},
		{"::ffff:127.0.0.1", true},
		{"fec0::1", true},
		{"100::1", true},
		{"2001:db8::1", true},
		{"::1", true},
		{"::", true},
		{"2606:4700:4700::1111", false},
	}
	for _, tc := range cases {
		a := netip.MustParseAddr(tc.ip)
		if got := isBlockedIP(a); got != tc.blocked {
			t.Errorf("isBlockedIP(%s) = %v, want %v", tc.ip, got, tc.blocked)
		}
	}
	if !isBlockedIP(netip.Addr{}) {
		t.Error("invalid addr should be blocked")
	}
}

func TestRedirCheckRules(t *testing.T) {
	check := redirCheck("test-agent")
	via := make([]*http.Request, maxRedirects)
	u, _ := url.Parse("https://example.com/next")
	req := &http.Request{URL: u, Header: http.Header{}}
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Referer", "https://ref.example")
	if err := check(req, via); err != nil {
		t.Fatalf("expected allowed redirect within limit, got %v", err)
	}
	if req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" || req.Header.Get("Referer") != "" {
		t.Fatal("sensitive headers not stripped on redirect")
	}
	if req.Header.Get("User-Agent") != "test-agent" {
		t.Fatalf("unexpected UA %q", req.Header.Get("User-Agent"))
	}

	for _, raw := range []string{"file:///etc/passwd", "ftp://example.com/x", "gopher://example.com/"} {
		badURL, _ := url.Parse(raw)
		badReq := &http.Request{URL: badURL, Header: http.Header{}}
		if err := check(badReq, nil); !errors.Is(err, ErrInvalidScheme) {
			t.Fatalf("redirect to %s: expected ErrInvalidScheme, got %v", raw, err)
		}
	}

	tooManyVia := make([]*http.Request, maxRedirects+1)
	if err := check(req, tooManyVia); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects, got %v", err)
	}
}

func TestFetchSizeAndRedirectAgainstLocalServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		switch r.URL.Path {
		case "/big":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(make([]byte, 64*1024))
		case "/ok":
			w.Header().Set("X-Echo-Auth", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok-body"))
		case "/jump":
			w.Header().Set("Location", "/ok")
			w.WriteHeader(http.StatusFound)
		default:
			w.Header().Set("Location", r.URL.Path)
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()

	res, err := FetchWithOptions(ctx, srv.URL+"/big", "ua", 5*time.Second, 1024, Options{AllowPrivate: true})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for oversized body, got %v (bytes=%d)", err, res.BytesRead)
	}

	reserved := false
	res, err = FetchWithOptions(ctx, srv.URL+"/big", "ua", 5*time.Second, 1<<20, Options{
		AllowPrivate: true,
		Reserve: func(n int64) bool {
			reserved = true
			return false
		},
	})
	if !errors.Is(err, ErrTooLarge) || !reserved {
		t.Fatalf("expected Reserve rejection -> ErrTooLarge, got %v reserved=%v", err, reserved)
	}

	res, err = FetchWithOptions(ctx, srv.URL+"/big", "ua", 5*time.Second, 128*1024, Options{AllowPrivate: true})
	if err != nil || len(res.Body) != 64*1024 {
		t.Fatalf("expected full body within size limit, got err=%v len=%d", err, len(res.Body))
	}

	res, err = FetchWithOptions(ctx, srv.URL+"/jump", "ua", 5*time.Second, 1024, Options{AllowPrivate: true})
	if err != nil || string(res.Body) != "ok-body" {
		t.Fatalf("expected redirect follow to /ok, got err=%v body=%q", err, string(res.Body))
	}

	_, err = FetchWithOptions(ctx, srv.URL+"/loop", "ua", 5*time.Second, 1024, Options{AllowPrivate: true})
	if !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects for redirect loop, got %v", err)
	}

	// Default public transport must reject dialing loopback even on local test servers.
	_, err = Fetch(ctx, srv.URL+"/ok", "ua", 5*time.Second, 1024)
	if !errors.Is(err, ErrPrivateIP) {
		t.Fatalf("expected ErrPrivateIP from secure dial to loopback, got %v", err)
	}
}
