package clientip

import (
	"net/http/httptest"
	"testing"
)

func TestClientIPTrustedProxyXFF(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		want       string
	}{
		{"empty xff", "10.0.0.1:1234", "", "10.0.0.1"},
		{"xff from untrusted peer ignored", "203.0.113.5:1234", "1.1.1.1, 10.0.0.1", "203.0.113.5"},
		{"xff from trusted peer single", "10.0.0.1:1234", "198.51.100.7", "198.51.100.7"},
		{"xff right to left skip trusted", "10.0.0.1:1234", "198.51.100.7, 10.0.0.2, 10.0.0.3", "198.51.100.7"},
		{"xff invalid entry falls back peer", "10.0.0.1:1234", "1.1.1.1, garbage", "10.0.0.1"},
		{"xff all trusted falls back peer", "10.0.0.1:1234", "10.0.0.2, 10.0.0.3", "10.0.0.1"},
		{"empty trusted proxies ignores xff", "10.0.0.1:1234", "1.2.3.4", "10.0.0.1"},
	}
	for _, tc := range cases {
		r := NewResolver("10.0.0.0/8")
		if tc.name == "empty trusted proxies ignores xff" {
			r = NewResolver("")
		}
		if got := r.ClientIP(tc.remoteAddr, tc.xff); got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestClientIPCanonicalIPv6AndUnmap(t *testing.T) {
	res := NewResolver("10.0.0.0/8")
	if got := PeerIP("[::ffff:192.0.2.1]:1234"); got != "192.0.2.1" {
		t.Fatalf("PeerIP must Unmap IPv4-mapped peer, got %q", got)
	}
	if got := res.ClientIP("10.0.0.1:1234", "2001:0db8:0000:0000:0000:0000:0000:0001"); got != "2001:db8::1" {
		t.Fatalf("XFF IPv6 must be canonicalized, got %q", got)
	}
	a := res.ClientIP("10.0.0.1:1234", "2001:DB8::1")
	b := res.ClientIP("10.0.0.1:1234", "2001:0db8:0:0:0:0:0:1")
	if a != b || a != "2001:db8::1" {
		t.Fatalf("equivalent IPv6 texts must map to same key: %q vs %q", a, b)
	}
	if got := res.ClientIP("10.0.0.1:1234", "::ffff:192.0.2.55"); got != "192.0.2.55" {
		t.Fatalf("XFF IPv4-mapped address must Unmap, got %q", got)
	}
	if got := res.ClientIP("[::ffff:10.0.0.5]:1234", "192.0.2.55"); got != "192.0.2.55" {
		t.Fatalf("IPv4-mapped peer must match IPv4 trusted CIDR, got %q", got)
	}
	if got := res.ClientIP("10.0.0.1:1234", "fe80::1%eth0"); got != "10.0.0.1" {
		t.Fatalf("zone address in XFF must fall back to peer, got %q", got)
	}
	if got := PeerIP("[fe80::1%eth0]:1234"); got != "fe80::1%eth0" {
		t.Fatalf("zone peer host should keep raw host string, got %q", got)
	}
}

func TestClientIPFromRequestMultiLineXFF(t *testing.T) {
	res := NewResolver("10.0.0.0/8")

	r := httptest.NewRequest("GET", "http://x/", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Add("X-Forwarded-For", "198.51.100.1")
	r.Header.Add("X-Forwarded-For", "203.0.113.9")
	if got := res.ClientIPFromRequest(r); got != "203.0.113.9" {
		t.Fatalf("multi-line XFF must join and take rightmost untrusted client, got %q", got)
	}

	r2 := httptest.NewRequest("GET", "http://x/", nil)
	r2.RemoteAddr = "203.0.113.7:1234"
	r2.Header.Add("X-Forwarded-For", "1.1.1.1")
	r2.Header.Add("X-Forwarded-For", "2.2.2.2")
	if got := res.ClientIPFromRequest(r2); got != "203.0.113.7" {
		t.Fatalf("untrusted peer must return peer IP regardless of multi-line XFF, got %q", got)
	}
}

func TestForwardedHostMultiLineRejected(t *testing.T) {
	res := NewResolver("10.0.0.0/8")
	r := httptest.NewRequest("POST", "https://internal.example.com/api", nil)
	r.RemoteAddr = "10.0.0.1:5555"
	r.Header.Add("X-Forwarded-Host", "first.example.com")
	r.Header.Add("X-Forwarded-Host", "second.example.com")
	if got := res.ForwardedHost(r); got != "" {
		t.Fatalf("multi-line X-Forwarded-Host must be rejected, got %q", got)
	}
}

func TestForwardedHostTrustedOnly(t *testing.T) {
	res := NewResolver("10.0.0.0/8")
	r := httptest.NewRequest("POST", "https://internal.example.com/api", nil)
	r.RemoteAddr = "10.0.0.1:5555"
	r.Header.Set("X-Forwarded-Host", "pub.example.com")
	if got := res.ForwardedHost(r); got != "pub.example.com" {
		t.Fatalf("trusted peer XFH = %q", got)
	}
	r.RemoteAddr = "198.51.100.9:5555"
	if got := res.ForwardedHost(r); got != "" {
		t.Fatalf("untrusted peer XFH must be ignored, got %q", got)
	}
	r.RemoteAddr = "10.0.0.1:5555"
	r.Header.Set("X-Forwarded-Host", "evil.example.com, good.example.com")
	if got := res.ForwardedHost(r); got != "" {
		t.Fatalf("multi-value XFH must be rejected, got %q", got)
	}
}
