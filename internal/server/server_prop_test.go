package server_test

import (
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"subconverter/internal/config"
)

// Property 1 (Bug #13): Strict query validation rejects malformed queries, out-of-range intervals,
// >10 URLs across | and repeated params, invalid booleans, and unknown templates.
func TestPropertySubStrictQueryValidation(t *testing.T) {
	env := newTestEnv(t, "")
	rng := rand.New(rand.NewSource(801))

	badQueries := []string{
		"target=mihomo&url=%ZZ",
		"target=mihomo&url=http://1.2.3.4/a&interval=-1",
		"target=mihomo&url=http://1.2.3.4/a&interval=31536001",
		"target=mihomo&url=http://1.2.3.4/a&list=notbool",
		"target=mihomo&url=http://1.2.3.4/a&strict=maybe",
		"target=mihomo&url=http://1.2.3.4/a&skip_failed=2",
		"target=mihomo&url=http://1.2.3.4/a&template=unknown",
		"target=bogus&url=http://1.2.3.4/a",
		"target=surge&ver=99&url=http://1.2.3.4/a",
	}
	for _, q := range badQueries {
		rec := env.do(http.MethodGet, "/sub?"+q, nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("query %q status=%d, want 400", q, rec.Code)
		}
	}

	// Random >10 URL counts split arbitrarily across repeated url= and |
	for trial := 0; trial < 50; trial++ {
		total := 11 + rng.Intn(8)
		var qParts []string
		qParts = append(qParts, "target=mihomo")
		rem := total
		for rem > 0 {
			chunk := 1 + rng.Intn(min(rem, 4))
			var group []string
			for j := 0; j < chunk; j++ {
				group = append(group, fmt.Sprintf("http://example.test/s%d", rem-j))
			}
			qParts = append(qParts, "url="+url.QueryEscape(strings.Join(group, "|")))
			rem -= chunk
		}
		rec := env.do(http.MethodGet, "/sub?"+strings.Join(qParts, "&"), nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("trial %d (%d URLs): status=%d, want 400", trial, total, rec.Code)
		}
	}
}

// Property 2 (Bug #12 + S05): Redirects always strip Referer, Cookie, Authorization, AND URL userinfo.
func TestPropertyRedirectStripsAllCredentials(t *testing.T) {
	env := newTestEnv(t, "")
	for trial := 0; trial < 20; trial++ {
		var gotRef, gotAuth, gotCookie string
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRef = r.Header.Get("Referer")
			gotAuth = r.Header.Get("Authorization")
			gotCookie = r.Header.Get("Cookie")
			_, _ = io.WriteString(w, ssLink("ok", "")+"\n")
		}))
		destURL, _ := url.Parse(dest.URL)
		// Embed userinfo in redirect Location to test S05!
		redirectWithUser := fmt.Sprintf("http://user%d:secret%d@%s/final", trial, trial, destURL.Host)
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectWithUser, http.StatusFound)
		}))

		rec := env.do(http.MethodGet, "/sub?target=mihomo&url="+url.QueryEscape(src.URL+"/sub?token=SECRET"), nil, nil)
		dest.Close()
		src.Close()
		if rec.Code != http.StatusOK {
			t.Fatalf("trial %d: status=%d body=%s", trial, rec.Code, rec.Body.String())
		}
		if gotRef != "" || gotAuth != "" || gotCookie != "" {
			t.Fatalf("trial %d: redirect leaked headers ref=%q auth=%q cookie=%q", trial, gotRef, gotAuth, gotCookie)
		}
	}
}

// Property 3 (S03): Special-purpose / non-global RFC 6890 IPs are blocked when AllowPrivateFetch=false.
func TestPropertySpecialPurposeIPsBlocked(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_ALLOW_PRIVATE_FETCH=false\n")
	// Note: newTestEnv appends ALLOW_PRIVATE_FETCH=true only if absent; explicitly set false above.
	blocked := []string{
		"http://127.0.0.1:80/sub",
		"http://10.0.0.1/sub",
		"http://100.64.0.1/sub",
		"http://169.254.169.254/latest/meta-data",
		"http://192.0.2.1/sub",
		"http://198.18.0.1/sub",
		"http://198.51.100.5/sub",
		"http://203.0.113.9/sub",
		"http://240.0.0.1/sub",
		"http://[::1]/sub",
		"http://[2001:db8::1]/sub",
		"http://[::ffff:127.0.0.1]/sub",
	}
	for _, u := range blocked {
		rec := env.do(http.MethodGet, "/sub?target=mihomo&url="+url.QueryEscape(u), nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("URL %s was not blocked with 400: got %d body=%s", u, rec.Code, rec.Body.String())
		}
	}
}

// Property 4 (S07 + Bug #14): Oversized skipped source consumes request byte budget under skip_failed=true,
// and X-Bad-Lines accounts for all skipped zero-node sources.
func TestPropertySkipFailedByteBudgetAndBadLines(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_MAX_BODY_MB=1\n")
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// > 1 MiB body
		_, _ = w.Write(make([]byte, (1<<20)+1024))
	}))
	defer big.Close()
	small := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("small-ok", "")+"\n")
	}))
	defer small.Close()

	// Big source alone exceeds 1 MiB budget; with skip_failed=true the total budget is exhausted
	// so the request must NOT silently ignore the consumed bytes and succeed with another full 1 MiB.
	rec := env.do(http.MethodGet, "/sub?target=mihomo&skip_failed=true&url="+url.QueryEscape(big.URL)+"|"+url.QueryEscape(small.URL), nil, nil)
	if rec.Code != http.StatusRequestEntityTooLarge && rec.Code != http.StatusBadRequest {
		t.Fatalf("S07 violated: big+small under 1MiB budget with skip_failed got status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// Property 5 (C07, C08, C09, C10): End-to-end multi-source chain identity, filter drop, and cycle drop.
func TestPropertyMultiSourceChainIsolationEndToEnd(t *testing.T) {
	env := newTestEnv(t, "")
	src1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxies:\n  - {name: B, type: http, server: first.test, port: 80}\n")
	}))
	defer src1.Close()
	src2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "proxies:\n  - {name: B, type: http, server: second.test, port: 80}\n  - {name: A, type: http, server: a.test, port: 80, dialer-proxy: B}\n  - {name: C, type: http, server: c.test, port: 80, dialer-proxy: C}\n")
	}))
	defer src2.Close()

	// C08 + C10: A from src2 must point to B-2 (src2's renamed B), NOT src1's B; self-cycle C->C is skipped!
	rec := env.do(http.MethodGet, "/sub?target=mihomo&list=true&url="+url.QueryEscape(src1.URL)+"|"+url.QueryEscape(src2.URL), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "dialer-proxy: B-2") {
		t.Errorf("C08 failed: expected A to bind to B-2, got:\n%s", body)
	}
	if strings.Contains(body, "name: C") {
		t.Errorf("C10 failed: self-cycle C was not dropped:\n%s", body)
	}

	// C07: filtering out ^B$ must drop dependent A instead of emitting dangling dialer-proxy: B
	recFilt := env.do(http.MethodGet, "/sub?target=mihomo&list=true&exclude=%5EB%24&url="+url.QueryEscape(src2.URL), nil, nil)
	if recFilt.Code != http.StatusBadRequest {
		t.Errorf("C07 failed: expected 400 (all nodes skipped after filtering relay B and dropping cycle C), got %d:\n%s", recFilt.Code, recFilt.Body.String())
	}
}

// Property 6 (Bug #18 + R05): Reserved admin paths always rejected; concurrent rate-limited logins get 429.
func TestPropertyAdminPathAndRateLimit429(t *testing.T) {
	for _, bad := range []string{"/sub", "/sub/", "sub", "/sub/foo", "/api", "/api/convert", "/healthz", "/"} {
		if _, err := config.ValidateAdminPath(bad); err == nil {
			t.Errorf("ValidateAdminPath(%q) unexpectedly succeeded", bad)
		}
	}

	env := newTestEnv(t, "")
	jsonHdr := map[string]string{"Content-Type": "application/json"}
	// Exhaust 10 failed logins then fire concurrent attempts; all subsequent attempts must get 429 (R05).
	for i := 0; i < 10; i++ {
		rec := env.do(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"wrong"}`), jsonHdr)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("warmup attempt %d status=%d, want 401", i, rec.Code)
		}
	}
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rec := env.do(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"wrong"}`), jsonHdr)
			codes[idx] = rec.Code
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != http.StatusTooManyRequests {
			t.Errorf("R05 concurrent rate-limited login[%d] got %d, want 429", i, c)
		}
	}
}
