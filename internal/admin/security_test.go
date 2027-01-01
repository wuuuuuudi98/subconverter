package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"subconverter/internal/config"
)

func newAdminTestManager(t *testing.T, envContent string, env map[string]string) (*config.Manager, string) {
	t.Helper()
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	if err := os.WriteFile(envFile, []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{
		"SUBCONVERTER_TRUSTED_PROXIES", "SUBCONVERTER_ADMIN_PATH", "SUBCONVERTER_DEFAULT_TEMPLATE",
		"SUBCONVERTER_ADMIN_ENABLED", "SUBCONVERTER_ADMIN_USER", "SUBCONVERTER_ADMIN_SESSION_TTL",
	} {
		t.Setenv(k, "")
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	mgr, pass, err := config.Load(config.Overrides{EnvFile: envFile})
	if err != nil {
		t.Fatal(err)
	}
	return mgr, pass
}

func TestAdminRateLimitTrustedProxiesAndXFFSpoof(t *testing.T) {
	mgr, pass := newAdminTestManager(t, "", map[string]string{"SUBCONVERTER_TRUSTED_PROXIES": "10.0.0.0/8"})
	auth := NewAuthenticator(mgr)
	adminUser := mgr.Snapshot().AdminUser

	// Untrusted peer forging XFF must still be limited on its real peer IP.
	for i := 0; i < maxLoginFailures; i++ {
		_, _ = auth.Login(httptest.NewRecorder(), reqWithXFF("198.51.100.10:1000", "203.0.113."+string(rune('a'+i))), adminUser, "wrong")
	}
	r := reqWithXFF("198.51.100.10:1000", "203.0.113.250")
	if !auth.IsRateLimited(r) {
		t.Fatal("untrusted peer bypassed login rate limit via forged X-Forwarded-For")
	}
	if _, err := auth.Login(httptest.NewRecorder(), r, adminUser, pass); err != ErrRateLimited {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}

	// Trusted proxy peer: distinct forwarded client IPs get independent buckets.
	for i := 0; i < maxLoginFailures+2; i++ {
		req := reqWithXFF("10.0.0.1:2000", "198.51.100.77")
		_, err := auth.Login(httptest.NewRecorder(), req, adminUser, "wrong")
		_ = err
	}
	if !auth.IsRateLimited(reqWithXFF("10.0.0.1:2000", "198.51.100.77")) {
		t.Fatal("forwarded client via trusted proxy should be rate limited")
	}
	if auth.IsRateLimited(reqWithXFF("10.0.0.1:2000", "198.51.100.78")) {
		t.Fatal("different forwarded client via trusted proxy should not share rate bucket")
	}

	// Right-to-left skip of trusted proxies: forged leftmost entry is not the bucket key.
	for i := 0; i < maxLoginFailures; i++ {
		_, _ = auth.Login(httptest.NewRecorder(), reqWithXFF("10.0.0.1:2000", "1.2.3.4, 198.51.100.99, 10.0.0.2"), adminUser, "wrong")
	}
	if !auth.IsRateLimited(reqWithXFF("10.0.0.1:2000", "5.6.7.8, 198.51.100.99, 10.0.0.3")) {
		t.Fatal("spoofed leftmost XFF entry bypassed rate limit")
	}

	// Default empty TrustedProxies preserves RemoteAddr-only behavior.
	mgr2, _ := newAdminTestManager(t, "", nil)
	auth2 := NewAuthenticator(mgr2)
	for i := 0; i < maxLoginFailures; i++ {
		_, _ = auth2.Login(httptest.NewRecorder(), reqWithXFF("198.51.100.20:1", "10.0.0.9"), adminUser, "wrong")
	}
	if !auth2.IsRateLimited(reqWithXFF("198.51.100.20:1", "10.0.0.10")) {
		t.Fatal("default config should ignore XFF for rate limiting")
	}
}

func TestAdminLoginRateLimitMultiLineXFFCannotRotateBucket(t *testing.T) {
	mgr, pass := newAdminTestManager(t, "", map[string]string{"SUBCONVERTER_TRUSTED_PROXIES": "10.0.0.0/8"})
	auth := NewAuthenticator(mgr)
	adminUser := mgr.Snapshot().AdminUser

	// Two XFF lines from a trusted proxy: first line attacker-controlled, second line real client.
	for i := 0; i < maxLoginFailures; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/admin/login", nil)
		r.RemoteAddr = "10.0.0.1:1000"
		r.Header.Add("X-Forwarded-For", "198.51.100."+string(rune('a'+i)))
		r.Header.Add("X-Forwarded-For", "203.0.113.50")
		_, err := auth.Login(httptest.NewRecorder(), r, adminUser, "wrong")
		if err != nil && err != ErrInvalidCredential {
			t.Fatalf("unexpected login error at attempt %d: %v", i+1, err)
		}
	}

	probe := httptest.NewRequest(http.MethodPost, "/api/admin/login", nil)
	probe.RemoteAddr = "10.0.0.1:1001"
	probe.Header.Add("X-Forwarded-For", "192.0.2.200")
	probe.Header.Add("X-Forwarded-For", "203.0.113.50")
	if !auth.IsRateLimited(probe) {
		t.Fatal("changing forged first XFF line must not reset rate limit of real client")
	}
	if _, err := auth.Login(httptest.NewRecorder(), probe, adminUser, pass); err != ErrRateLimited {
		t.Fatalf("expected ErrRateLimited despite forged first XFF line, got %v", err)
	}
}

func reqWithXFF(remote, xff string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/admin/login", nil)
	r.RemoteAddr = remote
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func TestAdminSessionExpiryRotationAndSecureCookie(t *testing.T) {
	mgr, pass := newAdminTestManager(t, "", nil)
	auth := NewAuthenticator(mgr)
	r := reqWithXFF("127.0.0.1:9000", "")
	w := httptest.NewRecorder()
	exp, err := auth.Login(w, r, mgr.Snapshot().AdminUser, pass)
	if err != nil || exp.IsZero() {
		t.Fatalf("login failed: %v", err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != SessionCookieName {
		t.Fatal("session cookie not set")
	}
	if cookies[0].Secure {
		t.Fatal("cookie should not be Secure over plain HTTP")
	}
	if !cookies[0].HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}

	// X-Forwarded-Proto https sets Secure cookie (existing proxy behavior).
	r2 := reqWithXFF("127.0.0.1:9001", "")
	r2.Header.Set("X-Forwarded-Proto", "https")
	w2 := httptest.NewRecorder()
	if _, err := auth.Login(w2, r2, mgr.Snapshot().AdminUser, pass); err != nil {
		t.Fatal(err)
	}
	if c := w2.Result().Cookies()[0]; !c.Secure {
		t.Fatal("X-Forwarded-Proto=https must set Secure session cookie")
	}

	req := reqWithXFF("127.0.0.1:9000", "")
	req.AddCookie(cookies[0])
	if _, _, ok := auth.Validate(req); !ok {
		t.Fatal("session should be valid after login")
	}

	// Force expiry in store and confirm Validate rejects it.
	auth.mu.Lock()
	e := auth.sessions[cookies[0].Value]
	e.ExpiresAt = e.ExpiresAt.Add(-24 * time.Hour)
	auth.sessions[cookies[0].Value] = e
	auth.mu.Unlock()
	if _, _, ok := auth.Validate(req); ok {
		t.Fatal("expired session must not validate")
	}

	// Password reset invalidates existing sessions and rotates password.
	r3 := reqWithXFF("127.0.0.1:9002", "")
	w3 := httptest.NewRecorder()
	if _, err := auth.Login(w3, r3, mgr.Snapshot().AdminUser, pass); err != nil {
		t.Fatal(err)
	}
	rc := w3.Result().Cookies()[0]
	reqReset := reqWithXFF("127.0.0.1:9002", "")
	reqReset.AddCookie(rc)
	newPass, status := auth.ResetPassword(reqReset)
	if status != http.StatusOK || newPass == "" {
		t.Fatalf("password reset failed: %d", status)
	}
	if _, _, ok := auth.Validate(reqReset); ok {
		t.Fatal("reset must invalidate prior sessions")
	}
	if _, err := auth.Login(httptest.NewRecorder(), reqWithXFF("127.0.0.1:9003", ""), mgr.Snapshot().AdminUser, pass); err == nil {
		t.Fatal("old password must stop working after reset")
	}
}

func TestVerifyAdminPostSecurityOriginAndTrustedXFH(t *testing.T) {
	mgr, _ := newAdminTestManager(t, "", map[string]string{"SUBCONVERTER_TRUSTED_PROXIES": "10.0.0.0/8"})
	h := NewHandler(mgr, nil, nil, nil)

	cases := []struct {
		name   string
		remote string
		host   string
		origin string
		xfh    string
		sfs    string
		ct     string
		wantOK bool
	}{
		{"same origin", "127.0.0.1:1", "panel.example.com", "https://panel.example.com", "", "", "application/json", true},
		{"cross origin rejected", "127.0.0.1:1", "panel.example.com", "https://evil.example.com", "", "", "application/json", false},
		{"sec-fetch-site cross-site rejected", "127.0.0.1:1", "panel.example.com", "", "", "cross-site", "application/json", false},
		{"trusted XFH matches origin", "10.0.0.2:1", "127.0.0.1:8080", "https://panel.example.com", "panel.example.com", "", "application/json", true},
		{"trusted XFH mismatch rejected", "10.0.0.2:1", "127.0.0.1:8080", "https://evil.example.com", "panel.example.com", "", "application/json", false},
		{"untrusted XFH ignored strict host", "198.51.100.5:1", "127.0.0.1:8080", "https://panel.example.com", "panel.example.com", "", "application/json", false},
		{"untrusted XFH with matching r.Host ok", "198.51.100.5:1", "panel.example.com", "https://panel.example.com", "evil.example.com", "", "application/json", true},
		{"non json content type rejected", "127.0.0.1:1", "panel.example.com", "", "", "", "text/plain", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodPost, "http://x/api/admin/config", bytes.NewBufferString("{}"))
		r.RemoteAddr = tc.remote
		r.Host = tc.host
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		if tc.xfh != "" {
			r.Header.Set("X-Forwarded-Host", tc.xfh)
		}
		if tc.sfs != "" {
			r.Header.Set("Sec-Fetch-Site", tc.sfs)
		}
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		w := httptest.NewRecorder()
		got := h.verifyAdminPostSecurity(w, r, true)
		if got != tc.wantOK {
			t.Fatalf("%s: got %v want %v (status %d)", tc.name, got, tc.wantOK, w.Code)
		}
	}

	// Without TrustedProxies configured, even loopback peer XFH is ignored.
	mgrNo, _ := newAdminTestManager(t, "", nil)
	hNo := NewHandler(mgrNo, nil, nil, nil)
	r := httptest.NewRequest(http.MethodPost, "http://x/api/admin/config", nil)
	r.Host = "internal.local"
	r.Header.Set("Origin", "http://external.example.com")
	r.Header.Set("X-Forwarded-Host", "external.example.com")
	if hNo.verifyAdminPostSecurity(httptest.NewRecorder(), r, false) {
		t.Fatal("XFH from untrusted peer must not relax Origin comparison")
	}
}

func TestRouteLoginPathPersistFailureNoticeAndRetry(t *testing.T) {
	mgr, pass := newAdminTestManager(t, "SUBCONVERTER_LOG_LEVEL=info\n", nil)
	h := NewHandler(mgr, nil, nil, nil)

	// Make .env target unreadable as a file by replacing it with a directory.
	envPath := mgr.Snapshot().EnvFile
	if err := os.Remove(envPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(envPath, 0o700); err != nil {
		t.Fatal(err)
	}

	doLogin := func() map[string]any {
		body, _ := json.Marshal(map[string]string{"username": mgr.Snapshot().AdminUser, "password": pass})
		r := httptest.NewRequest(http.MethodPost, "/api/admin/login", bytes.NewReader(body))
		r.RemoteAddr = "127.0.0.1:7000"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("login status = %d body=%s", w.Code, w.Body.String())
		}
		var resp map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	r1 := doLogin()
	p1, ok := r1["admin_path_once"].(string)
	if !ok || p1 == "" {
		t.Fatalf("first login must include admin_path_once: %+v", r1)
	}
	if msg, ok := r1["admin_path_persist_error"].(string); !ok || msg == "" {
		t.Fatalf("persist failure must be reported in response: %+v", r1)
	}

	r2 := doLogin()
	if _, leaked := r2["admin_path_once"]; leaked {
		t.Fatalf("one-time path notice must not be shown twice: %+v", r2)
	}
	if _, stillErr := r2["admin_path_persist_error"]; !stillErr {
		t.Fatalf("retry should still report persist failure while broken: %+v", r2)
	}

	// Fix the .env target; next login retries persistence successfully without repeating notice.
	if err := os.RemoveAll(envPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("FOO=bar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r3 := doLogin()
	if _, leaked := r3["admin_path_once"]; leaked {
		t.Fatalf("notice must not repeat after recovery: %+v", r3)
	}
	if _, stillErr := r3["admin_path_persist_error"]; stillErr {
		t.Fatalf("persist retry should succeed after recovery: %+v", r3)
	}
	raw, err := os.ReadFile(envPath)
	if err != nil || !strings.Contains(string(raw), "SUBCONVERTER_ADMIN_PATH="+p1) {
		t.Fatalf("persisted env missing admin path: %q err=%v", raw, err)
	}
}
