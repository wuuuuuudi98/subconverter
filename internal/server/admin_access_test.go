package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"subconverter/internal/admin"
	"subconverter/internal/config"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/server"
)

func loginCookie(t *testing.T, env *testEnv, pw string) (string, *httptest.ResponseRecorder) {
	t.Helper()
	rec := env.do(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"`+pw+`"}`), map[string]string{"Content-Type": "application/json"})
	ck := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == admin.SessionCookieName {
			ck = c.Name + "=" + c.Value
		}
	}
	return ck, rec
}

func TestAdminAccessSecurityFlow(t *testing.T) {
	// Deliberately omit active SUBCONVERTER_ADMIN_PATH so path is random and not yet in .env.
	env := newTestEnv(t, "SUBCONVERTER_ADMIN_PATH=\nSUBCONVERTER_LOG_LEVEL=info\n")
	initPath := env.cfgMgr.Snapshot().AdminPath
	if !strings.HasPrefix(initPath, "/a-") {
		t.Fatalf("expected random initial path, got %q", initPath)
	}
	beforeEnv, _ := os.ReadFile(env.envPath)
	if strings.Contains(string(beforeEnv), "SUBCONVERTER_ADMIN_PATH=/") {
		t.Fatalf("test precondition failed: active AdminPath already in .env:\n%s", beforeEnv)
	}

	idx := env.do(http.MethodGet, "/", nil, nil)
	if strings.Contains(idx.Body.String(), `href="/admin"`) {
		t.Error("index page still exposes admin button link")
	}
	page := env.do(http.MethodGet, initPath, nil, nil)
	if page.Code != http.StatusOK || strings.Contains(page.Body.String(), `value="admin"`) {
		t.Errorf("admin page status=%d or still prefills admin username", page.Code)
	}
	if rec := env.do(http.MethodGet, "/admin", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("default /admin should not serve when random path active, got %d", rec.Code)
	}

	cookieHdr, r1 := loginCookie(t, env, env.password)
	if r1.Code != http.StatusOK {
		t.Fatalf("first login failed: %d %s", r1.Code, r1.Body.String())
	}
	var body1 map[string]any
	_ = json.Unmarshal(r1.Body.Bytes(), &body1)
	if body1["admin_path_once"] != initPath {
		t.Errorf("first login admin_path_once = %v, want %s", body1["admin_path_once"], initPath)
	}
	envBytes, _ := os.ReadFile(env.envPath)
	if !strings.Contains(string(envBytes), "SUBCONVERTER_ADMIN_PATH="+initPath) {
		t.Errorf("first login did not persist random AdminPath to .env:\n%s", envBytes)
	}

	_, r2 := loginCookie(t, env, env.password)
	var body2 map[string]any
	_ = json.Unmarshal(r2.Body.Bytes(), &body2)
	if _, ok := body2["admin_path_once"]; ok {
		t.Errorf("second login must not return admin_path_once, got %v", body2["admin_path_once"])
	}

	// Simulate process restart: persisted path must stay fixed and not be announced again.
	m2, pw2, err := config.Load(config.Overrides{EnvFile: env.envPath, LogDir: env.cfgMgr.Snapshot().LogDir})
	if err != nil || m2.Snapshot().AdminPath != initPath {
		t.Fatalf("restart did not keep fixed path: got %q err=%v", m2.Snapshot().AdminPath, err)
	}
	if pw2 == "" {
		t.Fatal("expected regenerated startup password on restart")
	}

	change := env.do(http.MethodPost, "/api/admin/path", []byte(`{"path":"new-secret-entry"}`), map[string]string{
		"Content-Type": "application/json", "Cookie": cookieHdr,
	})
	if change.Code != http.StatusOK {
		t.Fatalf("POST /api/admin/path status=%d body=%s", change.Code, change.Body.String())
	}
	var changeBody map[string]any
	_ = json.Unmarshal(change.Body.Bytes(), &changeBody)
	if changeBody["admin_path"] != "/new-secret-entry" || changeBody["persisted"] != true {
		t.Errorf("unexpected change response: %v", changeBody)
	}
	if rec := env.do(http.MethodGet, "/new-secret-entry", nil, nil); rec.Code != http.StatusOK {
		t.Errorf("new admin path status=%d, want 200", rec.Code)
	}
	if rec := env.do(http.MethodGet, initPath, nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("old admin path status=%d after change, want 404", rec.Code)
	}

	// Security checks on new endpoints.
	if rec := env.do(http.MethodPost, "/api/admin/path", []byte(`{"path":"/x"}`), map[string]string{"Content-Type": "application/json"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauth /api/admin/path = %d, want 401", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/admin/password-reset", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("unauth password-reset = %d, want 401", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/admin/password-reset", nil, map[string]string{
		"Cookie": cookieHdr, "Origin": "http://evil.example", "Content-Type": "application/json",
	}); rec.Code != http.StatusForbidden {
		t.Errorf("cross-origin password-reset = %d, want 403", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/admin/path", []byte(`path=/x`), map[string]string{
		"Cookie": cookieHdr, "Content-Type": "text/plain",
	}); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain /api/admin/path = %d, want 415", rec.Code)
	}
	if rec := env.do(http.MethodPost, "/api/admin/path", []byte(`{"path":"/api"}`), map[string]string{"Cookie": cookieHdr, "Content-Type": "application/json"}); rec.Code != http.StatusBadRequest {
		t.Errorf("reserved /api path = %d, want 400", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/api/admin/path", nil, map[string]string{"Cookie": cookieHdr}); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /api/admin/path = %d, want 405", rec.Code)
	}

	reset := env.do(http.MethodPost, "/api/admin/password-reset", nil, map[string]string{"Cookie": cookieHdr})
	if reset.Code != http.StatusOK {
		t.Fatalf("password-reset status=%d body=%s", reset.Code, reset.Body.String())
	}
	var resetBody map[string]any
	_ = json.Unmarshal(reset.Body.Bytes(), &resetBody)
	newPass, _ := resetBody["password"].(string)
	if len(newPass) != 24 || newPass == env.password {
		t.Fatalf("invalid new password in reset response")
	}
	if afterResetSession := env.do(http.MethodGet, "/api/admin/session", nil, map[string]string{"Cookie": cookieHdr}); afterResetSession.Code != http.StatusUnauthorized {
		t.Errorf("session after password reset status=%d, want 401", afterResetSession.Code)
	}
	if _, rOld := loginCookie(t, env, env.password); rOld.Code != http.StatusUnauthorized {
		t.Errorf("login with old password status=%d, want 401", rOld.Code)
	}
	if _, rNew := loginCookie(t, env, newPass); rNew.Code != http.StatusOK {
		t.Errorf("login with new password status=%d, want 200", rNew.Code)
	}
}

func TestAdminDefaultRandomPathRoutingAndPersistFailure(t *testing.T) {
	t.Setenv("SUBCONVERTER_ADMIN_PATH", "")
	dir := t.TempDir()
	// EnvFile parent dir does not exist -> Load succeeds, but writing .env will fail.
	envPath := filepath.Join(dir, "missing-dir", ".env")
	cfgMgr, _, err := config.Load(config.Overrides{EnvFile: envPath})
	if err != nil {
		t.Fatal(err)
	}
	p := cfgMgr.Snapshot().AdminPath
	if cfgMgr.Snapshot().AdminPath == "/admin" || !strings.HasPrefix(p, "/a-") {
		t.Fatalf("expected random admin path, got %q", p)
	}
	logMgr, err := logging.New(logging.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer logMgr.Close()
	rt := server.NewRouter(cfgMgr, logMgr, metrics.New())
	doReq := func(method, target string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, req)
		return rec
	}
	rec := doReq(http.MethodGet, p, nil, nil)
	if rec.Code != http.StatusOK {
		t.Errorf("random admin path %q status=%d", p, rec.Code)
	}
	loginRec := doReq(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"`+cfgMgr.AdminPassword()+`"}`), map[string]string{"Content-Type": "application/json"})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("first login with unpersistable env must still succeed, got %d", loginRec.Code)
	}
	ck := ""
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == admin.SessionCookieName {
			ck = c.Name + "=" + c.Value
		}
	}
	upd := doReq(http.MethodPost, "/api/admin/path", []byte(`{"path":"/fallback-ok"}`), map[string]string{"Content-Type": "application/json", "Cookie": ck})
	var out map[string]any
	_ = json.Unmarshal(upd.Body.Bytes(), &out)
	if upd.Code != http.StatusOK || out["persisted"] != false || out["warning"] == nil {
		t.Errorf("persist-failure response: code=%d body=%v", upd.Code, out)
	}
	if r := doReq(http.MethodGet, "/fallback-ok", nil, nil); r.Code != http.StatusOK {
		t.Errorf("in-memory path after failed persist status=%d, want 200", r.Code)
	}
}

func TestConcurrentLoginAndResetAtomicity(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_ADMIN_PATH=/atomic-test\n")
	ck, lr := loginCookie(t, env, env.password)
	if lr.Code != http.StatusOK {
		t.Fatal("initial login failed")
	}
	// Two concurrent resets with the same session cookie: exactly one may succeed.
	var wg sync.WaitGroup
	codes := make(chan int, 2)
	passes := make(chan string, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := env.do(http.MethodPost, "/api/admin/password-reset", nil, map[string]string{"Cookie": ck})
			codes <- rec.Code
			if rec.Code == http.StatusOK {
				var rb map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &rb)
				passes <- rb["password"].(string)
			}
		}()
	}
	wg.Wait()
	close(codes)
	close(passes)
	okCount, unauthorizedCount := 0, 0
	for c := range codes {
		if c == http.StatusOK {
			okCount++
		} else if c == http.StatusUnauthorized {
			unauthorizedCount++
		}
	}
	if okCount != 1 || unauthorizedCount != 1 {
		t.Fatalf("concurrent double reset codes: ok=%d unauth=%d, want 1/1", okCount, unauthorizedCount)
	}

	// Hammer concurrent old-password logins via HTTP while resetting via HTTP; after initial reset,
	// old password must never authenticate. Use distinct RemoteAddrs so worker rate limits
	// do not affect the sequential reset flow on the default client IP.
	stop := make(chan struct{})
	var workers sync.WaitGroup
	for i := 0; i < 4; i++ {
		workers.Add(1)
		go func(id int) {
			defer workers.Done()
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
					// Vary source IP per attempt so login rate limit never kicks in and every
					// attempt genuinely exercises password comparison under the auth lock.
					remoteIP := fmt.Sprintf("10.%d.%d.%d:12345", id, (n/256)%256, n%256)
					req := httptest.NewRequest(http.MethodPost, "/api/admin/login", bytes.NewBufferString(`{"username":"admin","password":"`+env.password+`"}`))
					req.Header.Set("Content-Type", "application/json")
					req.RemoteAddr = remoteIP
					rec := httptest.NewRecorder()
					env.router.ServeHTTP(rec, req)
					if rec.Code == http.StatusOK {
						t.Errorf("old password unexpectedly authenticated after initial reset")
						return
					}
				}
			}
		}(i)
	}
	curPass := <-passes
	for i := 0; i < 15; i++ {
		curCk, lr := loginCookie(t, env, curPass)
		if lr.Code != http.StatusOK {
			t.Errorf("login with current password failed during sequential resets: %d", lr.Code)
			break
		}
		rr := env.do(http.MethodPost, "/api/admin/password-reset", nil, map[string]string{"Cookie": curCk})
		if rr.Code != http.StatusOK {
			t.Errorf("sequential reset failed: %d", rr.Code)
			break
		}
		var rb map[string]any
		_ = json.Unmarshal(rr.Body.Bytes(), &rb)
		curPass = rb["password"].(string)
	}
	close(stop)
	workers.Wait()
	if _, rNew := loginCookie(t, env, curPass); rNew.Code != http.StatusOK {
		t.Errorf("final password login failed: %d", rNew.Code)
	}
}
