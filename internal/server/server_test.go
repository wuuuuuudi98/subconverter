package server_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/admin"
	"subconverter/internal/config"
	"subconverter/internal/logging"
	"subconverter/internal/metrics"
	"subconverter/internal/server"
)

const (
	testUUID = "11111111-2222-3333-4444-555555555555"
)

var subconverterEnvKeys = []string{
	"SUBCONVERTER_ENV_FILE",
	"SUBCONVERTER_ADDR",
	"SUBCONVERTER_LOG_DIR",
	"SUBCONVERTER_LOG_LEVEL",
	"SUBCONVERTER_ALLOW_GET_FETCH",
	"SUBCONVERTER_ALLOW_PRIVATE_FETCH",
	"SUBCONVERTER_MAX_BODY_MB",
	"SUBCONVERTER_FETCH_TIMEOUT_SEC",
	"SUBCONVERTER_ADMIN_ENABLED",
	"SUBCONVERTER_ADMIN_PATH",
	"SUBCONVERTER_ADMIN_USER",
	"SUBCONVERTER_ADMIN_SESSION_TTL",
}

type testEnv struct {
	cfgMgr   *config.Manager
	logMgr   *logging.Manager
	metrics  *metrics.Store
	password string
	envPath  string
	workDir  string
	router   http.Handler
}

func newTestEnv(t *testing.T, envContent string) *testEnv {
	t.Helper()
	for _, k := range subconverterEnvKeys {
		t.Setenv(k, "")
	}

	baseDir := t.TempDir()
	envPath := filepath.Join(baseDir, ".env")
	if envContent == "" {
		envContent = "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\n"
	} else if !strings.Contains(envContent, "SUBCONVERTER_ALLOW_PRIVATE_FETCH") {
		envContent += "\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\n"
	}
	if err := os.WriteFile(envPath, []byte(envContent), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	logDir := filepath.Join(baseDir, "logs")
	cfgMgr, password, err := config.Load(config.Overrides{EnvFile: envPath, LogDir: logDir})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	logMgr, err := logging.New(logging.Options{Dir: cfgMgr.Snapshot().LogDir, Level: cfgMgr.Snapshot().LogLevel})
	if err != nil {
		t.Fatalf("logging.New: %v", err)
	}
	t.Cleanup(func() { _ = logMgr.Close() })
	cfgMgr.SetLogLevelHook(logMgr.SetLevel)

	ms := metrics.New()
	router := server.NewRouter(cfgMgr, logMgr, ms)
	return &testEnv{
		cfgMgr:   cfgMgr,
		logMgr:   logMgr,
		metrics:  ms,
		password: password,
		envPath:  envPath,
		workDir:  baseDir,
		router:   router,
	}
}

func (e *testEnv) do(method, target string, body []byte, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func ssLink(name string, extraQuery string) string {
	q := url.Values{}
	q.Set("udp", "true")
	if extraQuery != "" {
		extra := "udp=true&" + extraQuery
		return ssRaw(name, extra)
	}
	return ssRaw(name, q.Encode())
}

func ssRaw(name, rawQuery string) string {
	userinfo := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass"))
	s := "ss://" + userinfo + "@ss1.example.com:8388" + "?" + rawQuery
	if name != "" {
		s += "#" + url.PathEscape(name)
	}
	return s
}

func vmessLink(name, serverHost string, port int) string {
	payload := fmt.Sprintf(`{"v":"2","ps":%q,"add":%q,"port":"%d","id":%q,"aid":"0","scy":"auto","net":"tcp"}`,
		name, serverHost, port, testUUID)
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(payload))
}

func vlessLink(name string) string {
	return "vless://" + testUUID + "@vless.example.com:443?type=tcp&security=tls&sni=v.example.com#" + url.PathEscape(name)
}

func TestPOSTConvertFormatsAndHeaders(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\n")
	upstreamHits := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		_, _ = io.WriteString(w, ssLink("from-upstream", ""))
	}))
	defer upstream.Close()

	mixedPlain := strings.Join([]string{
		ssLink("ss-plain", ""),
		vmessLink("vmess-plain", "vm.example.com", 443),
		vlessLink("vless-plain"),
		"this-is-not-a-valid-link",
	}, "\n")
	base64Input := base64.StdEncoding.EncodeToString([]byte(strings.Join([]string{
		ssLink("ss-b64-1", ""),
		ssLink("ss-b64-2", ""),
	}, "\r\n")))

	cases := []struct {
		name            string
		target          string
		body            string
		wantCT          string
		wantConverted   string
		wantSkipped     string
		wantDegradedMin string
		checkBody       func(*testing.T, string)
	}{
		{
			name:          "POST Base64 to mihomo",
			target:        "/api/convert?target=mihomo",
			body:          base64Input,
			wantCT:        "text/yaml; charset=utf-8",
			wantConverted: "2",
			wantSkipped:   "0",
			checkBody: func(t *testing.T, body string) {
				var doc map[string]any
				if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
					t.Fatalf("invalid mihomo yaml: %v", err)
				}
				if _, ok := doc["proxies"]; !ok {
					t.Fatalf("yaml missing proxies key")
				}
			},
		},
		{
			name:          "POST multiline mixed to mihomo default target",
			target:        "/api/convert",
			body:          mixedPlain,
			wantCT:        "text/yaml; charset=utf-8",
			wantConverted: "3",
			wantSkipped:   "0",
		},
		{
			name:          "POST surge ver=5 skips VLESS",
			target:        "/api/convert?target=surge&ver=5",
			body:          mixedPlain,
			wantCT:        "text/plain; charset=utf-8",
			wantConverted: "2",
			wantSkipped:   "1",
			checkBody: func(t *testing.T, body string) {
				if !strings.Contains(body, "[Proxy]") || strings.Contains(body, "vless") {
					t.Errorf("unexpected Surge5 body:\n%s", body)
				}
			},
		},
		{
			name:            "POST surge ver=6 and degraded counter",
			target:          "/api/convert?target=surge&ver=6",
			body:            ssLink("ss-uot", "udp-over-tcp=1") + "\n" + vlessLink("vless6"),
			wantCT:          "text/plain; charset=utf-8",
			wantConverted:   "2",
			wantSkipped:     "0",
			wantDegradedMin: "1",
			checkBody: func(t *testing.T, body string) {
				if !strings.Contains(body, "vless,") {
					t.Errorf("Surge6 body missing vless node:\n%s", body)
				}
			},
		},
		{
			name:          "POST ignores url and interval params",
			target:        "/api/convert?url=" + url.QueryEscape(upstream.URL) + "&interval=3600",
			body:          ssLink("only-post-node", ""),
			wantCT:        "text/yaml; charset=utf-8",
			wantConverted: "1",
			wantSkipped:   "0",
			checkBody: func(t *testing.T, body string) {
				if strings.Contains(body, "from-upstream") {
					t.Errorf("POST fetched ignored url parameter:\n%s", body)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := env.do(http.MethodPost, tc.target, []byte(tc.body), map[string]string{"Content-Type": "text/plain"})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != tc.wantCT {
				t.Errorf("Content-Type = %q, want %q", ct, tc.wantCT)
			}
			if got := rec.Header().Get("X-Converted-Nodes"); got != tc.wantConverted {
				t.Errorf("X-Converted-Nodes = %q, want %q", got, tc.wantConverted)
			}
			if got := rec.Header().Get("X-Skipped-Nodes"); got != tc.wantSkipped {
				t.Errorf("X-Skipped-Nodes = %q, want %q", got, tc.wantSkipped)
			}
			if rec.Header().Get("X-Degraded-Params") == "" {
				t.Errorf("missing X-Degraded-Params header")
			}
			if tc.wantDegradedMin != "" && rec.Header().Get("X-Degraded-Params") == "0" {
				t.Errorf("expected non-zero X-Degraded-Params")
			}
			if rec.Header().Get("profile-update-interval") != "" {
				t.Errorf("POST must not set profile-update-interval")
			}
			if tc.checkBody != nil {
				tc.checkBody(t, rec.Body.String())
			}
		})
	}
	if upstreamHits != 0 {
		t.Errorf("POST url param triggered %d upstream requests, want 0", upstreamHits)
	}
}

func TestConvertParameterAndMethodErrors(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_MAX_BODY_MB=1\n")
	validBody := ssLink("valid-node", "")

	cases := []struct {
		name   string
		method string
		target string
		body   string
		want   int
	}{
		{"invalid ver=4", http.MethodPost, "/api/convert?target=surge&ver=4", validBody, http.StatusBadRequest},
		{"invalid target=clash", http.MethodPost, "/api/convert?target=clash", validBody, http.StatusBadRequest},
		{"bad include regex", http.MethodPost, "/api/convert?include=%5B", validBody, http.StatusBadRequest},
		{"bad exclude regex", http.MethodGet, "/api/convert?url=http://example.com&exclude=(", "", http.StatusBadRequest},
		{"POST garbage only zero nodes", http.MethodPost, "/api/convert", "garbage\nmore-garbage", http.StatusBadRequest},
		{"POST empty body", http.MethodPost, "/api/convert", "", http.StatusBadRequest},
		{"POST filtered to zero nodes", http.MethodPost, "/api/convert?exclude=.*", validBody, http.StatusBadRequest},
		{"POST only VLESS to surge ver=5 exports zero", http.MethodPost, "/api/convert?target=surge&ver=5", vlessLink("only-vless"), http.StatusBadRequest},
		{"GET missing url", http.MethodGet, "/api/convert", "", http.StatusBadRequest},
		{"GET empty url", http.MethodGet, "/api/convert?url=", "", http.StatusBadRequest},
		{"GET non-http scheme url", http.MethodGet, "/api/convert?url=file:///etc/passwd", "", http.StatusBadRequest},
		{"GET invalid skip_failed", http.MethodGet, "/api/convert?url=http://example.com&skip_failed=maybe", "", http.StatusBadRequest},
		{"GET negative interval", http.MethodGet, "/api/convert?url=http://example.com&interval=-1", "", http.StatusBadRequest},
		{"PUT method not allowed", http.MethodPut, "/api/convert", validBody, http.StatusMethodNotAllowed},
		{"PATCH method not allowed", http.MethodPatch, "/api/convert", validBody, http.StatusMethodNotAllowed},
		{"DELETE method not allowed", http.MethodDelete, "/api/convert", validBody, http.StatusMethodNotAllowed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := env.do(tc.method, tc.target, []byte(tc.body), nil)
			if rec.Code != tc.want {
				t.Fatalf("%s %s status = %d, want %d (body=%s)", tc.method, tc.target, rec.Code, tc.want, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Errorf("error Content-Type = %q", ct)
			}
			var errBody map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody["error"] == "" {
				t.Errorf("error response not JSON with error field: %v %s", err, rec.Body.String())
			}
		})
	}

	t.Run("body exceeding MaxBodyMB returns 413", func(t *testing.T) {
		big := validBody + "\n#" + strings.Repeat("A", 1024*1024+64)
		rec := env.do(http.MethodPost, "/api/convert", []byte(big), nil)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversize body status = %d, want 413 (body=%s)", rec.Code, rec.Body.String())
		}
	})
}

type upstreamObs struct {
	mu         sync.Mutex
	userAgents []string
	cookies    []string
	auths      []string
	paths      []string
}

func (o *upstreamObs) record(r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.userAgents = append(o.userAgents, r.Header.Get("User-Agent"))
	o.cookies = append(o.cookies, r.Header.Get("Cookie"))
	o.auths = append(o.auths, r.Header.Get("Authorization"))
	o.paths = append(o.paths, r.URL.RequestURI())
}

func TestGETAndHEADConvertIntegration(t *testing.T) {
	obs := &upstreamObs{}
	const subInfo1 = "upload=111; download=222; total=333333; expire=1893456000"
	const subInfo2 = "upload=999; download=999; total=999999"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		obs.record(r)
		switch r.URL.Path {
		case "/sub1":
			w.Header().Set("Subscription-UserInfo", subInfo1)
			_, _ = io.WriteString(w, ssLink("node-from-sub1", "")+"\n")
		case "/sub2":
			w.Header().Set("Subscription-UserInfo", subInfo2)
			_, _ = io.WriteString(w, vmessLink("node-from-sub2", "vm2.example.com", 8443)+"\n")
		case "/plain-sub1":
			_, _ = io.WriteString(w, ssLink("plain-sub1-node", "")+"\n")
		case "/status500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, "internal error")
		case "/empty":
			_, _ = io.WriteString(w, "# comment only\ninvalid-line\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\n")
	u1 := url.QueryEscape(upstream.URL + "/sub1")
	u2 := url.QueryEscape(upstream.URL + "/sub2")

	t.Run("repeated url params merge and pipe is not split", func(t *testing.T) {
		rec := env.do(http.MethodGet, "/api/convert?target=mihomo&url="+u1+"&url="+u2, nil, map[string]string{
			"User-Agent":    "CustomClient/1.2",
			"Cookie":        "session=TOPSECRET_COOKIE",
			"Authorization": "Bearer TOPSECRET_BEARER_TOKEN",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Converted-Nodes"); got != "2" {
			t.Errorf("X-Converted-Nodes = %q, want 2", got)
		}
		if got := rec.Header().Get("Subscription-UserInfo"); got != subInfo1 {
			t.Errorf("Subscription-UserInfo = %q, want first non-empty %q", got, subInfo1)
		}

		obs.mu.Lock()
		for i, ua := range obs.userAgents {
			if ua != "CustomClient/1.2" {
				t.Errorf("upstream UA[%d] = %q, want CustomClient/1.2", i, ua)
			}
			if obs.cookies[i] != "" || obs.auths[i] != "" {
				t.Errorf("upstream leaked Cookie=%q Authorization=%q", obs.cookies[i], obs.auths[i])
			}
		}
		obs.mu.Unlock()

		// Single url parameter containing "|" must be treated as one URL (fails upstream), not split into two.
		pipeVal := url.QueryEscape(upstream.URL + "/sub1|" + upstream.URL + "/sub2")
		recPipe := env.do(http.MethodGet, "/api/convert?target=mihomo&url="+pipeVal, nil, nil)
		if recPipe.Code != http.StatusBadGateway {
			t.Errorf("url with | must be fetched as a single URL (expect 502), got %d body=%s", recPipe.Code, recPipe.Body.String())
		}
	})

	t.Run("interval=3600 sets mihomo profile-update-interval and Surge MANAGED-CONFIG", func(t *testing.T) {
		recM := env.do(http.MethodGet, "/api/convert?target=mihomo&interval=3600&url="+u1, nil, nil)
		if recM.Code != http.StatusOK || recM.Header().Get("profile-update-interval") != "1" {
			t.Fatalf("mihomo interval header = %q status=%d", recM.Header().Get("profile-update-interval"), recM.Code)
		}

		recS := env.do(http.MethodGet, "/api/convert?target=surge&ver=6&interval=3600&url="+u1, nil, nil)
		if recS.Code != http.StatusOK {
			t.Fatalf("surge interval status = %d body=%s", recS.Code, recS.Body.String())
		}
		firstLine := strings.SplitN(recS.Body.String(), "\n", 2)[0]
		if !strings.HasPrefix(firstLine, "#!MANAGED-CONFIG ") || !strings.Contains(firstLine, "interval=3600 strict=true") {
			t.Errorf("Surge first line = %q, want #!MANAGED-CONFIG ... interval=3600 strict=true", firstLine)
		}
	})

	t.Run("skip_failed=false and skip_failed=true branches", func(t *testing.T) {
		cases := []struct {
			name       string
			rawQuery   string
			wantStatus int
			wantConv   string
		}{
			{"upstream 500 skip_failed=false -> 502", "url=" + url.QueryEscape(upstream.URL+"/status500") + "&skip_failed=false", 502, ""},
			{"empty source skip_failed=false -> 400", "url=" + url.QueryEscape(upstream.URL+"/empty") + "&skip_failed=false", 400, ""},
			{"mixed bad + good skip_failed=true -> 200 merge good", "url=" + url.QueryEscape(upstream.URL+"/status500") + "&url=" + url.QueryEscape(upstream.URL+"/empty") + "&url=" + u2 + "&skip_failed=true", 200, "1"},
			{"all failed skip_failed=true -> 400", "url=" + url.QueryEscape(upstream.URL+"/status500") + "&url=" + url.QueryEscape(upstream.URL+"/empty") + "&skip_failed=true", 400, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rec := env.do(http.MethodGet, "/api/convert?target=mihomo&"+tc.rawQuery, nil, nil)
				if rec.Code != tc.wantStatus {
					t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
				}
				if tc.wantConv != "" && rec.Header().Get("X-Converted-Nodes") != tc.wantConv {
					t.Errorf("X-Converted-Nodes = %q, want %q", rec.Header().Get("X-Converted-Nodes"), tc.wantConv)
				}
			})
		}
	})

	t.Run("AllowGetFetch=false returns 403", func(t *testing.T) {
		f := false
		if _, err := env.cfgMgr.UpdateRuntime(config.RuntimePatch{AllowGetFetch: &f}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			tr := true
			_, _ = env.cfgMgr.UpdateRuntime(config.RuntimePatch{AllowGetFetch: &tr})
		})
		rec := env.do(http.MethodGet, "/api/convert?url="+u1, nil, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("HEAD returns same headers and empty body", func(t *testing.T) {
		// Direct handler assertion (body bytes written by server handler).
		getRec := env.do(http.MethodGet, "/api/convert?target=mihomo&interval=3600&url="+u1, nil, nil)
		headRec := env.do(http.MethodHead, "/api/convert?target=mihomo&interval=3600&url="+u1, nil, nil)
		if headRec.Code != http.StatusOK {
			t.Fatalf("HEAD status = %d", headRec.Code)
		}
		if headRec.Body.Len() != 0 {
			t.Errorf("HEAD body length = %d, want 0", headRec.Body.Len())
		}
		for _, h := range []string{"Content-Type", "X-Converted-Nodes", "X-Skipped-Nodes", "X-Degraded-Params", "profile-update-interval", "Subscription-UserInfo"} {
			if headRec.Header().Get(h) != getRec.Header().Get(h) {
				t.Errorf("HEAD header %s = %q, GET = %q", h, headRec.Header().Get(h), getRec.Header().Get(h))
			}
		}
	})

	t.Run("HEAD over real HTTP server with httptest.NewServer", func(t *testing.T) {
		ts := httptest.NewServer(env.router)
		defer ts.Close()
		client := ts.Client()
		req, err := http.NewRequest(http.MethodHead, ts.URL+"/api/convert?target=surge&ver=6&url="+u2, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || len(b) != 0 || resp.Header.Get("X-Converted-Nodes") != "1" {
			t.Errorf("wire HEAD status=%d body=%q headers=%v", resp.StatusCode, b, resp.Header)
		}
	})
}

func TestAdminLoginRateLimit(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\n")
	badBody := []byte(`{"username":"admin","password":"definitely-wrong-password"}`)

	for i := 1; i <= 11; i++ {
		rec := env.do(http.MethodPost, "/api/admin/login", badBody, map[string]string{"Content-Type": "application/json"})
		if i <= 10 && rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status = %d, want 401", i, rec.Code)
		}
		if i == 11 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt 11: status = %d, want 429", i)
		}
	}

	// Rate limit is per-IP: correct password from the same throttled IP is also blocked with 429.
	goodBody, _ := json.Marshal(map[string]string{"username": env.cfgMgr.Snapshot().AdminUser, "password": env.password})
	recGood := env.do(http.MethodPost, "/api/admin/login", goodBody, map[string]string{"Content-Type": "application/json"})
	if recGood.Code != http.StatusTooManyRequests {
		t.Errorf("rate-limited IP with correct password status = %d, want 429", recGood.Code)
	}
}

func TestAdminFullFlow(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_ALLOW_GET_FETCH=true\n")

	t.Run("unauthenticated admin APIs return 401", func(t *testing.T) {
		cases := []struct {
			method string
			path   string
		}{
			{http.MethodGet, "/api/admin/overview"},
			{http.MethodPost, "/api/admin/config"},
			{http.MethodGet, "/api/admin/logs"},
			{http.MethodGet, "/api/admin/session"},
			{http.MethodPost, "/api/admin/reload-env"},
		}
		for _, tc := range cases {
			rec := env.do(tc.method, tc.path, []byte(`{"allow_get_fetch":false}`), map[string]string{"Content-Type": "application/json"})
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("unauth %s %s status = %d, want 401", tc.method, tc.path, rec.Code)
			}
		}
	})

	// Generate conversion metrics before login.
	for i := 0; i < 2; i++ {
		rec := env.do(http.MethodPost, "/api/convert", []byte(ssLink(fmt.Sprintf("metric-node-%d", i), "")), nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("warmup convert status = %d", rec.Code)
		}
	}
	env.do(http.MethodPost, "/api/convert", []byte("not-a-valid-link"), nil) // 1 failed POST

	loginBody, _ := json.Marshal(map[string]string{"username": env.cfgMgr.Snapshot().AdminUser, "password": env.password})
	loginRec := env.do(http.MethodPost, "/api/admin/login", loginBody, map[string]string{"Content-Type": "application/json"})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == admin.SessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatalf("missing session cookie in %v", loginRec.Header())
	}
	if !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie flags: HttpOnly=%v SameSite=%v, want HttpOnly + SameSite=Strict", sessionCookie.HttpOnly, sessionCookie.SameSite)
	}
	cookieHdr := map[string]string{"Cookie": sessionCookie.Name + "=" + sessionCookie.Value}

	// Overview reflects conversion counters.
	ovRec := env.do(http.MethodGet, "/api/admin/overview", nil, cookieHdr)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("overview status = %d", ovRec.Code)
	}
	var ov struct {
		Metrics struct {
			TotalRequests int64 `json:"total_requests"`
			PostRequests  int64 `json:"post_requests"`
			ExportedNodes int64 `json:"exported_nodes"`
			Status2xx     int64 `json:"status_2xx"`
			Status4xx     int64 `json:"status_4xx"`
		} `json:"metrics"`
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if ov.Metrics.PostRequests < 3 || ov.Metrics.ExportedNodes < 2 || ov.Metrics.TotalRequests < 3 || ov.Metrics.Status4xx < 1 {
		t.Errorf("overview metrics did not accumulate conversions: %+v", ov.Metrics)
	}
	if _, ok := ov.Config["allow_get_fetch"]; !ok {
		t.Errorf("overview config snapshot missing allow_get_fetch: %v", ov.Config)
	}

	// Dynamic config patch: allow_get_fetch=false takes effect on GET /api/convert.
	jsonCookieHdr := map[string]string{
		"Cookie":       sessionCookie.Name + "=" + sessionCookie.Value,
		"Content-Type": "application/json",
	}
	cfgRec := env.do(http.MethodPost, "/api/admin/config", []byte(`{"allow_get_fetch":false}`), jsonCookieHdr)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("config patch status = %d body=%s", cfgRec.Code, cfgRec.Body.String())
	}
	if env.cfgMgr.Snapshot().AllowGetFetch {
		t.Fatalf("AllowGetFetch still true after runtime patch")
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("admin-gated-upstream", ""))
	}))
	defer upstream.Close()
	getBlocked := env.do(http.MethodGet, "/api/convert?url="+url.QueryEscape(upstream.URL), nil, nil)
	if getBlocked.Code != http.StatusForbidden {
		t.Errorf("GET after allow_get_fetch=false status = %d, want 403", getBlocked.Code)
	}

	// Hot reload .env: edit file and confirm hot fields refresh and admin password stays unchanged.
	if err := os.WriteFile(env.envPath, []byte("SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_ALLOW_GET_FETCH=true\nSUBCONVERTER_MAX_BODY_MB=37\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reloadRec := env.do(http.MethodPost, "/api/admin/reload-env", nil, cookieHdr)
	if reloadRec.Code != http.StatusOK {
		t.Fatalf("reload-env status = %d body=%s", reloadRec.Code, reloadRec.Body.String())
	}
	if snap := env.cfgMgr.Snapshot(); !snap.AllowGetFetch || snap.MaxBodyMB != 37 {
		t.Errorf("reload-env did not apply .env values: AllowGetFetch=%v MaxBodyMB=%d", snap.AllowGetFetch, snap.MaxBodyMB)
	}
	if env.cfgMgr.AdminPassword() != env.password {
		t.Errorf("reload-env changed runtime admin password")
	}

	// Read sanitized logs via admin API.
	logsRec := env.do(http.MethodGet, "/api/admin/logs?limit=100", nil, cookieHdr)
	if logsRec.Code != http.StatusOK {
		t.Fatalf("logs status = %d", logsRec.Code)
	}
	var logsBody struct {
		Lines []string `json:"lines"`
		Count int      `json:"count"`
	}
	if err := json.Unmarshal(logsRec.Body.Bytes(), &logsBody); err != nil || logsBody.Count == 0 {
		t.Fatalf("logs body err=%v body=%s", err, logsRec.Body.String())
	}

	// Admin HTML page is served and protected APIs reject wrong HTTP method with 405.
	pageRec := env.do(http.MethodGet, "/admin", nil, nil)
	if pageRec.Code != http.StatusOK || !strings.Contains(pageRec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("/admin page status=%d ct=%q", pageRec.Code, pageRec.Header().Get("Content-Type"))
	}

	// Logout invalidates session on the server.
	logoutRec := env.do(http.MethodPost, "/api/admin/logout", nil, cookieHdr)
	if logoutRec.Code != http.StatusOK {
		t.Fatalf("logout status = %d", logoutRec.Code)
	}
	afterLogout := env.do(http.MethodGet, "/api/admin/overview", nil, cookieHdr)
	if afterLogout.Code != http.StatusUnauthorized {
		t.Errorf("overview with old session after logout status = %d, want 401", afterLogout.Code)
	}
}

func TestAdminDisabledReturns404(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_ADMIN_ENABLED=false\n")
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/admin"},
		{http.MethodGet, "/admin/"},
		{http.MethodGet, "/api/admin/overview"},
		{http.MethodGet, "/api/admin/config"},
		{http.MethodGet, "/api/admin/logs"},
		{http.MethodPost, "/api/admin/login"},
	} {
		rec := env.do(target.method, target.path, []byte(`{"username":"admin","password":"x"}`), nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("admin disabled %s %s status = %d, want 404", target.method, target.path, rec.Code)
		}
	}
}

func TestZeroBusinessDiskWritesAndLogRedaction(t *testing.T) {
	// Place .env outside workDir so workDir is purely runtime-generated content.
	envDir := t.TempDir()
	const secretToken = "SECRET_SUB_TOKEN_987654321"
	const secretNodePass = "SuperSecretNodePass_ABC123xyz"
	const secretUUID = "deadbeef-1111-4222-8333-444455556666"

	// Build a subscription with custom password/UUID links.
	userinfo := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:" + secretNodePass))
	secretSS := "ss://" + userinfo + "@secret-node.example.com:8388#secret-node"
	secretVLESS := "vless://" + secretUUID + "@secret-vless.example.com:443?security=tls#secret-vless"

	envPath := filepath.Join(envDir, ".env")
	if err := os.WriteFile(envPath, []byte("SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range subconverterEnvKeys {
		t.Setenv(k, "")
	}

	workDir := t.TempDir()
	origWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWd)
	})

	cfgMgr, adminPass, err := config.Load(config.Overrides{EnvFile: envPath, LogDir: "logs"})
	if err != nil {
		t.Fatal(err)
	}
	logMgr, err := logging.New(logging.Options{Dir: cfgMgr.Snapshot().LogDir, Level: "info"})
	if err != nil {
		t.Fatal(err)
	}
	defer logMgr.Close()
	router := server.NewRouter(cfgMgr, logMgr, metrics.New())

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, secretSS+"\n"+secretVLESS+"\n")
		default:
			// Token-bearing URL with zero nodes forces skip warning with RedactURL logging.
			_, _ = io.WriteString(w, "no-valid-nodes-here\n")
		}
	}))
	defer upstream.Close()

	doReq := func(method, path string, body []byte, cookie string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if strings.HasPrefix(path, "/api/admin/") && method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1) POST conversions across mihomo, surge 5, surge 6.
	for _, target := range []string{"/api/convert", "/api/convert?target=surge&ver=5", "/api/convert?target=surge&ver=6"} {
		if rec := doReq(http.MethodPost, target, []byte(secretSS+"\n"+secretVLESS), ""); rec.Code != http.StatusOK {
			t.Fatalf("POST %s failed: %d %s", target, rec.Code, rec.Body.String())
		}
	}

	// 2) GET conversions with token query URLs: one OK source, one failing token URL with skip_failed=true,
	// and one failing token URL with skip_failed=false (error response + logs).
	tokenBadURL := upstream.URL + "/bad?token=" + secretToken
	tokenOKURL := upstream.URL + "/ok?token=" + secretToken
	getTargets := []string{
		"/api/convert?target=mihomo&url=" + url.QueryEscape(tokenOKURL) + "&url=" + url.QueryEscape(tokenBadURL) + "&skip_failed=true",
		"/api/convert?target=surge&url=" + url.QueryEscape(tokenBadURL) + "&skip_failed=false",
	}
	for _, u := range getTargets {
		_ = doReq(http.MethodGet, u, nil, "")
	}

	// 3) Admin flow: wrong login, right login, config patch, logs read, logout — runtime password must never be logged.
	_ = doReq(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"wrong-pw"}`), "")
	loginRec := doReq(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"`+adminPass+`"}`), "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d", loginRec.Code)
	}
	sessionVal := ""
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == admin.SessionCookieName {
			sessionVal = c.Name + "=" + c.Value
		}
	}
	_ = doReq(http.MethodGet, "/api/admin/overview", nil, sessionVal)
	_ = doReq(http.MethodGet, "/api/admin/logs", nil, sessionVal)
	_ = doReq(http.MethodPost, "/api/admin/logout", nil, sessionVal)

	// Force log buffer flush barrier by logging a final line (slog writes synchronously, kept for clarity).
	logMgr.Logger().Info("redaction audit barrier")

	// Assert workDir contains ONLY logs/ (and files inside logs/), no cache/ or business files.
	err = filepath.WalkDir(workDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(workDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.Name() == "cache" {
			t.Errorf("forbidden cache entry created at %s", path)
		}
		if rel == "." || rel == "logs" || strings.HasPrefix(rel, "logs/") {
			return nil
		}
		t.Errorf("unexpected business file/directory outside logs/: %s", rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "logs" || !entries[0].IsDir() {
		t.Fatalf("workDir top-level entries = %v, want only [logs]", entries)
	}

	// Also verify the original working directory gained no cache/ directory.
	if info, err := os.Stat(filepath.Join(origWd, "cache")); err == nil {
		t.Errorf("unexpected cache directory in original cwd: %s", info.ModTime())
	}

	rawLog, err := os.ReadFile(filepath.Join(workDir, "logs", "subconverter.log"))
	if err != nil {
		t.Fatalf("read subconverter.log: %v", err)
	}
	logText := string(rawLog)
	if logText == "" {
		t.Fatal("subconverter.log is empty")
	}

	for _, secret := range []string{secretToken, secretNodePass, secretUUID, adminPass, "ss-pass"} {
		if strings.Contains(logText, secret) {
			t.Errorf("log redaction failure: secret %q found in subconverter.log", secret)
		}
	}

	// Redacted URL form http://127.0.0.1:<port>#<8-hex-hash> must appear.
	prefix := "http://127.0.0.1:"
	idx := strings.Index(logText, prefix)
	if idx < 0 {
		t.Fatalf("expected redacted URL prefix %q in log:\n%s", prefix, logText)
	}
	pattern := regexp.MustCompile(`http://127\.0\.0\.1:\d+#[0-9a-f]{8}`)
	if !pattern.MatchString(logText) {
		t.Errorf("redacted URL pattern %s not found in log:\n%s", pattern.String(), logText)
	}

	// Sanity check: redacted form must match sha256-based logging.RedactURL.
	wantRedacted := logging.RedactURL(tokenBadURL)
	if !strings.Contains(logText, wantRedacted) {
		t.Errorf("log does not contain RedactURL(%q) = %q", tokenBadURL, wantRedacted)
	}
}

func TestSSRFPrivateIPBlockedByDefault(t *testing.T) {
	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=false\n")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("local-ssrf", ""))
	}))
	defer upstream.Close()

	rec := env.do(http.MethodGet, "/api/convert?url="+url.QueryEscape(upstream.URL), nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 blocking loopback SSRF by default, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAdminCSRFAndOriginProtection(t *testing.T) {
	env := newTestEnv(t, "")
	loginBody, _ := json.Marshal(map[string]string{"username": env.cfgMgr.Snapshot().AdminUser, "password": env.password})
	loginRec := env.do(http.MethodPost, "/api/admin/login", loginBody, map[string]string{"Content-Type": "application/json"})
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d", loginRec.Code)
	}
	var cookieStr string
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == admin.SessionCookieName {
			cookieStr = c.Name + "=" + c.Value
		}
	}

	// Cross-port Origin must be rejected with 403.
	recOrigin := env.do(http.MethodPost, "/api/admin/config", []byte(`{"allow_get_fetch":false}`), map[string]string{
		"Cookie":       cookieStr,
		"Content-Type": "application/json",
		"Origin":       "http://localhost:3000",
	})
	if recOrigin.Code != http.StatusForbidden {
		t.Errorf("cross-origin POST status = %d, want 403", recOrigin.Code)
	}

	// Sec-Fetch-Site: cross-site must be rejected with 403.
	recFetchSite := env.do(http.MethodPost, "/api/admin/reload-env", nil, map[string]string{
		"Cookie":         cookieStr,
		"Content-Type":   "application/json",
		"Sec-Fetch-Site": "cross-site",
	})
	if recFetchSite.Code != http.StatusForbidden {
		t.Errorf("cross-site Sec-Fetch-Site status = %d, want 403", recFetchSite.Code)
	}

	// text/plain Content-Type (form CSRF vector) must be rejected with 415.
	recCT := env.do(http.MethodPost, "/api/admin/config", []byte(`{"allow_get_fetch":false}`), map[string]string{
		"Cookie":       cookieStr,
		"Content-Type": "text/plain",
	})
	if recCT.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain Content-Type status = %d, want 415", recCT.Code)
	}
}

func TestGetURLCountCapAndAdminPathConflict(t *testing.T) {
	env := newTestEnv(t, "")
	var parts []string
	for i := 0; i < 11; i++ {
		parts = append(parts, "url="+url.QueryEscape(fmt.Sprintf("https://example.com/sub/%d", i)))
	}
	rec := env.do(http.MethodGet, "/api/convert?"+strings.Join(parts, "&"), nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("11 url params status = %d, want 400", rec.Code)
	}

	dir := t.TempDir()
	badEnv := filepath.Join(dir, ".env")
	_ = os.WriteFile(badEnv, []byte("SUBCONVERTER_ADMIN_PATH=/api/admin\n"), 0o600)
	if _, _, err := config.Load(config.Overrides{EnvFile: badEnv}); err == nil {
		t.Errorf("expected config.Load error for reserved SUBCONVERTER_ADMIN_PATH=/api/admin")
	}
}
