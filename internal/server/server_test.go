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
	hasAdminPath := false
	for _, ln := range strings.Split(envContent, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "#") {
			continue
		}
		if strings.HasPrefix(strings.TrimPrefix(ln, "export "), "SUBCONVERTER_ADMIN_PATH") {
			hasAdminPath = true
		}
	}
	if !hasAdminPath {
		envContent += "\nSUBCONVERTER_ADMIN_PATH=/admin\n"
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
		{"invalid target=invalid", http.MethodPost, "/api/convert?target=invalid", validBody, http.StatusBadRequest},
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

	t.Run("target clash and clashr aliases return mihomo YAML", func(t *testing.T) {
		for _, alias := range []string{"clash", "clashr"} {
			rec := env.do(http.MethodPost, "/api/convert?target="+alias, []byte(validBody), nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST target=%s status = %d, want 200 body=%s", alias, rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "text/yaml; charset=utf-8" {
				t.Errorf("target=%s Content-Type = %q, want mihomo yaml", alias, ct)
			}
			var doc map[string]any
			if err := yaml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatalf("target=%s invalid YAML: %v", alias, err)
			}
			proxies, ok := doc["proxies"].([]any)
			if !ok || len(proxies) != 1 {
				t.Errorf("target=%s proxies = %v, want 1 proxy", alias, doc["proxies"])
			}
		}
	})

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

	t.Run("repeated url params and pipe separated urls both merge", func(t *testing.T) {
		rec := env.do(http.MethodGet, "/api/convert?target=mihomo&url="+u1+"&url="+u2, nil, map[string]string{
			"User-Agent":    "CustomClient/1.2",
			"Cookie":        "session=TOPSECRET_COOKIE",
			"Authorization": "Bearer TOPSECRET_BEARER_TOKEN",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("repeated url status = %d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Converted-Nodes"); got != "2" {
			t.Errorf("repeated url X-Converted-Nodes = %q, want 2", got)
		}
		if got := rec.Header().Get("Subscription-UserInfo"); got != subInfo1 {
			t.Errorf("Subscription-UserInfo = %q, want first non-empty %q", got, subInfo1)
		}

		pipeVal := url.QueryEscape(upstream.URL + "/sub1|" + upstream.URL + "/sub2")
		recPipe := env.do(http.MethodGet, "/api/convert?target=mihomo&url="+pipeVal, nil, map[string]string{
			"User-Agent": "CustomClient/1.2",
		})
		if recPipe.Code != http.StatusOK {
			t.Fatalf("pipe separated url status = %d, want 200 body=%s", recPipe.Code, recPipe.Body.String())
		}
		if got := recPipe.Header().Get("X-Converted-Nodes"); got != "2" {
			t.Errorf("pipe separated url X-Converted-Nodes = %q, want 2", got)
		}
		var pipeDoc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal(recPipe.Body.Bytes(), &pipeDoc); err != nil || len(pipeDoc.Proxies) != 2 {
			t.Errorf("pipe separated url exported proxies = %d (err=%v), want 2", len(pipeDoc.Proxies), err)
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

		// Combined pipe + repeated url params must share the same 10-URL cap.
		var manyParts []string
		for i := 0; i < 6; i++ {
			manyParts = append(manyParts, "url="+url.QueryEscape(fmt.Sprintf("%s/sub1|%s/sub2", upstream.URL, upstream.URL)))
		}
		recMany := env.do(http.MethodGet, "/api/convert?target=mihomo&"+strings.Join(manyParts, "&"), nil, nil)
		if recMany.Code != http.StatusBadRequest {
			t.Errorf("12 pipe-separated urls status = %d, want 400", recMany.Code)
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

	elevenPipe := make([]string, 0, 11)
	for i := 0; i < 11; i++ {
		elevenPipe = append(elevenPipe, fmt.Sprintf("https://example.com/sub/%d", i))
	}
	recPipe := env.do(http.MethodGet, "/api/convert?target=mihomo&url="+url.QueryEscape(strings.Join(elevenPipe, "|")), nil, nil)
	if recPipe.Code != http.StatusBadRequest {
		t.Errorf("11 pipe-separated urls status = %d, want 400", recPipe.Code)
	}

	dir := t.TempDir()
	badEnv := filepath.Join(dir, ".env")
	_ = os.WriteFile(badEnv, []byte("SUBCONVERTER_ADMIN_PATH=/api/admin\n"), 0o600)
	if _, _, err := config.Load(config.Overrides{EnvFile: badEnv}); err == nil {
		t.Errorf("expected config.Load error for reserved SUBCONVERTER_ADMIN_PATH=/api/admin")
	}
}

func TestSubEndpointE2E(t *testing.T) {
	const uuid = "11111111-2222-3333-4444-555555555555"
	clashYAML := strings.Join([]string{
		"mixed-port: 7890",
		"proxies:",
		`  - {name: "clash-ss", type: ss, server: ss1.example.com, port: 8388, cipher: aes-256-gcm, password: sspw}`,
		`  - {name: "clash-vless", type: vless, server: v1.example.com, port: 443, uuid: ` + uuid + `, flow: xtls-rprx-vision, network: tcp, tls: true, reality-opts: {public-key: pbk123, short-id: abcd}}`,
		`  - {name: "clash-anytls", type: anytls, server: a1.example.com, port: 8443, password: atpw}`,
		`  - {name: "clash-hy2", type: hysteria2, server: h1.example.com, port: 443, password: hypw}`,
		"dns:",
		"  enable: true",
	}, "\n")

	surgeConf := strings.Join([]string{
		"[General]",
		"loglevel = notify",
		"",
		"[Proxy]",
		`"Node, One" = ss, 10.20.0.1, 8388, encrypt-method=aes-256-gcm, password=secretpw`,
		"vless-r = vless, 10.20.0.2, 443, username=" + uuid + ", reality-public-key=pubk, flow=xtls-rprx-vision",
		"wg-node = wireguard, section-name=wg-sec",
		`ssh-node = ssh, 10.20.0.3, 22, username=admin, private-key=key1`,
		"direct-policy = direct",
		"reject-policy = reject",
		"",
		"[WireGuard wg-sec]",
		"private-key = wgpriv",
		"self-ip = 10.10.0.2",
		`peer = (public-key = wgpub, allowed-ips = "0.0.0.0/0", endpoint = 10.20.0.4:51820)`,
		"",
		"[Keystore]",
		"key1 = type=openssh-private-key, base64=SS0tLUJFR0lOLU9QRU5TU0gtUFJJVkFURS1LRVktLS0tLQ==",
		"",
		"[Rule]",
		"FINAL,DIRECT",
	}, "\n")

	surgeBareList := strings.Join([]string{
		`bare-ss = ss, bare-ss.example.com, 8388, encrypt-method=aes-256-gcm, password=pass123`,
		`bare-vmess = vmess, bare-vm.example.com, 443, username=` + uuid + `, tls=true, ws=true, ws-path=/v1`,
		`bare-snell = snell, bare-snell.example.com, 443, psk=psk123, version=4`,
	}, "\n")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/clash":
			_, _ = io.WriteString(w, clashYAML)
		case "/surge-conf":
			_, _ = io.WriteString(w, surgeConf)
		case "/surge-list":
			_, _ = io.WriteString(w, surgeBareList)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	env := newTestEnv(t, "SUBCONVERTER_LOG_LEVEL=info\n")
	uClash := url.QueryEscape(upstream.URL + "/clash")
	uSurgeConf := url.QueryEscape(upstream.URL + "/surge-conf")
	uSurgeList := url.QueryEscape(upstream.URL + "/surge-list")

	t.Run("upstream Clash YAML to Surge 6 and Surge 5", func(t *testing.T) {
		rec6 := env.do(http.MethodGet, "/sub?target=surge&ver=6&url="+uClash, nil, nil)
		if rec6.Code != http.StatusOK {
			t.Fatalf("surge6 status = %d body=%s", rec6.Code, rec6.Body.String())
		}
		if !strings.Contains(rec6.Body.String(), "[Proxy]") || !strings.Contains(rec6.Body.String(), "anytls,") || !strings.Contains(rec6.Body.String(), "vless,") {
			t.Errorf("surge6 output missing expected nodes:\n%s", rec6.Body.String())
		}
		if got := rec6.Header().Get("X-Converted-Nodes"); got != "4" {
			t.Errorf("surge6 X-Converted-Nodes = %q, want 4", got)
		}

		rec5 := env.do(http.MethodGet, "/sub?target=surge&ver=5&url="+uClash, nil, nil)
		if rec5.Code != http.StatusOK {
			t.Fatalf("surge5 status = %d body=%s", rec5.Code, rec5.Body.String())
		}
		if strings.Contains(rec5.Body.String(), "vless,") || strings.Contains(rec5.Body.String(), "anytls,") {
			t.Errorf("surge5 must skip VLESS and AnyTLS:\n%s", rec5.Body.String())
		}
		if rec5.Header().Get("X-Converted-Nodes") != "2" || rec5.Header().Get("X-Skipped-Nodes") != "2" {
			t.Errorf("surge5 converted/skipped = %q/%q, want 2/2",
				rec5.Header().Get("X-Converted-Nodes"), rec5.Header().Get("X-Skipped-Nodes"))
		}
	})

	t.Run("upstream Clash YAML to mixed base64 subscription", func(t *testing.T) {
		rec := env.do(http.MethodGet, "/sub?target=mixed&url="+uClash, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("mixed status = %d body=%s", rec.Code, rec.Body.String())
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String()))
		if err != nil {
			t.Fatalf("mixed response is not valid base64: %v\n%s", err, rec.Body.String())
		}
		text := string(decoded)
		if !strings.Contains(text, "ss://") || !strings.Contains(text, "vless://") {
			t.Errorf("decoded mixed subscription missing links:\n%s", text)
		}
	})

	t.Run("upstream Surge conf with WireGuard Keystore and bare list", func(t *testing.T) {
		recConf := env.do(http.MethodGet, "/sub?target=mihomo&url="+uSurgeConf, nil, nil)
		if recConf.Code != http.StatusOK {
			t.Fatalf("surge conf -> mihomo status = %d body=%s", recConf.Code, recConf.Body.String())
		}
		var root yaml.Node
		if err := yaml.Unmarshal(recConf.Body.Bytes(), &root); err != nil {
			t.Fatal(err)
		}
		proxiesNode := mappingValueNode(&root, "proxies")
		if proxiesNode == nil || len(proxiesNode.Content) != 4 {
			n := 0
			if proxiesNode != nil {
				n = len(proxiesNode.Content)
			}
			t.Errorf("surge conf -> mihomo proxies = %d, want 4 (direct/reject ignored)", n)
		}

		recList := env.do(http.MethodGet, "/sub?target=mihomo&url="+uSurgeList, nil, nil)
		if recList.Code != http.StatusOK {
			t.Fatalf("surge bare list -> mihomo status = %d body=%s", recList.Code, recList.Body.String())
		}
		if recList.Header().Get("X-Converted-Nodes") != "3" {
			t.Errorf("surge bare list converted = %q, want 3", recList.Header().Get("X-Converted-Nodes"))
		}

		recMixed := env.do(http.MethodGet, "/sub?target=mixed&list=true&url="+uSurgeList, nil, nil)
		if recMixed.Code != http.StatusOK {
			t.Fatalf("surge bare list -> mixed list=true status = %d body=%s", recMixed.Code, recMixed.Body.String())
		}
		if strings.Contains(recMixed.Body.String(), "[General]") || strings.Contains(recMixed.Body.String(), "proxies:") {
			t.Errorf("mixed list=true should be plain share links, got:\n%s", recMixed.Body.String())
		}
		lines := strings.Split(strings.TrimSpace(recMixed.Body.String()), "\n")
		if len(lines) != 3 || !strings.HasPrefix(lines[0], "ss://") || !strings.HasPrefix(lines[1], "vmess://") {
			t.Errorf("mixed list=true links = %q", lines)
		}
	})

	t.Run("list=true formats for mihomo surge and mixed", func(t *testing.T) {
		mihomoList := env.do(http.MethodGet, "/sub?target=mihomo&list=true&url="+uClash, nil, nil)
		if mihomoList.Code != http.StatusOK {
			t.Fatalf("mihomo list status = %d body=%s", mihomoList.Code, mihomoList.Body.String())
		}
		var root yaml.Node
		if err := yaml.Unmarshal(mihomoList.Body.Bytes(), &root); err != nil {
			t.Fatal(err)
		}
		if mappingValueNode(&root, "proxies") == nil {
			t.Errorf("mihomo list missing proxies key")
		}
		for _, banned := range []string{"dns", "rules", "proxy-groups", "mixed-port"} {
			if mappingValueNode(&root, banned) != nil {
				t.Errorf("mihomo list must not contain %q key", banned)
			}
		}

		surgeList := env.do(http.MethodGet, "/sub?target=surge&list=true&url="+uClash, nil, nil)
		if surgeList.Code != http.StatusOK {
			t.Fatalf("surge list status = %d body=%s", surgeList.Code, surgeList.Body.String())
		}
		if strings.Contains(surgeList.Body.String(), "[General]") || strings.Contains(surgeList.Body.String(), "[Rule]") || strings.Contains(surgeList.Body.String(), "#!MANAGED-CONFIG") {
			t.Errorf("surge list must not contain [General]/[Rule]/MANAGED-CONFIG:\n%s", surgeList.Body.String())
		}
		if !strings.Contains(surgeList.Body.String(), "clash-ss = ss,") {
			t.Errorf("surge list missing bare proxy line:\n%s", surgeList.Body.String())
		}

		mixedList := env.do(http.MethodGet, "/sub?target=mixed&list=true&url="+uClash, nil, nil)
		if mixedList.Code != http.StatusOK {
			t.Fatalf("mixed list status = %d body=%s", mixedList.Code, mixedList.Body.String())
		}
		if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(mixedList.Body.String())); err == nil {
			t.Errorf("mixed list=true must not be base64 encoded: %s", mixedList.Body.String())
		}
		if !strings.Contains(mixedList.Body.String(), "ss://") {
			t.Errorf("mixed list missing ss:// links:\n%s", mixedList.Body.String())
		}
	})

	t.Run("filename ASCII and UTF-8 Content-Disposition", func(t *testing.T) {
		recASCII := env.do(http.MethodGet, "/sub?target=mihomo&filename=my-sub.yaml&url="+uClash, nil, nil)
		if recASCII.Code != http.StatusOK {
			t.Fatalf("ascii filename status = %d", recASCII.Code)
		}
		cdASCII := recASCII.Header().Get("Content-Disposition")
		if !strings.Contains(cdASCII, `filename="my-sub.yaml"`) || !strings.Contains(cdASCII, "filename*=UTF-8''my-sub.yaml") {
			t.Errorf("ASCII Content-Disposition = %q", cdASCII)
		}

		cnName := "机场订阅.conf"
		recCN := env.do(http.MethodGet, "/sub?target=surge&filename="+url.QueryEscape(cnName)+"&url="+uClash, nil, nil)
		if recCN.Code != http.StatusOK {
			t.Fatalf("chinese filename status = %d", recCN.Code)
		}
		cdCN := recCN.Header().Get("Content-Disposition")
		if !strings.Contains(cdCN, "filename=") || !strings.Contains(cdCN, "filename*=UTF-8''") {
			t.Errorf("UTF-8 Content-Disposition = %q", cdCN)
		}
		if strings.Contains(cdCN, cnName) {
			t.Errorf("raw non-ASCII filename should be percent-encoded in header: %q", cdCN)
		}
		if !strings.Contains(cdCN, "filename*=UTF-8''"+url.PathEscape(cnName)) || !strings.Contains(cdCN, `filename="____.conf"`) {
			t.Errorf("Content-Disposition encoding or ASCII fallback mismatch: %q", cdCN)
		}
	})

	t.Run("strict=false and interval=86400 Surge MANAGED-CONFIG and list suppression", func(t *testing.T) {
		rec := env.do(http.MethodGet, "/sub?target=surge&strict=false&interval=86400&url="+uClash, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
		firstLine := strings.SplitN(rec.Body.String(), "\n", 2)[0]
		if !strings.HasPrefix(firstLine, "#!MANAGED-CONFIG ") || !strings.Contains(firstLine, "interval=86400 strict=false") {
			t.Errorf("MANAGED-CONFIG line = %q", firstLine)
		}

		recList := env.do(http.MethodGet, "/sub?target=surge&strict=false&interval=86400&list=true&url="+uClash, nil, nil)
		if recList.Code != http.StatusOK {
			t.Fatalf("list with interval status = %d", recList.Code)
		}
		if strings.Contains(recList.Body.String(), "#!MANAGED-CONFIG") {
			t.Errorf("list=true must not emit #!MANAGED-CONFIG:\n%s", recList.Body.String())
		}
	})

	t.Run("target=auto with client User-Agents", func(t *testing.T) {
		cases := []struct {
			ua      string
			wantCT  string
			checkFn func(*testing.T, string)
		}{
			{
				ua:     "Surge/5",
				wantCT: "text/plain; charset=utf-8",
				checkFn: func(t *testing.T, b string) {
					if !strings.Contains(b, "[Proxy]") || strings.Contains(b, "vless,") {
						t.Errorf("Surge/5 UA should produce Surge 5 config without VLESS:\n%s", b)
					}
				},
			},
			{
				ua:     "Surge iOS/3200",
				wantCT: "text/plain; charset=utf-8",
				checkFn: func(t *testing.T, b string) {
					if !strings.Contains(b, "[Proxy]") || !strings.Contains(b, "vless,") {
						t.Errorf("Surge iOS UA should produce Surge 6 config with VLESS:\n%s", b)
					}
				},
			},
			{
				ua:     "Clash.Meta",
				wantCT: "text/yaml; charset=utf-8",
				checkFn: func(t *testing.T, b string) {
					var d yaml.Node
					if err := yaml.Unmarshal([]byte(b), &d); err != nil || mappingValueNode(&d, "proxies") == nil {
						t.Errorf("Clash.Meta UA output not valid mihomo YAML: err=%v", err)
					}
				},
			},
			{
				ua:     "Shadowrocket/2000",
				wantCT: "text/plain; charset=utf-8",
				checkFn: func(t *testing.T, b string) {
					dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b))
					if err != nil || !strings.Contains(string(dec), "ss://") {
						t.Errorf("Shadowrocket UA should produce base64 subscription: err=%v body=%s", err, b)
					}
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.ua, func(t *testing.T) {
				rec := env.do(http.MethodGet, "/sub?target=auto&url="+uClash, nil, map[string]string{"User-Agent": tc.ua})
				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
				}
				if ct := rec.Header().Get("Content-Type"); ct != tc.wantCT {
					t.Errorf("Content-Type = %q, want %q", ct, tc.wantCT)
				}
				tc.checkFn(t, rec.Body.String())
			})
		}
	})

	t.Run("browser UA switches upstream fetch to clash.meta and custom UA passes through", func(t *testing.T) {
		obs := &upstreamObs{}
		uaUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			obs.record(r)
			_, _ = io.WriteString(w, clashYAML)
		}))
		defer uaUpstream.Close()
		uu := url.QueryEscape(uaUpstream.URL + "/clash")

		recBrowser := env.do(http.MethodGet, "/sub?target=mihomo&url="+uu, nil, map[string]string{
			"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		})
		if recBrowser.Code != http.StatusOK {
			t.Fatalf("browser UA status = %d body=%s", recBrowser.Code, recBrowser.Body.String())
		}
		recSurge := env.do(http.MethodGet, "/sub?target=surge&ver=6&url="+uu, nil, map[string]string{
			"User-Agent": "Surge iOS/3200",
		})
		if recSurge.Code != http.StatusOK {
			t.Fatalf("surge UA status = %d body=%s", recSurge.Code, recSurge.Body.String())
		}
		recCustom := env.do(http.MethodGet, "/sub?target=mihomo&url="+uu, nil, map[string]string{
			"User-Agent": "CustomClient/1.2",
		})
		if recCustom.Code != http.StatusOK {
			t.Fatalf("custom UA status = %d body=%s", recCustom.Code, recCustom.Body.String())
		}

		obs.mu.Lock()
		defer obs.mu.Unlock()
		if len(obs.userAgents) != 3 || obs.userAgents[0] != "clash.meta" || obs.userAgents[1] != "clash.meta" || obs.userAgents[2] != "CustomClient/1.2" {
			t.Errorf("upstream observed UAs = %v, want [clash.meta clash.meta CustomClient/1.2]", obs.userAgents)
		}
	})

	t.Run("mixed aliases Content-Type and metrics.TargetMixed counter", func(t *testing.T) {
		before := env.metrics.Snapshot().TargetMixed
		for _, target := range []string{"mixed", "v2ray", "base64"} {
			rec := env.do(http.MethodGet, "/sub?target="+target+"&url="+uClash, nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("target=%s status = %d body=%s", target, rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=utf-8" {
				t.Errorf("target=%s Content-Type = %q, want text/plain; charset=utf-8", target, ct)
			}
			if _, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.Body.String())); err != nil {
				t.Errorf("target=%s body is not base64: %v", target, err)
			}
		}
		if after := env.metrics.Snapshot().TargetMixed; after != before+3 {
			t.Errorf("metrics.TargetMixed delta = %d, want 3", after-before)
		}
	})

	t.Run("invalid list and strict boolean params return 400", func(t *testing.T) {
		for _, bad := range []string{
			"/sub?target=mihomo&list=maybe&url=" + uClash,
			"/sub?target=mihomo&list=&url=" + uClash,
			"/sub?target=surge&strict=yes2&url=" + uClash,
			"/sub?target=surge&strict=&url=" + uClash,
			"/sub?target=mihomo&interval=999999999&url=" + uClash,
			"/sub?target=mihomo&url=%ZZ&url=" + uClash,
		} {
			rec := env.do(http.MethodGet, bad, nil, nil)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s status = %d, want 400", bad, rec.Code)
			}
		}
	})

	t.Run("redirect strips Referer and reports X-Bad-Lines", func(t *testing.T) {
		var gotReferer string
		dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotReferer = r.Header.Get("Referer")
			_, _ = io.WriteString(w, ssLink("redir-ok", "")+"\ninvalid-bad-line\n")
		}))
		defer dest.Close()
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL+"/final", http.StatusFound)
		}))
		defer src.Close()

		rec := env.do(http.MethodGet, "/sub?target=mihomo&url="+url.QueryEscape(src.URL+"/sub?token=TOPSECRET"), nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("redirect status = %d body=%s", rec.Code, rec.Body.String())
		}
		if gotReferer != "" {
			t.Errorf("redirect leaked Referer = %q, want empty", gotReferer)
		}
		if got := rec.Header().Get("X-Bad-Lines"); got != "1" {
			t.Errorf("X-Bad-Lines = %q, want 1", got)
		}

		// skip_failed=true must also include BadLines from zero-node skipped sources
		badZeroSrc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "bad-line-a\nbad-line-b\n")
		}))
		defer badZeroSrc.Close()
		recSkip := env.do(http.MethodGet, "/sub?target=mihomo&skip_failed=true&url="+url.QueryEscape(badZeroSrc.URL)+"|"+url.QueryEscape(dest.URL+"/final"), nil, nil)
		if recSkip.Code != http.StatusOK || recSkip.Header().Get("X-Bad-Lines") != "3" {
			t.Errorf("skip_failed X-Bad-Lines = %q status=%d, want 3 / 200", recSkip.Header().Get("X-Bad-Lines"), recSkip.Code)
		}
	})

	t.Run("template parameter selection and validation", func(t *testing.T) {
		src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, ssLink("HK-01", "")+"\n"+ssLink("US-01", "")+"\n")
		}))
		defer src.Close()
		u := url.QueryEscape(src.URL)

		// Default is balanced
		recDef := env.do(http.MethodGet, "/sub?target=mihomo&url="+u, nil, nil)
		if recDef.Code != http.StatusOK || !strings.Contains(recDef.Body.String(), "MATCH,Final") || !strings.Contains(recDef.Body.String(), "category-ai-!cn.mrs") {
			t.Fatalf("default template mismatch: code=%d\n%s", recDef.Code, recDef.Body.String())
		}

		// Region template on Surge
		recRegion := env.do(http.MethodGet, "/sub?target=surge&template=region&url="+u, nil, nil)
		if recRegion.Code != http.StatusOK || !strings.Contains(recRegion.Body.String(), "HK = url-test,") || !strings.Contains(recRegion.Body.String(), "US = url-test,") {
			t.Fatalf("surge region template mismatch: code=%d\n%s", recRegion.Code, recRegion.Body.String())
		}

		// Whitelist template on mihomo
		recWL := env.do(http.MethodGet, "/sub?target=mihomo&template=whitelist&url="+u, nil, nil)
		if recWL.Code != http.StatusOK || !strings.Contains(recWL.Body.String(), "Loyalsoldier/clash-rules") {
			t.Fatalf("mihomo whitelist template mismatch: code=%d\n%s", recWL.Code, recWL.Body.String())
		}

		// Minimal template on mihomo
		recMin := env.do(http.MethodGet, "/sub?target=mihomo&template=minimal&url="+u, nil, nil)
		if recMin.Code != http.StatusOK || strings.Contains(recMin.Body.String(), "rule-providers:") || !strings.Contains(recMin.Body.String(), "MATCH,Proxy") {
			t.Fatalf("mihomo minimal template mismatch: code=%d\n%s", recMin.Code, recMin.Body.String())
		}

		// Invalid template returns 400
		recBad := env.do(http.MethodGet, "/sub?target=mihomo&template=nonexistent&url="+u, nil, nil)
		if recBad.Code != http.StatusBadRequest {
			t.Fatalf("invalid template status = %d, want 400", recBad.Code)
		}
	})
}

func mappingValueNode(root *yaml.Node, key string) *yaml.Node {
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil
	}
	m := root.Content[0]
	if m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
