package server

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"subconverter/internal/clientip"
	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/metrics"
	"subconverter/internal/model"
	"subconverter/internal/report"
)

var serverTestEnvKeys = []string{
	"SUBCONVERTER_ENV_FILE", "SUBCONVERTER_ADDR", "SUBCONVERTER_LOG_DIR", "SUBCONVERTER_LOG_LEVEL",
	"SUBCONVERTER_ALLOW_GET_FETCH", "SUBCONVERTER_ALLOW_PRIVATE_FETCH", "SUBCONVERTER_MAX_BODY_MB",
	"SUBCONVERTER_FETCH_TIMEOUT_SEC", "SUBCONVERTER_ADMIN_ENABLED", "SUBCONVERTER_ADMIN_PATH",
	"SUBCONVERTER_ADMIN_USER", "SUBCONVERTER_ADMIN_SESSION_TTL", "SUBCONVERTER_TRUSTED_PROXIES",
	"SUBCONVERTER_EXPERT_ENABLED", "SUBCONVERTER_EXPERT_ALLOW_STATIC_NODES", "SUBCONVERTER_EXPERT_SELF_REGISTER",
}

func loadLimitsTestConfig(t *testing.T, extraEnv string) *config.Manager {
	t.Helper()
	for _, k := range serverTestEnvKeys {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := "SUBCONVERTER_LOG_LEVEL=error\nSUBCONVERTER_ADMIN_ENABLED=false\n" + extraEnv + "\n"
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgMgr, _, err := config.Load(config.Overrides{EnvFile: envPath, LogDir: filepath.Join(dir, "logs")})
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	return cfgMgr
}

func TestConvertConcurrencyGateSaturation(t *testing.T) {
	gate := newConvertConcurrencyGate(1)
	gate.wait = 30 * time.Millisecond

	entered := make(chan struct{})
	release := make(chan struct{})
	var first sync.Once
	h := gate.wrapFunc(func(w http.ResponseWriter, r *http.Request) {
		isFirst := false
		first.Do(func() { isFirst = true })
		if isFirst {
			close(entered)
			<-release
		}
		w.WriteHeader(http.StatusOK)
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub", nil))
	}()
	<-entered

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sub", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when saturated, got %d", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 503")
	}

	close(release)
	<-done

	after := httptest.NewRecorder()
	h.ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/sub", nil))
	if after.Code != http.StatusOK {
		t.Fatalf("expected 200 after slot released, got %d", after.Code)
	}
}

func TestConvertRoutesWrappedWithConcurrencyGate(t *testing.T) {
	cfgMgr := loadLimitsTestConfig(t, "")
	ms := metrics.New()
	gate := newConvertConcurrencyGate(1)
	gate.wait = 30 * time.Millisecond
	gate.sem <- struct{}{} // occupy the only slot
	router := newRouterWithGate(cfgMgr, nil, ms, nil, gate)

	paths := []string{"/api/convert", "/sub", "/api/expert/preview", "/p/test"}
	for _, path := range paths {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("route %s: expected 503 when gate saturated, got %d", path, rec.Code)
		}
		if rec.Header().Get("Retry-After") == "" {
			t.Fatalf("route %s: missing Retry-After on 503", path)
		}
	}

	<-gate.sem
	for _, path := range paths {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodOptions, path, nil))
		if rec.Header().Get("Retry-After") != "" {
			t.Fatalf("route %s still gated after releasing slot", path)
		}
	}
}

func gateClientSnapshot(g *convertConcurrencyGate) map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.clients))
	for k, v := range g.clients {
		out[k] = v
	}
	return out
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !cond() {
		t.Fatal("condition not met within timeout")
	}
}

// 复现主控场景：单客户端 16 条 Content-Length:1000 只发 1 字节的 POST /sub 不能阻塞其他客户端。
func TestPerClientSubLimitSlowBodyIsolation(t *testing.T) {
	if convertPerClientMaxConcurrent != 16 {
		t.Fatalf("expected per-client sub-limit constant 16, got %d", convertPerClientMaxConcurrent)
	}
	cfgMgr := loadLimitsTestConfig(t, "")
	gate := newConvertConcurrencyGate(convertMaxConcurrent)
	gate.wait = 250 * time.Millisecond
	router := newRouterWithGate(cfgMgr, nil, metrics.New(), nil, gate)

	var wg sync.WaitGroup
	writers := make([]*io.PipeWriter, convertPerClientMaxConcurrent)
	for i := 0; i < convertPerClientMaxConcurrent; i++ {
		pr, pw := io.Pipe()
		writers[i] = pw
		req := httptest.NewRequest(http.MethodPost, "/sub?target=mihomo", pr)
		req.ContentLength = 1000
		// 同一客户端 IP，不同源端口。
		req.RemoteAddr = "203.0.113.10:" + strconv.Itoa(20000+i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
		}()
		go func(w *io.PipeWriter) { _, _ = w.Write([]byte("x")) }(pw)
	}
	waitUntil(t, 3*time.Second, func() bool { return len(gate.sem) == convertPerClientMaxConcurrent })

	// 其他客户端应立刻转换成功，不等 gate.wait。
	link := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@1.2.3.4:8388#node\n"
	startB := time.Now()
	reqB := httptest.NewRequest(http.MethodPost, "/sub?target=mihomo", strings.NewReader(link))
	reqB.RemoteAddr = "198.51.100.77:40000"
	recB := httptest.NewRecorder()
	router.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("other client blocked by single client's slow bodies: code=%d body=%s", recB.Code, recB.Body.String()[:min(200, recB.Body.Len())])
	}
	if elapsed := time.Since(startB); elapsed >= gate.wait {
		t.Fatalf("other client conversion took %v, should be immediate (< %v)", elapsed, gate.wait)
	}

	// 同一客户端第 17 个请求得到 503，且等待期间不占全局名额。
	done17 := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req17 := httptest.NewRequest(http.MethodPost, "/sub?target=mihomo", strings.NewReader(link))
		req17.RemoteAddr = "203.0.113.10:59999"
		rec17 := httptest.NewRecorder()
		router.ServeHTTP(rec17, req17)
		done17 <- rec17
	}()
	time.Sleep(60 * time.Millisecond)
	if got := len(gate.sem); got != convertPerClientMaxConcurrent {
		t.Fatalf("17th request occupied global slot while waiting on per-client limit: len(sem)=%d want %d", got, convertPerClientMaxConcurrent)
	}
	if clients := gateClientSnapshot(gate); len(clients) != 1 || clients["203.0.113.10"] != convertPerClientMaxConcurrent {
		t.Fatalf("unexpected client counter state during wait: %v", clients)
	}
	select {
	case rec17 := <-done17:
		if rec17.Code != http.StatusServiceUnavailable || rec17.Header().Get("Retry-After") == "" {
			t.Fatalf("17th request: expected 503 + Retry-After, got %d hdr=%v", rec17.Code, rec17.Header())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("17th request did not finish after short wait")
	}
	if clients := gateClientSnapshot(gate); clients["203.0.113.10"] != convertPerClientMaxConcurrent {
		t.Fatalf("rejected 17th request leaked per-client count: %v", clients)
	}

	for _, pw := range writers {
		_ = pw.Close()
	}
	doneAll := make(chan struct{})
	go func() { wg.Wait(); close(doneAll) }()
	select {
	case <-doneAll:
	case <-time.After(5 * time.Second):
		t.Fatal("slow-body handlers did not exit after pipe close")
	}
	if n := len(gate.sem); n != 0 {
		t.Fatalf("global sem leaked after release: %d", n)
	}
	if clients := gateClientSnapshot(gate); len(clients) != 0 {
		t.Fatalf("clients map not empty after release: %v", clients)
	}
}

func TestGatePerClientIdentityAndTrustedProxies(t *testing.T) {
	cfgMgr := loadLimitsTestConfig(t, "SUBCONVERTER_TRUSTED_PROXIES=10.0.0.0/8")
	gate := newConvertConcurrencyGate(convertMaxConcurrent)
	gate.wait = 40 * time.Millisecond
	newRouterWithGate(cfgMgr, nil, metrics.New(), nil, gate)

	r1 := httptest.NewRequest(http.MethodGet, "/sub", nil)
	r1.RemoteAddr = "10.0.0.1:1234"
	r1.Header.Add("X-Forwarded-For", "198.51.100.7")
	r1.Header.Add("X-Forwarded-For", "203.0.113.9")
	want := clientip.NewResolver("10.0.0.0/8").ClientIPFromRequest(r1)
	if got := gate.clientKey(r1); got != want {
		t.Fatalf("trusted proxy key should delegate to clientip.ClientIPFromRequest: got %q want %q", got, want)
	}

	// 不可信来源伪造 XFF 不能绕过子上限。
	rSpoof1 := httptest.NewRequest(http.MethodGet, "/sub", nil)
	rSpoof1.RemoteAddr = "203.0.113.50:1111"
	rSpoof1.Header.Set("X-Forwarded-For", "1.1.1.1")
	rSpoof2 := httptest.NewRequest(http.MethodGet, "/sub", nil)
	rSpoof2.RemoteAddr = "203.0.113.50:2222"
	rSpoof2.Header.Set("X-Forwarded-For", "2.2.2.2")
	if gate.clientKey(rSpoof1) != gate.clientKey(rSpoof2) || gate.clientKey(rSpoof1) != "203.0.113.50" {
		t.Fatalf("spoofed XFF bypassed per-client identity: %q vs %q", gate.clientKey(rSpoof1), gate.clientKey(rSpoof2))
	}

	cfgMgrNoProxy := loadLimitsTestConfig(t, "")
	gateNoProxy := newConvertConcurrencyGate(8)
	gateNoProxy.wait = 40 * time.Millisecond
	newRouterWithGate(cfgMgrNoProxy, nil, metrics.New(), nil, gateNoProxy)
	// 未设置 TRUSTED_PROXIES 且位于反代之后：RemoteAddr 都是代理 IP，共享子上限。
	p1 := httptest.NewRequest(http.MethodGet, "/sub", nil)
	p1.RemoteAddr = "10.0.0.1:1001"
	p1.Header.Set("X-Forwarded-For", "1.1.1.1")
	p2 := httptest.NewRequest(http.MethodGet, "/sub", nil)
	p2.RemoteAddr = "10.0.0.1:1002"
	p2.Header.Set("X-Forwarded-For", "2.2.2.2")
	if gateNoProxy.clientKey(p1) != gateNoProxy.clientKey(p2) || gateNoProxy.clientKey(p1) != "10.0.0.1" {
		t.Fatalf("without TRUSTED_PROXIES requests behind proxy should share peer IP key, got %q and %q", gateNoProxy.clientKey(p1), gateNoProxy.clientKey(p2))
	}
}

func TestPerClientSubLimitDistinctXFFBehindTrustedProxy(t *testing.T) {
	cfgMgr := loadLimitsTestConfig(t, "SUBCONVERTER_TRUSTED_PROXIES=10.0.0.0/8")
	gate := newConvertConcurrencyGate(convertMaxConcurrent)
	gate.perClientMax = 1
	gate.wait = 50 * time.Millisecond
	router := newRouterWithGate(cfgMgr, nil, metrics.New(), nil, gate)

	mkSlow := func(peer, xff string) (*http.Request, *io.PipeWriter) {
		pr, pw := io.Pipe()
		req := httptest.NewRequest(http.MethodPost, "/sub?target=mihomo", pr)
		req.ContentLength = 1000
		req.RemoteAddr = peer
		req.Header.Add("X-Forwarded-For", xff)
		return req, pw
	}
	reqA1, pwA1 := mkSlow("10.0.0.1:1111", "1.1.1.1")
	reqA2, _ := mkSlow("10.0.0.1:2222", "1.1.1.1")
	reqB1, pwB1 := mkSlow("10.0.0.1:3333", "2.2.2.2")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); router.ServeHTTP(httptest.NewRecorder(), reqA1) }()
	go func() { defer wg.Done(); router.ServeHTTP(httptest.NewRecorder(), reqB1) }()
	waitUntil(t, 2*time.Second, func() bool { return len(gate.sem) == 2 })

	// 同一真实客户端（相同 XFF）的第二个请求受子上限约束返回 503。
	recSame := httptest.NewRecorder()
	router.ServeHTTP(recSame, reqA2)
	if recSame.Code != http.StatusServiceUnavailable {
		t.Fatalf("same XFF client exceeding sub-limit should get 503, got %d", recSame.Code)
	}

	_ = pwA1.Close()
	_ = pwB1.Close()
	_ = reqA2.Body.Close()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("requests did not finish")
	}
	if clients := gateClientSnapshot(gate); len(clients) != 0 {
		t.Fatalf("clients map leaked: %v", clients)
	}
}

func TestGateNoSlotLeakOnPanicAndCancel(t *testing.T) {
	t.Run("panic", func(t *testing.T) {
		gate := newConvertConcurrencyGate(64)
		h := gate.wrapFunc(func(w http.ResponseWriter, r *http.Request) { panic("boom") })
		for i := 0; i < 25; i++ {
			func() {
				defer func() { _ = recover() }()
				h(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/sub", nil))
			}()
		}
		if len(gate.sem) != 0 || len(gateClientSnapshot(gate)) != 0 {
			t.Fatalf("slots leaked after panic: sem=%d clients=%v", len(gate.sem), gateClientSnapshot(gate))
		}
	})

	t.Run("cancel while waiting on per-client slot", func(t *testing.T) {
		gate := newConvertConcurrencyGate(64)
		gate.perClientMax = 1
		gate.wait = 5 * time.Second
		release := make(chan struct{})
		h := gate.wrapFunc(func(w http.ResponseWriter, r *http.Request) {
			<-release
			w.WriteHeader(http.StatusOK)
		})
		firstDone := make(chan struct{})
		go func() {
			defer close(firstDone)
			r := httptest.NewRequest(http.MethodGet, "/sub", nil)
			r.RemoteAddr = "203.0.113.1:1000"
			h(httptest.NewRecorder(), r)
		}()
		waitUntil(t, 1*time.Second, func() bool { return gateClientSnapshot(gate)["203.0.113.1"] == 1 })

		ctx, cancel := context.WithCancel(context.Background())
		secondDone := make(chan struct{})
		go func() {
			defer close(secondDone)
			r := httptest.NewRequest(http.MethodGet, "/sub", nil).WithContext(ctx)
			r.RemoteAddr = "203.0.113.1:1001"
			h(httptest.NewRecorder(), r)
		}()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case <-secondDone:
		case <-time.After(1 * time.Second):
			t.Fatal("canceled per-client waiter did not return promptly")
		}
		close(release)
		<-firstDone
		if len(gate.sem) != 0 || len(gateClientSnapshot(gate)) != 0 {
			t.Fatalf("leak after cancel: sem=%d clients=%v", len(gate.sem), gateClientSnapshot(gate))
		}
	})

	t.Run("cancel while waiting on global slot", func(t *testing.T) {
		gate := newConvertConcurrencyGate(1)
		gate.wait = 5 * time.Second
		gate.sem <- struct{}{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r := httptest.NewRequest(http.MethodGet, "/sub", nil).WithContext(ctx)
			r.RemoteAddr = "203.0.113.2:1000"
			gate.wrapFunc(func(w http.ResponseWriter, r *http.Request) {})(httptest.NewRecorder(), r)
		}()
		time.Sleep(20 * time.Millisecond)
		cancel()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
			t.Fatal("canceled global waiter did not return promptly")
		}
		<-gate.sem
		if len(gate.sem) != 0 || len(gateClientSnapshot(gate)) != 0 {
			t.Fatalf("leak after global cancel: sem=%d clients=%v", len(gate.sem), gateClientSnapshot(gate))
		}
	})
}

func TestRenderExportEnforcesNodeCountLimit(t *testing.T) {
	p := model.Proxy{Type: model.ProxySS, Name: "n", Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}}
	nodes := make([]model.Proxy, maxConvertNodes+1)
	for i := range nodes {
		nodes[i] = p
	}
	st := &convRun{p: defaultConvertParams, rep: report.New(), nodes: nodes}
	_, status, _ := renderExport(httptest.NewRequest(http.MethodPost, "/api/expert/preview", nil), config.Config{AllowGetFetch: true}, st)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected renderExport to enforce node count limit with 413, got %d", status)
	}
}

func TestNodeCountAndLargeSubscriptionBudget(t *testing.T) {
	cfgMgr := loadLimitsTestConfig(t, "SUBCONVERTER_MAX_BODY_MB=100")
	link := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw")) + "@1.2.3.4:8388#node"

	// Normal large subscription (20,000 nodes) should succeed within generous limits.
	var okBody strings.Builder
	for i := 0; i < 20000; i++ {
		okBody.WriteString(link)
		okBody.WriteByte('\n')
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sub?target=mihomo", strings.NewReader(okBody.String()))
	st := &convRun{rep: report.New()}
	if code := runConvert(rec, req, cfgMgr, nil, st); code != http.StatusOK {
		t.Fatalf("20000-node subscription should succeed, got %d body=%s", code, rec.Body.String()[:min(200, rec.Body.Len())])
	}
	if st.rep.ExportedNodes != 20000 {
		t.Fatalf("expected 20000 exported nodes, got %d", st.rep.ExportedNodes)
	}

	// Above maxConvertNodes must be rejected.
	var bigBody strings.Builder
	for i := 0; i < maxConvertNodes+1; i++ {
		bigBody.WriteString(link)
		bigBody.WriteByte('\n')
	}
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/sub?target=mihomo", strings.NewReader(bigBody.String()))
	st2 := &convRun{rep: report.New()}
	if code := runConvert(rec2, req2, cfgMgr, nil, st2); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 above node limit, got %d", code)
	}
}

func TestOutputByteLimitEnforced(t *testing.T) {
	bigName := strings.Repeat("A", maxConvertOutputBytes+1024)
	p := model.Proxy{Type: model.ProxySS, Name: bigName, Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}}
	pv := defaultConvertParams
	pv.Target = model.TargetMixed
	pv.List = true
	st := &convRun{p: pv, rep: report.New(), nodes: []model.Proxy{p}}
	cfg := config.Config{AllowGetFetch: true}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/sub?target=mixed&list=1", nil)
	if code := writeExport(rec, req, cfg, st); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized output, got %d", code)
	}
}

func TestModuleGroupsUseFinalExportedNames(t *testing.T) {
	nodes := []model.Proxy{
		{Type: model.ProxySS, Name: "DupNodeZZZ", Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}},
		{Type: model.ProxySS, Name: "DupNodeZZZ", Server: "5.6.7.8", Port: 8389, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}},
		{Type: model.ProxySS, Name: "SkippedNodeZZZ", Server: "", Port: 0, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}},
		{Type: model.ProxySS, Name: "  SpacedNameZZZ  ", Server: "9.9.9.9", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}},
	}
	targets := []model.Target{model.TargetSurge, model.TargetSurfboard, model.TargetLoon, model.TargetQuanX}
	for _, tg := range targets {
		t.Run(string(tg), func(t *testing.T) {
			rt, ok := emit.ResolveTemplateFor(string(tg), "")
			if !ok {
				t.Fatalf("resolve default template for %s failed", tg)
			}
			p := defaultConvertParams
			p.Target = tg
			p.ResolvedTemplate = rt
			p.Modules = emit.TemplateModules{Groups: []emit.ModuleGroup{{
				Name: "CustomGroupZZZ", Type: "select", Members: []string{"{{ALL_NODES}}"},
			}}}
			st := &convRun{p: p, rep: report.New(), nodes: nodes}
			req := httptest.NewRequest(http.MethodPost, "/api/convert", nil)
			out, status, msg := renderExport(req, config.Config{AllowGetFetch: true}, st)
			if status != http.StatusOK {
				t.Fatalf("renderExport failed: status=%d msg=%s", status, msg)
			}
			if strings.Contains(out, "SkippedNodeZZZ") {
				t.Fatalf("skipped node referenced in output:\n%s", out)
			}
			var groupLine string
			for _, ln := range strings.Split(out, "\n") {
				if strings.Contains(ln, "CustomGroupZZZ") {
					groupLine = ln
					break
				}
			}
			if groupLine == "" {
				t.Fatalf("module group line missing in output:\n%s", out)
			}
			parts := strings.Split(groupLine, ",")
			// Count occurrences of DupNodeZZZ and SpacedNameZZZ among group members.
			dupCount, spacedCount := 0, 0
			seen := map[string]bool{}
			for _, p := range parts[1:] {
				p = strings.TrimSpace(strings.Trim(p, `"`))
				if strings.HasPrefix(p, "DupNodeZZZ") {
					dupCount++
					if seen[p] {
						t.Fatalf("duplicate member %s in %s", p, groupLine)
					}
					seen[p] = true
				}
				if p == "SpacedNameZZZ" {
					spacedCount++
				}
			}
			if dupCount != 2 || spacedCount != 1 {
				t.Fatalf("expected 2 deduped DupNodeZZZ and 1 cleaned SpacedNameZZZ in group, got %s", groupLine)
			}
		})
	}
}

func TestRuleExpandRespectsAllowGetFetch(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("DOMAIN-SUFFIX,expanded-example.com\n"))
	}))
	defer srv.Close()

	buildRun := func(target model.Target, urlPath string) *convRun {
		rt, ok := emit.ResolveTemplateFor(string(target), "")
		if !ok {
			t.Fatalf("resolve template failed")
		}
		p := defaultConvertParams
		p.Target = target
		p.ResolvedTemplate = rt
		p.Expand = true
		p.Modules = emit.TemplateModules{
			Groups: []emit.ModuleGroup{{Name: "GroupA", Type: "select", Members: []string{"{{ALL_NODES}}"}}},
			Rules:  []emit.ModuleRule{{Type: "RULE-SET", Value: srv.URL + urlPath, Policy: "DIRECT"}},
		}
		nodes := []model.Proxy{{Type: model.ProxySS, Name: "N1", Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}}}
		return &convRun{p: p, rep: report.New(), nodes: nodes}
	}

	// Disabled: no outbound request, degraded counted.
	stOff := buildRun(model.TargetSurge, "/disabled-case")
	cfgOff := config.Config{AllowGetFetch: false, AllowPrivateFetch: true, FetchTimeoutSec: 5}
	outOff, status, msg := renderExport(httptest.NewRequest(http.MethodPost, "/sub", nil), cfgOff, stOff)
	if status != http.StatusOK {
		t.Fatalf("renderExport (disabled) failed: %d %s", status, msg)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected 0 outbound requests when AllowGetFetch=false, got %d", got)
	}
	if stOff.rep.DegradedByReason["rule_expand_failed"] == 0 {
		t.Fatalf("expected rule_expand_failed degrade counted, got %+v", stOff.rep.DegradedByReason)
	}
	if !strings.Contains(outOff, "RULE-SET,") {
		t.Fatalf("unexpanded RULE-SET should remain in output:\n%s", outOff)
	}

	// Enabled control: same URL with distinct path so cache is cold -> performs request and expands.
	stOn := buildRun(model.TargetSurge, "/enabled-case")
	cfgOn := config.Config{AllowGetFetch: true, AllowPrivateFetch: true, FetchTimeoutSec: 5}
	outOn, status, msg := renderExport(httptest.NewRequest(http.MethodPost, "/sub", nil), cfgOn, stOn)
	if status != http.StatusOK {
		t.Fatalf("renderExport (enabled) failed: %d %s", status, msg)
	}
	if hits.Load() == 0 {
		t.Fatal("expected outbound request when AllowGetFetch=true (test setup sanity)")
	}
	if !strings.Contains(outOn, "expanded-example.com") {
		t.Fatalf("expected expanded rule domain in output:\n%s", outOn)
	}
}
