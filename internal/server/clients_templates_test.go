package server_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"subconverter/internal/emit"
)

func TestNewClientsSubEndpointsAndAutoUA(t *testing.T) {
	env := newTestEnv(t, "")
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Join([]string{
			ssLink("HK-01", ""),
			"trojan://tjpw@tj.example.com:443?sni=tj.example.com#US-01",
		}, "\n"))
	}))
	defer src.Close()
	u := url.QueryEscape(src.URL)

	cases := []struct {
		target   string
		wantCT   string
		wantBody string
	}{
		{"loon", "text/plain", "Shadowsocks,"},
		{"quanx", "text/plain", "shadowsocks="},
		{"qx", "text/plain", "shadowsocks="},
		{"surfboard", "text/plain", "encrypt-method="},
		{"singbox", "application/json", `"type": "shadowsocks"`},
		{"sing-box", "application/json", `"type": "trojan"`},
		{"shadowrocket", "text/plain", ""},
		{"sr", "text/plain", ""},
	}
	for _, tc := range cases {
		rec := env.do(http.MethodGet, "/sub?target="+tc.target+"&url="+u, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("target=%s status=%d body=%s", tc.target, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.wantCT) {
			t.Errorf("target=%s Content-Type=%q want %q", tc.target, rec.Header().Get("Content-Type"), tc.wantCT)
		}
		if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("target=%s missing %q:\n%s", tc.target, tc.wantBody, rec.Body.String())
		}
		if tc.wantCT == "application/json" && !json.Valid(rec.Body.Bytes()) {
			t.Errorf("target=%s invalid JSON:\n%s", tc.target, rec.Body.String())
		}
	}

	// Verify metrics counters incremented for new clients
	snap := env.metrics.Snapshot()
	if snap.TargetLoon < 1 || snap.TargetQuanX < 2 || snap.TargetSurfboard < 1 || snap.TargetSingBox < 2 || snap.TargetShadowrocket < 2 {
		t.Errorf("new target metrics not recorded: %+v", snap)
	}

	// Verify target=auto UA precedence (especially Hiddify before Clash/V2Ray, QX before Quantumult)
	uaCases := []struct {
		ua       string
		wantCT   string
		wantBody string
	}{
		{"Quantumult%20X/1.5.5 (iPhone)", "text/plain", "shadowsocks="},
		{"Loon/3.5.5 CFNetwork", "text/plain", "Shadowsocks,"},
		{"Surfboard/2.38.0", "text/plain", "encrypt-method="},
		{"HiddifyNext/2.0.0 (linux) like ClashMeta v2ray sing-box", "application/json", `"outbounds"`},
		{"SFA (sing-box 1.12.25; language zh_CN)", "application/json", `"outbounds"`},
		{"Clash-Verge/v2.0.0", "text/yaml", "proxies:"},
	}
	for _, tc := range uaCases {
		rec := env.do(http.MethodGet, "/sub?target=auto&url="+u, nil, map[string]string{"User-Agent": tc.ua})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), tc.wantCT) || !strings.Contains(rec.Body.String(), tc.wantBody) {
			t.Errorf("UA %q failed: code=%d ct=%q body=%.120s", tc.ua, rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
		}
	}
}

func TestAdminTemplatesCRUDAndHotReloadAPI(t *testing.T) {
	tmplDir := t.TempDir()
	if err := emit.InitTemplateStore(tmplDir, emit.TemplateBalanced); err != nil {
		t.Fatalf("InitTemplateStore: %v", err)
	}
	t.Cleanup(func() {
		_ = emit.InitTemplateStore("", emit.TemplateBalanced)
	})

	env := newTestEnv(t, "SUBCONVERTER_TEMPLATE_DIR="+tmplDir+"\n")
	jsonHdr := map[string]string{"Content-Type": "application/json"}

	// Public /api/templates works without auth
	pub := env.do(http.MethodGet, "/api/templates", nil, nil)
	if pub.Code != http.StatusOK || !strings.Contains(pub.Body.String(), `"singbox"`) || !strings.Contains(pub.Body.String(), `"loon"`) {
		t.Fatalf("GET /api/templates failed: code=%d body=%s", pub.Code, pub.Body.String())
	}

	// Admin endpoints require authentication
	if rec := env.do(http.MethodGet, "/api/admin/templates", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/admin/templates status=%d, want 401", rec.Code)
	}

	// Login to get session cookie
	login := env.do(http.MethodPost, "/api/admin/login", []byte(`{"username":"admin","password":"`+env.password+`"}`), jsonHdr)
	if login.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0].String()
	authHdr := map[string]string{"Cookie": cookie, "Content-Type": "application/json"}

	// Cross-origin PUT blocked
	cross := env.do(http.MethodPut, "/api/admin/templates/mihomo/office", []byte(`{"content":"proxies:\n  {{PROXIES}}\n"}`), map[string]string{
		"Cookie": cookie, "Content-Type": "application/json", "Sec-Fetch-Site": "cross-site",
	})
	if cross.Code != http.StatusForbidden {
		t.Fatalf("cross-origin PUT expected 403, got %d", cross.Code)
	}

	// Save custom template via Admin API
	body, _ := json.Marshal(map[string]string{
		"content": "mixed-port: 9999\nmode: rule\nproxies:\n  {{PROXIES}}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [{{ALL_NODES}}, DIRECT]}\nrules:\n  - MATCH,Proxy\n",
	})
	save := env.do(http.MethodPut, "/api/admin/templates/mihomo/office", body, authHdr)
	if save.Code != http.StatusOK {
		t.Fatalf("PUT custom template failed: %d %s", save.Code, save.Body.String())
	}

	// Immediately usable on /sub without restart
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("HK-01", "")+"\n")
	}))
	defer src.Close()
	sub := env.do(http.MethodGet, "/sub?target=mihomo&template=office&url="+url.QueryEscape(src.URL), nil, nil)
	if sub.Code != http.StatusOK || !strings.Contains(sub.Body.String(), "mixed-port: 9999") {
		t.Fatalf("/sub custom template failed: %d\n%s", sub.Code, sub.Body.String())
	}

	// Manual disk drop + POST /api/admin/templates/reload + set default_template
	if err := os.MkdirAll(filepath.Join(tmplDir, "loon"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmplDir, "loon", "office.conf"), []byte("[General]\n[Proxy]\n{{PROXIES}}\n[Proxy Group]\nOffice = select, {{ALL_NODES}}, DIRECT\n[Rule]\nFINAL,Office\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload := env.do(http.MethodPost, "/api/admin/templates/reload", []byte(`{"default_template":"office"}`), authHdr)
	if reload.Code != http.StatusOK {
		t.Fatalf("POST /api/admin/templates/reload failed: %d %s", reload.Code, reload.Body.String())
	}
	subDef := env.do(http.MethodGet, "/sub?target=loon&url="+url.QueryEscape(src.URL), nil, nil)
	if subDef.Code != http.StatusOK || !strings.Contains(subDef.Body.String(), "Office = select, HK-01, DIRECT") {
		t.Fatalf("default template hot-reload on loon failed: %d\n%s", subDef.Code, subDef.Body.String())
	}

	// Delete custom template via Admin API
	del := env.do(http.MethodDelete, "/api/admin/templates/mihomo/office", nil, map[string]string{"Cookie": cookie})
	if del.Code != http.StatusOK {
		t.Fatalf("DELETE custom template failed: %d %s", del.Code, del.Body.String())
	}

	// Regression: Loon-only custom default template must NOT cause 500 on Mihomo/sing-box
	if rec := env.do(http.MethodGet, "/sub?target=mihomo&url="+url.QueryEscape(src.URL), nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("mihomo omitted template with loon-only default returned %d: %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodGet, "/sub?target=singbox&url="+url.QueryEscape(src.URL), nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("singbox omitted template with loon-only default returned %d: %s", rec.Code, rec.Body.String())
	}
	// Explicit nonexistent template for mihomo must still return 400
	if rec := env.do(http.MethodGet, "/sub?target=mihomo&template=office&url="+url.QueryEscape(src.URL), nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("explicit nonexistent template expected 400, got %d", rec.Code)
	}
	// Reserved name "default" must be rejected on PUT
	if rec := env.do(http.MethodPut, "/api/admin/templates/mihomo/default", body, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT reserved template name 'default' expected 400, got %d", rec.Code)
	}
	// Deleting the last copy of active default "office" falls back default to balanced
	delLoon := env.do(http.MethodDelete, "/api/admin/templates/loon/office", nil, map[string]string{"Cookie": cookie})
	if delLoon.Code != http.StatusOK || !strings.Contains(delLoon.Body.String(), `"default_template":"balanced"`) {
		t.Fatalf("DELETE active default template fallback failed: %d %s", delLoon.Code, delLoon.Body.String())
	}

	// Regression: reload-env must fail transactionally without committing runtime config when template reload fails
	beforeCfg := env.cfgMgr.Snapshot()
	if err := os.WriteFile(env.cfgMgr.Snapshot().EnvFile, []byte("SUBCONVERTER_TEMPLATE_DIR="+tmplDir+"\nSUBCONVERTER_MAX_BODY_MB=25\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	brokenPath := filepath.Join(tmplDir, "loon", "broken.conf")
	if err := os.WriteFile(brokenPath, []byte("invalid without proxies placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	reEnv := env.do(http.MethodPost, "/api/admin/reload-env", []byte(`{}`), authHdr)
	if reEnv.Code == http.StatusOK {
		t.Fatalf("reload-env should fail when broken disk template exists, got 200: %s", reEnv.Body.String())
	}
	if afterCfg := env.cfgMgr.Snapshot(); afterCfg.MaxBodyMB != beforeCfg.MaxBodyMB {
		t.Fatalf("reload-env committed partial runtime config on template error: before=%d after=%d", beforeCfg.MaxBodyMB, afterCfg.MaxBodyMB)
	}
	_ = os.Remove(brokenPath)

	// Regression: POST /api/admin/templates/reload must NOT commit new disk templates when requested default_template is invalid
	stagedPath := filepath.Join(tmplDir, "loon", "staged.conf")
	if err := os.WriteFile(stagedPath, []byte("[General]\n[Proxy]\n{{PROXIES}}\n[Rule]\nFINAL,DIRECT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badRel := env.do(http.MethodPost, "/api/admin/templates/reload", []byte(`{"default_template":"nonexistent-def"}`), authHdr)
	if badRel.Code != http.StatusBadRequest {
		t.Fatalf("templates/reload with nonexistent default expected 400, got %d: %s", badRel.Code, badRel.Body.String())
	}
	if _, ok := emit.GetTemplate("loon", "staged"); ok {
		t.Fatalf("templates/reload committed staged disk template despite invalid default_template")
	}
	_ = os.Remove(stagedPath)

	// Regression: deleting active default template while a /sub request is fetching upstream must NOT return 500
	if rec := env.do(http.MethodPut, "/api/admin/templates/mihomo/transient", body, authHdr); rec.Code != http.StatusOK {
		t.Fatalf("PUT transient failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodPost, "/api/admin/templates/reload", []byte(`{"default_template":"transient"}`), authHdr); rec.Code != http.StatusOK {
		t.Fatalf("set transient default failed: %d %s", rec.Code, rec.Body.String())
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	slowSrc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, ssLink("HK-01", "")+"\n")
	}))
	defer slowSrc.Close()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- env.do(http.MethodGet, "/sub?target=mihomo&url="+url.QueryEscape(slowSrc.URL), nil, nil)
	}()
	<-entered
	if delTr := env.do(http.MethodDelete, "/api/admin/templates/mihomo/transient", nil, map[string]string{"Cookie": cookie}); delTr.Code != http.StatusOK {
		t.Fatalf("DELETE transient during in-flight /sub failed: %d %s", delTr.Code, delTr.Body.String())
	}
	close(release)
	inFlightRec := <-done
	if inFlightRec.Code != http.StatusOK || !strings.Contains(inFlightRec.Body.String(), "mixed-port: 9999") {
		t.Fatalf("in-flight /sub failed after concurrent default template deletion: code=%d body=%s", inFlightRec.Code, inFlightRec.Body.String())
	}
	if emit.DefaultTemplateName() != emit.TemplateBalanced {
		t.Fatalf("default template did not fall back to balanced: %q", emit.DefaultTemplateName())
	}
}
