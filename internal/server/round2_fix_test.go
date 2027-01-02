package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"subconverter/internal/profile"
	"subconverter/internal/server"
)

func round2Call(t *testing.T, router http.Handler, key, method, path string, body any, headers ...map[string]string) (int, map[string]any, string, http.Header) {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	h := map[string]string{"Content-Type": "application/json"}
	if key != "" {
		h["X-Space-Key"] = key
	}
	for _, extra := range headers {
		for k, v := range extra {
			h[k] = v
		}
	}
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	for k, v := range h {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String(), rec.Header()
}

func TestRound2DNSValidationHTTP(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	key, _ := expertCreateSpace(t, env, "dns", 200)
	r := env.router

	// 内置与导入模板：坏 mihomo DNS 在预览与保存均返回 400 和具体中文原因。
	for _, tmpl := range []string{"balanced", profile.ImportedTemplate} {
		var body map[string]any
		if tmpl == profile.ImportedTemplate {
			impCode, imp, _, _ := round2Call(t, r, key, "POST", "/api/expert/import", map[string]any{"content": importConfig})
			if impCode != 200 {
				t.Fatalf("import = %d %v", impCode, imp)
			}
			mods := imp["modules"].(map[string]any)
			mods["dns"] = "nameserver: ["
			body = map[string]any{"name": "bad-dns", "target": "mihomo", "template": tmpl, "import_id": imp["import_id"], "modules": mods, "static_nodes": imp["nodes_text"]}
		} else {
			body = map[string]any{"name": "bad-dns-builtin", "target": "mihomo", "template": tmpl, "static_nodes": "trojan://p@b.example:443#NodeB", "options": map[string]any{},
				"modules": map[string]any{"dns": "nameserver: ["}}
		}
		code, pv, _, _ := round2Call(t, r, key, "POST", "/api/expert/preview", body)
		if code != 400 || pv["error"] == nil || !strings.Contains(fmt.Sprint(pv["error"]), "DNS") {
			t.Fatalf("template %s preview bad DNS = %d %v, want 400 with Chinese DNS reason", tmpl, code, pv)
		}
		scode, sv, _, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", body)
		if scode != 400 || fmt.Sprint(sv["error"]) != fmt.Sprint(pv["error"]) {
			t.Fatalf("template %s save bad DNS = %d %v (preview msg %v)", tmpl, scode, sv, pv["error"])
		}
		// 修正 DNS 后用同一 import_id 仍能保存成功（失败不消耗）。
		if tmpl == profile.ImportedTemplate {
			mods := body["modules"].(map[string]any)
			mods["dns"] = "enable: true\nnameserver: [223.5.5.5]"
			okCode, saved, _, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", body)
			if okCode != 200 {
				t.Fatalf("retry save after DNS failure = %d %v", okCode, saved)
			}
			_, _, subOut, _ := round2Call(t, r, "", "GET", "/p/"+saved["sub_token"].(string), nil)
			if !strings.Contains(subOut, "223.5.5.5") || !strings.Contains(subOut, "dns") {
				t.Fatalf("valid imported DNS not exported:\n%s", subOut)
			}
		}
	}

	// 内置模板合法 DNS 正向：保存与 PUT 更新均成功。
	okBody := map[string]any{"name": "ok-dns", "target": "mihomo", "template": "balanced", "static_nodes": "trojan://p@b.example:443#NodeB", "options": map[string]any{},
		"modules": map[string]any{"dns": "enable: true\nnameserver: [198.18.0.1]"}}
	code, saved, raw, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", okBody)
	if code != 200 {
		t.Fatalf("save valid mihomo DNS = %d %s", code, raw)
	}
	itemPath := "/api/expert/profiles/" + saved["id"].(string)
	code, _, raw, _ = round2Call(t, r, key, "PUT", itemPath, okBody)
	if code != 200 {
		t.Fatalf("PUT valid mihomo DNS = %d %s", code, raw)
	}
	okBody["modules"] = map[string]any{"dns": "nameserver: ["}
	if code, _, raw, _ := round2Call(t, r, key, "PUT", itemPath, okBody); code != 400 {
		t.Fatalf("PUT bad mihomo DNS = %d want 400: %s", code, raw)
	}

	// 旧方案（直接经 store 落库的历史坏 DNS）读取与重编不受影响。
	st, err := profile.NewStore(filepath.ToSlash(t.TempDir()), env.cfgMgr.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	sp, plainKey, err := st.CreateSpace("legacy", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := st.CreateProfile(sp.OwnerID, profile.ProfileInput{
		Name: "legacy", Target: "mihomo", Template: "balanced", StaticNodes: "trojan://p@b.example:443#NodeB",
		Modules: &profile.ProfileModules{DNS: "- 不是映射的列表项"},
	})
	if err != nil {
		t.Fatalf("store CreateProfile for legacy DNS = %v", err)
	}
	legacyRouter := server.NewRouterWithProfileStore(env.cfgMgr, env.logMgr, env.metrics, st)
	if code, _, raw, _ := round2Call(t, legacyRouter, plainKey, "GET", "/api/expert/profiles/"+legacy.ID, nil); code != 200 {
		t.Fatalf("legacy profile GET = %d %s", code, raw)
	}
	if code, _, body, _ := round2Call(t, legacyRouter, "", "GET", "/p/"+legacy.SubToken, nil); code != 200 {
		t.Fatalf("legacy profile subscription export = %d %s", code, body)
	}
}

func TestRound2CrossTargetDNSHTTP(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	key, _ := expertCreateSpace(t, env, "xdns", 200)
	r := env.router

	create := func(body map[string]any) map[string]any {
		t.Helper()
		code, out, raw, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", body)
		if code != 200 {
			t.Fatalf("create profile = %d: %s", code, raw)
		}
		return out
	}

	// mihomo YAML DNS 换 Surge：不泄漏 YAML，且记录 dns_target_dropped 降级（经降级头与内部单测双重验证）。
	m := create(map[string]any{"name": "m", "target": "mihomo", "template": "balanced", "static_nodes": "trojan://synthetic@n.example:443#Node",
		"options": map[string]any{}, "modules": map[string]any{"dns": "enable: true\nnameserver: [192.0.2.1]"}})
	code, _, body, hdr := round2Call(t, r, "", "GET", "/p/"+m["sub_token"].(string)+"?target=surge", nil)
	if code != 200 || strings.Contains(body, "192.0.2.1") {
		t.Fatalf("mihomo->surge DNS leaked or failed: code=%d body:\n%s", code, body)
	}
	if hdr.Get("X-Degraded-Params") != "1" {
		t.Fatalf("mihomo->surge X-Degraded-Params = %q, want 1 (dns_target_dropped)", hdr.Get("X-Degraded-Params"))
	}
	// 正向：同客户端 DNS 不变。
	code, _, body, hdr = round2Call(t, r, "", "GET", "/p/"+m["sub_token"].(string), nil)
	if code != 200 || !strings.Contains(body, "192.0.2.1") || hdr.Get("X-Degraded-Params") != "0" {
		t.Fatalf("same target mihomo DNS changed: code=%d hdr=%v body:\n%s", code, hdr.Get("X-Degraded-Params"), body)
	}

	// 语法兼容 Surge <-> Surfboard：保留 DNS 且不计降级。
	s := create(map[string]any{"name": "s", "target": "surge", "template": "default", "static_nodes": "trojan://synthetic@n.example:443#Node",
		"options": map[string]any{}, "modules": map[string]any{"dns": "dns-server = 1.1.1.1"}})
	code, _, body, hdr = round2Call(t, r, "", "GET", "/p/"+s["sub_token"].(string)+"?target=surfboard", nil)
	if code != 200 || !strings.Contains(body, "dns-server = 1.1.1.1") || hdr.Get("X-Degraded-Params") != "0" {
		t.Fatalf("surge->surfboard DNS not preserved: code=%d hdr=%v body:\n%s", code, hdr.Get("X-Degraded-Params"), body)
	}

	// UA 自动识别路径：auto 模块按 mihomo 处理，Clash UA 保留 DNS 且不降级；Surge UA 清空并降级；坏 YAML DNS 保存 400。
	a := create(map[string]any{"name": "a", "target": "auto", "template": "default", "static_nodes": "trojan://synthetic@n.example:443#Node",
		"options": map[string]any{}, "modules": map[string]any{"dns": "enable: true\nnameserver: [192.0.2.1]"}})
	code, _, body, hdr = round2Call(t, r, "", "GET", "/p/"+a["sub_token"].(string), nil, map[string]string{"User-Agent": "clash.meta/1.18"})
	if code != 200 || !strings.Contains(body, "192.0.2.1") || hdr.Get("X-Degraded-Params") != "0" {
		t.Fatalf("auto target with Clash UA should keep DNS without degrade: code=%d hdr=%q body:\n%s", code, hdr.Get("X-Degraded-Params"), body)
	}
	code, pvBadAuto, _, _ := round2Call(t, r, key, "POST", "/api/expert/preview", map[string]any{
		"target": "auto", "static_nodes": "trojan://synthetic@n.example:443#Node", "options": map[string]any{},
		"modules": map[string]any{"dns": "nameserver: ["},
	})
	if code != 400 || !strings.Contains(fmt.Sprint(pvBadAuto["error"]), "DNS") {
		t.Fatalf("auto target preview bad YAML DNS = %d %v, want 400 with DNS reason", code, pvBadAuto)
	}
	code, svBadAuto, rawBadAuto, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", map[string]any{
		"name": "bad-auto", "target": "auto", "template": "default", "static_nodes": "trojan://synthetic@n.example:443#Node",
		"options": map[string]any{}, "modules": map[string]any{"dns": "nameserver: ["},
	})
	if code != 400 || !strings.Contains(fmt.Sprint(svBadAuto["error"]), "DNS") {
		t.Fatalf("auto target save bad YAML DNS = %d %s, want 400 with Chinese DNS reason", code, rawBadAuto)
	}
	code, _, body, hdr = round2Call(t, r, "", "GET", "/p/"+a["sub_token"].(string), nil, map[string]string{"User-Agent": "Surge/6.0.0"})
	if code != 200 || strings.Contains(body, "192.0.2.1") || hdr.Get("X-Degraded-Params") != "1" {
		t.Fatalf("auto target with Surge UA leaked DNS: code=%d hdr=%v body:\n%s", code, hdr.Get("X-Degraded-Params"), body)
	}
	code, _, body, _ = round2Call(t, r, "", "GET", "/p/"+m["sub_token"].(string)+"?target=auto", nil, map[string]string{"User-Agent": "Surge/6.0.0"})
	if code != 200 || strings.Contains(body, "192.0.2.1") {
		t.Fatalf("mihomo with ?target=auto & Surge UA leaked DNS: code=%d body:\n%s", code, body)
	}

	// 导入模板 Base 分支换客户端：换用目标模板 DNS 并记录降级。
	_, imp, _, _ := round2Call(t, r, key, "POST", "/api/expert/import", map[string]any{"content": importConfig})
	code, saved, raw, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", map[string]any{
		"name": "imp2", "target": "mihomo", "template": "@imported", "import_id": imp["import_id"], "modules": imp["modules"],
		"static_nodes": imp["nodes_text"],
	})
	if code != 200 {
		t.Fatalf("save imported profile = %d %s", code, raw)
	}
	code, _, body, hdr = round2Call(t, r, "", "GET", "/p/"+saved["sub_token"].(string)+"?target=surge", nil)
	if code != 200 || hdr.Get("X-Degraded-Params") != "1" {
		t.Fatalf("imported Base cross-target missing dns_target_dropped: code=%d hdr=%q body:\n%s", code, hdr.Get("X-Degraded-Params"), body)
	}
}

func TestRound2StaticNodesLimitConsistent(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	key, _ := expertCreateSpace(t, env, "lim", 200)
	r := env.router

	var b strings.Builder
	b.WriteString("proxies:\n")
	for i := 0; i < 3700; i++ {
		fmt.Fprintf(&b, "  - {name: N%d, type: ss, server: 192.0.2.1, port: 443, cipher: aes-128-gcm, password: %s}\n", i, strings.Repeat("x", 60))
	}
	b.WriteString("proxy-groups:\n  - {name: P, type: select, proxies: [DIRECT]}\nrules: ['MATCH,P']\n")

	// 先占满同用户 3 个缓存名额，随后超限导入失败不得挤出已有项（不占用缓存名额）。
	var ids []string
	for i := 0; i < maxOwnerImportsForTest; i++ {
		code, imp, raw, _ := round2Call(t, r, key, "POST", "/api/expert/import", map[string]any{"content": importConfig, "filename": fmt.Sprintf("s%d.yaml", i)})
		if code != 200 {
			t.Fatalf("seed import %d = %d %s", i, code, raw)
		}
		ids = append(ids, imp["import_id"].(string))
	}

	icode, imp, raw, _ := round2Call(t, r, key, "POST", "/api/expert/import", map[string]any{"content": b.String(), "filename": "big.yaml"})
	if icode != 400 {
		t.Fatalf("oversized import status = %d, want 400: %s", icode, raw)
	}
	impMsg := fmt.Sprint(imp["error"])
	if !strings.Contains(impMsg, fmt.Sprint(profile.MaxStaticNodesBytes>>10)) || !strings.Contains(impMsg, "订阅链接") {
		t.Fatalf("import oversized message should state limit and suggest subscription URL: %q", impMsg)
	}
	// 已有 3 份缓存的第一份未被挤掉，仍可预览。
	if code, pv, raw, _ := round2Call(t, r, key, "POST", "/api/expert/preview", map[string]any{
		"target": "mihomo", "template": "@imported", "import_id": ids[0], "modules": map[string]any{},
	}); code == 400 && strings.Contains(fmt.Sprint(pv["error"]), "过期或已使用") {
		t.Fatalf("rejected oversized import evicted existing cached item: %s", raw)
	}

	oversized := strings.Repeat("a", profile.MaxStaticNodesBytes+1)
	pcode, pvBody, _, _ := round2Call(t, r, key, "POST", "/api/expert/preview", map[string]any{
		"target": "mihomo", "static_nodes": oversized, "options": map[string]any{},
	})
	scode, svBody, _, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", map[string]any{
		"name": "big", "target": "mihomo", "template": "balanced", "static_nodes": oversized, "options": map[string]any{},
	})
	if pcode != 400 || scode != 400 {
		t.Fatalf("oversized static_nodes preview=%d save=%d, want both 400", pcode, scode)
	}
	if fmt.Sprint(pvBody["error"]) != impMsg || fmt.Sprint(svBody["error"]) != impMsg {
		t.Fatalf("limit messages differ: import=%q preview=%q save=%q", impMsg, pvBody["error"], svBody["error"])
	}
	// PUT 保存超限也是同一中文提示。
	seedCode, seed, _, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", map[string]any{
		"name": "ok", "target": "mihomo", "template": "balanced", "static_nodes": "trojan://p@b.example:443#N", "options": map[string]any{},
	})
	if seedCode != 200 {
		t.Fatalf("seed profile save failed: %d", seedCode)
	}
	_, putBody, _, _ := round2Call(t, r, key, "PUT", "/api/expert/profiles/"+seed["id"].(string), map[string]any{
		"name": "ok", "target": "mihomo", "template": "balanced", "static_nodes": oversized, "options": map[string]any{},
	})
	if fmt.Sprint(putBody["error"]) != impMsg {
		t.Fatalf("PUT oversized message = %q, want %q", putBody["error"], impMsg)
	}

	// 正向边界：刚好等于上限可以保存成功。
	exact := strings.Repeat("b", profile.MaxStaticNodesBytes)
	ecode, _, raw, _ := round2Call(t, r, key, "POST", "/api/expert/profiles", map[string]any{
		"name": "exact", "target": "mihomo", "template": "balanced", "static_nodes": exact, "options": map[string]any{},
	})
	if ecode != 200 {
		t.Fatalf("exact-limit static_nodes save = %d, want 200: %s", ecode, raw)
	}
}

const maxOwnerImportsForTest = 3
