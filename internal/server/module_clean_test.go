package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"subconverter/internal/profile"
)

var danglingGroupConfig = "mixed-port: 7899\nproxies:\n  - {name: 香港A, type: ss, server: 9.9.9.1, port: 1, cipher: aes-128-gcm, password: pw}\nproxy-groups:\n  - {name: " + strings.Repeat("长", 200) + ", type: select, proxies: [香港A]}\nrules:\n  - MATCH,直连组\n"

func hasHan(s string) bool {
	for _, r := range s {
		if r >= 0x4e00 && r <= 0x9fff {
			return true
		}
	}
	return false
}

func TestImportedModulesValidatedConsistently(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("trojan://p@b.example:443#OtherB\n"))
	}))
	defer plain.Close()
	key, _ := expertCreateSpace(t, env, "mc", 200)

	call := func(method, path string, body any) (int, string, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := env.do(method, path, raw, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, rec.Body.String(), out
	}

	// 1. 导入阶段就拒绝会存不下的配置（如组成员解析后为空）。
	impCode, impBody, _ := call("POST", "/api/expert/import", map[string]any{"content": danglingGroupConfig, "filename": "empty-group.yaml"})
	if impCode == 200 {
		t.Fatalf("import of unsavable config succeeded: %s", impBody)
	}
	var errObj map[string]string
	_ = json.Unmarshal([]byte(impBody), &errObj)
	if !hasHan(errObj["error"]) || strings.Contains(errObj["error"], "invalid input") {
		t.Fatalf("import error should be specific Chinese text, got %q", errObj["error"])
	}

	// 正常导入后：预览在缺规则、缺节点组、模块字段非法时拒绝，并返回 CleanModules 的中文原因。
	_, _, imp := call("POST", "/api/expert/import", map[string]any{"content": importConfig, "filename": "ok.yaml"})
	id := imp["import_id"].(string)
	mods := imp["modules"].(map[string]any)
	baseBody := map[string]any{"name": "V", "target": "mihomo", "template": "@imported", "import_id": id, "urls": []string{plain.URL},
		"static_nodes": imp["nodes_text"].(string), "options": map[string]any{}, "modules": mods}

	withMods := func(m map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range baseBody {
			out[k] = v
		}
		out["modules"] = m
		return out
	}

	// 缺规则
	code, body, _ := call("POST", "/api/expert/preview", withMods(map[string]any{"groups": mods["groups"], "rules": []any{}}))
	if code != 400 {
		t.Fatalf("preview without rules status=%d, want 400: %s", code, body)
	}
	// 缺节点组
	code, body, _ = call("POST", "/api/expert/preview", withMods(map[string]any{"groups": []any{}, "rules": mods["rules"]}))
	if code != 400 {
		t.Fatalf("preview without groups status=%d, want 400: %s", code, body)
	}
	// 字段非法（组类型不存在），中文说明应来自 CleanModules 而非笼统 invalid input
	code, body, _ = call("POST", "/api/expert/preview", withMods(map[string]any{
		"groups": []any{map[string]any{"name": "选择", "type": "bogus-type", "members": []any{"香港A"}}}, "rules": mods["rules"],
	}))
	if code != 400 {
		t.Fatalf("preview invalid group type status=%d, want 400: %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &errObj)
	if !hasHan(errObj["error"]) || strings.Contains(errObj["error"], "invalid input") {
		t.Fatalf("CleanModules Chinese error not surfaced in preview: %q", errObj["error"])
	}
	// 保存同样拒绝且返回中文具体说明
	code, body, _ = call("POST", "/api/expert/profiles", withMods(map[string]any{
		"groups": []any{map[string]any{"name": "选择", "type": "bogus-type", "members": []any{"香港A"}}}, "rules": mods["rules"],
	}))
	if code != 400 {
		t.Fatalf("save invalid group type status=%d, want 400: %s", code, body)
	}
	_ = json.Unmarshal([]byte(body), &errObj)
	if !utf8.ValidString(errObj["error"]) || !hasHan(errObj["error"]) || strings.Contains(errObj["error"], "invalid input") {
		t.Fatalf("save error not specific Chinese: %q", errObj["error"])
	}

	// 上述预览/保存校验失败都没有消耗 import_id，最终仍能正常保存。
	code, body, _ = call("POST", "/api/expert/profiles", baseBody)
	if code != 200 {
		t.Fatalf("save after failed previews/validations status=%d, want 200: %s", code, body)
	}
}

func TestCrossTargetDropsJSONRuleWithDegrade(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("trojan://p@b.example:443#NodeX\n"))
	}))
	defer plain.Close()
	key, _ := expertCreateSpace(t, env, "xj", 200)

	in := profile.ProfileInput{
		Name: "SB", Target: "singbox",
		URLs: []string{plain.URL},
		Modules: &profile.ProfileModules{
			Groups: []profile.ProxyGroupSpec{{Name: "proxy", Type: "select", Members: []string{"NodeX"}}},
			Rules: []profile.RoutingRuleSpec{
				{Type: "JSON", Value: `{"port":443,"outbound":"proxy"}`, Policy: "proxy"},
				{Type: "MATCH", Policy: "proxy"},
			},
		},
	}
	rec := env.do("POST", "/api/expert/profiles", mustJSON(in), map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
	if rec.Code != 200 {
		t.Fatalf("create singbox profile = %d: %s", rec.Code, rec.Body.String())
	}
	var saved struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &saved)

	out := env.do("GET", "/p/"+saved.SubToken+"?target=mihomo", nil, nil)
	if out.Code != 200 {
		t.Fatalf("override convert status = %d: %s", out.Code, out.Body.String())
	}
	if got := out.Header().Get("X-Degraded-Params"); got != "1" {
		t.Fatalf("X-Degraded-Params = %q, want 1 body:\n%s", got, out.Body.String())
	}
	if strings.Contains(out.Body.String(), `"port":443`) || strings.Contains(out.Body.String(), `"outbound"`) {
		t.Fatalf("JSON rule leaked into mihomo output:\n%s", out.Body.String())
	}
}
