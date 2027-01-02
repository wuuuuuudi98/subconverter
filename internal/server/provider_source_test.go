package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const providerOnlyConfig = `mixed-port: 7890
dns: {enable: true, nameserver: [1.1.1.1]}
proxy-providers:
  sub-a:
    type: http
    url: 'https://provider.example/sub-a.yaml'
    path: ./sub-a.yaml
    interval: 3600
proxy-groups:
  - {name: 节点组, type: select, use: [sub-a]}
rules:
  - MATCH,节点组
`

func TestProviderOnlyConfigSourceTolerated(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("trojan://p@b.example:443#OtherNode\n"))
	}))
	defer plain.Close()
	providerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(providerOnlyConfig))
	}))
	defer providerSrv.Close()
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("garbage not a node\n"))
	}))
	defer emptySrv.Close()

	key, _ := expertCreateSpace(t, env, "p", 200)
	pv := func(body map[string]any, want int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := env.do("POST", "/api/expert/preview", raw, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
		if rec.Code != want {
			t.Fatalf("preview status=%d want %d: %s", rec.Code, want, rec.Body.String())
		}
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// 1. 仅含节点提供者的完整配置：即使 skip_failed=false 也容忍，并返回 configs 供选作模板（含零节点、缓存命中）。
	for i := 0; i < 2; i++ {
		out := pv(map[string]any{"urls": []string{providerSrv.URL}, "target": "mihomo", "options": map[string]any{}}, 200)
		cfgs, _ := out["configs"].([]any)
		if len(cfgs) != 1 || cfgs[0].(map[string]any)["target"] != "mihomo" {
			t.Fatalf("configs = %v, want provider-only full config", out["configs"])
		}
		if out["filtered_count"] != 0.0 {
			t.Fatalf("filtered_count = %v, want 0", out["filtered_count"])
		}
		warns, ok := out["warnings"].([]any)
		if !ok || len(warns) == 0 {
			t.Fatalf("expected warning hint for provider-only source (cache_hit=%v), got %v", out["cache_hit"], out["warnings"])
		}
	}

	// 2. 混合来源：容忍提供者配置来源并正常合并其他来源节点。
	out := pv(map[string]any{"urls": []string{providerSrv.URL, plain.URL}, "target": "mihomo", "options": map[string]any{}}, 200)
	if out["filtered_count"] != 1.0 {
		t.Fatalf("mixed filtered_count = %v, want 1", out["filtered_count"])
	}

	// 3. 其他零节点来源行为不变：非完整配置且无提供者的零节点来源仍报错。
	pv(map[string]any{"urls": []string{providerSrv.URL, emptySrv.URL}, "target": "mihomo", "options": map[string]any{}}, 400)
	pv(map[string]any{"urls": []string{providerSrv.URL, emptySrv.URL}, "target": "mihomo", "skip_failed": false, "options": map[string]any{}}, 400)

	// 4. 实际订阅转换：GET /api/convert 容忍提供者来源合并其他节点；最终零节点仍报错。
	rec := env.do(http.MethodGet, "/api/convert?target=mihomo&url="+url.QueryEscape(providerSrv.URL)+"&url="+url.QueryEscape(plain.URL), nil, nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "OtherNode") {
		t.Fatalf("convert mixed = %d body:\n%s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/api/convert?target=mihomo&url="+url.QueryEscape(providerSrv.URL), nil, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("convert only provider-only (0 nodes) status = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 5. 短链接订阅同样适用。
	saveRec := env.do("POST", "/api/expert/profiles", mustJSON(map[string]any{
		"name": "P", "target": "mihomo", "template": "balanced", "urls": []string{providerSrv.URL, plain.URL}, "options": map[string]any{},
	}), map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
	if saveRec.Code != 200 {
		t.Fatalf("save profile = %d: %s", saveRec.Code, saveRec.Body.String())
	}
	var saved struct {
		SubToken string `json:"sub_token"`
	}
	_ = json.Unmarshal(saveRec.Body.Bytes(), &saved)
	subRec := env.do(http.MethodGet, "/p/"+saved.SubToken, nil, nil)
	if subRec.Code != 200 || !strings.Contains(subRec.Body.String(), "OtherNode") {
		t.Fatalf("short sub mixed = %d body:\n%s", subRec.Code, subRec.Body.String())
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
