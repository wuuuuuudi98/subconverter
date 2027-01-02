package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const importConfig = `mixed-port: 7899
hosts: {router.lan: 192.168.1.1}
dns: {enable: true, nameserver: [1.1.1.1]}
proxies:
  - {name: 香港A, type: ss, server: 9.9.9.1, port: 1, cipher: aes-128-gcm, password: RAWSECRET}
  - {name: 美国A, type: ss, server: 9.9.9.2, port: 1, cipher: aes-128-gcm, password: RAWSECRET}
proxy-groups:
  - {name: 选择, type: select, proxies: [香港A, 美国A]}
rule-providers:
  ads: {type: http, behavior: domain, url: 'https://r/ads.yaml', path: ./ads.yaml, interval: 1}
rules:
  - RULE-SET,ads,REJECT
  - MATCH,选择
`

func TestExpertImportConfigFlow(t *testing.T) {
	env, dir := expertNewEnv(t, "SUBCONVERTER_ALLOW_PRIVATE_FETCH=true\nSUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("trojan://p@b.example:443#OtherB\n"))
	}))
	defer plain.Close()
	full := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(importConfig)) }))
	defer full.Close()
	keyA, _ := expertCreateSpace(t, env, "a", 200)
	keyB, _ := expertCreateSpace(t, env, "b", 200)
	call := func(key, method, path string, body any, want int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := env.do(method, path, raw, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
		if rec.Code != want {
			t.Fatalf("%s %s = %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}

	// 预览能认出哪个来源是完整配置，缓存命中时同样返回。
	for i := 0; i < 2; i++ {
		pv := call(keyA, "POST", "/api/expert/preview", map[string]any{"urls": []string{plain.URL, full.URL}, "target": "mihomo", "options": map[string]any{}}, 200)
		cfgs := pv["configs"].([]any)
		if len(cfgs) != 1 || cfgs[0].(map[string]any)["index"] != 1.0 || cfgs[0].(map[string]any)["target"] != "mihomo" {
			t.Fatalf("configs = %v", cfgs)
		}
	}
	// 来自订阅：节点由来源继续拉取，不重复带入。
	if got := call(keyA, "POST", "/api/expert/import", map[string]any{"url": full.URL}, 200); got["nodes_text"] != "" || got["name"] != "127.0.0.1" {
		t.Fatalf("url import = %v", got)
	}
	call(keyA, "POST", "/api/expert/import", map[string]any{"content": "trojan://p@a:1#x"}, 422)

	imp := call(keyA, "POST", "/api/expert/import", map[string]any{"content": importConfig, "filename": `C:\x\my.yaml`}, 200)
	id := imp["import_id"].(string)
	if imp["name"] != "my.yaml" || imp["node_count"] != 2.0 || !strings.Contains(imp["settings"].(string), "router.lan") {
		t.Fatalf("import = %v", imp)
	}
	// 保存之前不落盘。
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, _ error) error {
		if fi != nil && !fi.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "RAWSECRET") || strings.Contains(string(b), "router.lan") {
				t.Errorf("import written to disk before save: %s", p)
			}
		}
		return nil
	})

	body := map[string]any{"name": "P", "target": "mihomo", "template": "@imported", "import_id": id, "urls": []string{plain.URL},
		"static_nodes": "trojan://p@c.example:443#Mine\n" + imp["nodes_text"].(string), "strict": true, "options": map[string]any{}, "modules": imp["modules"]}
	call(keyB, "POST", "/api/expert/profiles", body, 400) // 其他口令不能使用
	if pv := call(keyA, "POST", "/api/expert/preview", body, 200); !strings.Contains(pv["config_preview"].(string), "mixed-port: 7899") || pv["filtered_count"] != 4.0 {
		t.Fatalf("preview = %v", pv)
	}
	body["base_settings"] = "rules: []"
	call(keyA, "POST", "/api/expert/profiles", body, 400) // 校验失败不应销毁导入
	delete(body, "base_settings")
	saved := call(keyA, "POST", "/api/expert/profiles", body, 200)
	call(keyA, "POST", "/api/expert/profiles", body, 400) // 阅后即焚

	sub := "/p/" + saved["sub_token"].(string)
	out := env.do("GET", sub, nil, nil).Body.String()
	for _, want := range []string{"mixed-port: 7899", "router.lan: 192.168.1.1", "- RULE-SET,ads,REJECT", "- 香港A", "- OtherB", "- Mine", "https://r/ads.yaml"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	// 换客户端输出时改用内置模板，不能引用原配置的规则集。
	if s := env.do("GET", sub+"?target=surge", nil, nil); s.Code != 200 || strings.Contains(s.Body.String(), "RULE-SET,ads,") || !strings.Contains(s.Body.String(), "OtherB") {
		t.Errorf("surge override %d:\n%s", s.Code, s.Body.String())
	}

	// 再次编辑不需要重新导入，其他设置可以修改。
	item := "/api/expert/profiles/" + saved["id"].(string)
	got := call(keyA, "GET", item, nil, 200)
	if got["base"].(map[string]any)["name"] != "my.yaml" {
		t.Fatalf("base = %v", got["base"])
	}
	delete(body, "import_id")
	body["base_settings"] = "mixed-port: 7000"
	call(keyA, "PUT", item, body, 200)
	if out := env.do("GET", sub, nil, nil).Body.String(); !strings.Contains(out, "mixed-port: 7000") || strings.Contains(out, "router.lan") {
		t.Errorf("edited settings not used:\n%s", out)
	}
	body["template"] = "balanced"
	if r := call(keyA, "PUT", item, body, 200); r["base"] != nil {
		t.Errorf("base kept after switching template: %v", r["base"])
	}

	id = call(keyA, "POST", "/api/expert/import", map[string]any{"content": importConfig}, 200)["import_id"].(string)
	call(keyA, "DELETE", "/api/expert/import?id="+id, nil, 200)
	body["template"], body["import_id"] = "@imported", id
	call(keyA, "POST", "/api/expert/preview", body, 400)
}

func TestExpertImportConcurrentSaveOnlyOnce(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("trojan://p@b.example:443#OtherB\n"))
	}))
	defer plain.Close()
	key, _ := expertCreateSpace(t, env, "conc", 200)

	doJSON := func(method, path string, body any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		rec := env.do(method, path, raw, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
		out := map[string]any{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	importOnce := func() map[string]any {
		t.Helper()
		code, out := doJSON("POST", "/api/expert/import", map[string]any{"content": importConfig, "filename": "c.yaml"})
		if code != 200 {
			t.Fatalf("import status=%d: %v", code, out)
		}
		return out
	}

	imp := importOnce()
	id := imp["import_id"].(string)
	body := map[string]any{"name": "C", "target": "mihomo", "template": "@imported", "import_id": id, "urls": []string{plain.URL},
		"static_nodes": imp["nodes_text"].(string), "strict": true, "options": map[string]any{}, "modules": imp["modules"]}

	const n = 16
	codes := make([]int, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i], _ = doJSON("POST", "/api/expert/profiles", body)
		}(i)
	}
	close(start)
	wg.Wait()
	okCount := 0
	for _, c := range codes {
		if c == 200 {
			okCount++
		} else if c != 400 {
			t.Errorf("unexpected loser status %d (all codes %v)", c, codes)
		}
	}
	if okCount != 1 {
		t.Fatalf("successful concurrent saves = %d, want 1 (codes %v)", okCount, codes)
	}

	// 保存校验失败归还占用：失败后不并发即可立刻重试成功。
	imp2 := importOnce()
	id2 := imp2["import_id"].(string)
	body2 := map[string]any{"name": "C2", "target": "mihomo", "template": "@imported", "import_id": id2, "urls": []string{plain.URL},
		"static_nodes": imp2["nodes_text"].(string), "strict": true, "options": map[string]any{}, "modules": imp2["modules"]}
	// 先保存一个普通方案，再用 import_id 走 PUT 更新路径验证占用与失败归还。
	savedCode, saved := doJSON("POST", "/api/expert/profiles", map[string]any{"name": "base", "target": "mihomo", "template": "balanced", "urls": []string{plain.URL}, "options": map[string]any{}})
	if savedCode != 200 {
		t.Fatalf("seed profile status=%d: %v", savedCode, saved)
	}
	putURL := "/api/expert/profiles/" + saved["id"].(string)
	badPut := map[string]any{}
	for k, v := range body2 {
		badPut[k] = v
	}
	badPut["base_settings"] = "rules: []"
	if code, _ := doJSON("PUT", putURL, badPut); code != 400 {
		t.Fatalf("bad PUT status=%d, want 400", code)
	}
	// 预览不独占：PUT 前多次预览都能读同一个 import_id。
	for i := 0; i < 2; i++ {
		if code, out := doJSON("POST", "/api/expert/preview", badPutWithoutSettings(body2)); code != 200 {
			t.Fatalf("preview with import_id status=%d: %v", code, out)
		}
	}
	if code, out := doJSON("PUT", putURL, body2); code != 200 {
		t.Fatalf("PUT retry after failure status=%d: %v", code, out)
	}
	if code, out := doJSON("PUT", putURL, body2); code == 200 {
		t.Fatalf("reused import_id on PUT succeeded unexpectedly: %v", out)
	}
}

func badPutWithoutSettings(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	delete(out, "base_settings")
	return out
}
