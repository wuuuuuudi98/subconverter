package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const epOnlySingBoxOmit = `{"log":{"level":"error"},"endpoints":[{"type":"wireguard","tag":"wg-ep","address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"192.0.2.1","port":51820,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"]}]}],"route":{"final":"wg-ep"}}`

func TestEndpointsOnlySourceMergePreviewSaveAndSub(t *testing.T) {

	mux := http.NewServeMux()
	mux.HandleFunc("/nodes", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("trojan://pw1@a.example:443#NodeA\ntrojan://pw2@b.example:443#NodeB\n"))
	})
	mux.HandleFunc("/ep-omit", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(epOnlySingBoxOmit))
	})
	mux.HandleFunc("/ep-empty", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Replace(epOnlySingBoxOmit, `{"log":`, `{"outbounds":[],`+`"log":`, 1)))
	})
	// 普通 0 节点来源（非完整配置也非节点订阅）：预期仍报 zero valid nodes
	mux.HandleFunc("/zero", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("STATUS=ok\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, tc := range []struct{ name, path string }{
		{"outbounds_omitted", "/ep-omit"},
		{"outbounds_empty", "/ep-empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_ENABLED=true\nSUBCONVERTER_EXPERT_ALLOW_STATIC_NODES=true\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\nSUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
			key, _ := expertCreateSpace(t, env, "ep", 200)
			call := func(method, path string, body any, keyAuth bool) (int, string, map[string]any) {
				t.Helper()
				raw, _ := json.Marshal(body)
				hdr := map[string]string{}
				if keyAuth {
					hdr["X-Space-Key"] = key
					hdr["Content-Type"] = "application/json"
				}
				rec := env.do(method, path, raw, hdr)
				m := map[string]any{}
				_ = json.Unmarshal(rec.Body.Bytes(), &m)
				return rec.Code, rec.Body.String(), m
			}

			urlNodes := srv.URL + "/nodes"
			urlEp := srv.URL + tc.path

			// 1) URL 导入 endpoint-only 配置为模板
			impCode, impBody, imp := call("POST", "/api/expert/import", map[string]any{"url": urlEp, "target": "singbox"}, true)
			if impCode != 200 {
				t.Fatalf("import endpoint-only via URL failed: %d %s", impCode, impBody)
			}
			if imp["target"] != "singbox" || imp["import_id"] == nil {
				t.Fatalf("unexpected import response: %s", impBody)
			}
			impWarnings := map[string]bool{}
			if ws, ok := imp["warnings"].([]any); ok {
				for _, w := range ws {
					if s, ok := w.(string); ok {
						impWarnings[s] = true
					}
				}
			}
			wantNoNodeWarn := "这份配置里没有可合并的节点，保存前请至少添加一个订阅链接或自建节点"
			if !impWarnings[wantNoNodeWarn] {
				t.Errorf("import warnings missing no-mergeable-node hint, got: %v", imp["warnings"])
			}
			id := imp["import_id"].(string)
			mods := imp["modules"].(map[string]any)

			// 2) 预览：两个 URL（正常节点订阅 + endpoint-only 配置）不报错，configs 里识别出它
			pvCode, pvBody, pv := call("POST", "/api/expert/preview", map[string]any{
				"name": "PV", "target": "singbox", "template": "@imported", "import_id": id, "modules": mods,
				"urls": []string{urlNodes, urlEp}, "options": map[string]any{}, "skip_failed": false,
			}, true)
			if pvCode != 200 {
				t.Fatalf("preview with endpoint-only source failed: %d %s", pvCode, pvBody)
			}
			foundCfg := false
			if cfgs, ok := pv["configs"].([]any); ok {
				for _, c := range cfgs {
					m, _ := c.(map[string]any)
					if m != nil && m["index"] == float64(1) && m["target"] == "singbox" {
						foundCfg = true
					}
				}
			}
			if !foundCfg {
				t.Errorf("preview configs missing endpoint-only source index=1: %v", pv["configs"])
			}
			// 预览的 warnings 若提到第 2 个来源，不应是 providers_only 的“仅含节点提供者”说明
			if ws, ok := pv["warnings"].([]any); ok {
				for _, w := range ws {
					s, _ := w.(string)
					if strings.Contains(s, "仅含节点提供者") {
						t.Errorf("endpoints-only source reused providers_only warning text: %s", s)
					}
				}
			}

			// 3) 保存方案（带两个 URL，不改动“至少一个订阅或自建节点”规则）
			svCode, svBody, sv := call("POST", "/api/expert/profiles", map[string]any{
				"name": "EPProf", "target": "singbox", "template": "@imported", "import_id": id, "modules": mods,
				"urls": []string{urlNodes, urlEp}, "options": map[string]any{},
			}, true)
			if svCode != 200 {
				t.Fatalf("save profile failed: %d %s", svCode, svBody)
			}
			token, _ := sv["sub_token"].(string)
			if token == "" {
				t.Fatalf("no sub_token in save response: %s", svBody)
			}

			// 4) 短链访问：返回 200，含 WG endpoint 与另一订阅节点，过真实 sing-box check
			subRec := env.do("GET", "/p/"+token, nil, nil)
			if subRec.Code != http.StatusOK {
				t.Fatalf("sub link returned %d, want 200: %s", subRec.Code, subRec.Body.String())
			}
			subBody := subRec.Body.String()
			var doc map[string]any
			if err := json.Unmarshal([]byte(subBody), &doc); err != nil {
				t.Fatalf("sub output not JSON: %v\n%s", err, subBody)
			}
			eps, _ := doc["endpoints"].([]any)
			hasWGEP := false
			for _, e := range eps {
				if m, ok := e.(map[string]any); ok && m["tag"] == "wg-ep" {
					hasWGEP = true
				}
			}
			if !hasWGEP {
				t.Errorf("sub output missing WG endpoint wg-ep:\n%s", subBody)
			}
			obs, _ := doc["outbounds"].([]any)
			nodeFound := false
			for _, o := range obs {
				if m, ok := o.(map[string]any); ok {
					if tag, _ := m["tag"].(string); strings.Contains(tag, "NodeA") || strings.Contains(tag, "NodeB") {
						nodeFound = true
					}
				}
			}
			if !nodeFound {
				t.Errorf("sub output missing nodes from other subscription:\n%s", subBody)
			}
			t.Run("sing-box check", func(t *testing.T) {
				bin := lookupSingBoxForTest()
				if bin == "" {
					t.Skip("sing-box 二进制不可用（未设置 SINGBOX_BIN 且 PATH 中无 sing-box），跳过内核检查")
				}
				dir := t.TempDir()
				f := filepath.Join(dir, "sub.json")
				if err := os.WriteFile(f, []byte(subBody), 0o600); err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command(bin, "check", "-D", dir, "-c", f)
				cmd.Dir = dir
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("sing-box check failed on sub output: %v\n%s\nconfig:\n%s", err, out, subBody)
				}
			})

			// 5) 普通 0 节点来源仍按原样报错
			zCode, zBody, _ := call("POST", "/api/expert/preview", map[string]any{
				"name": "Z", "target": "singbox", "urls": []string{urlNodes, srv.URL + "/zero"},
				"options": map[string]any{}, "skip_failed": false, "refresh": true,
			}, true)
			if zCode == 200 || !strings.Contains(zBody, "upstream source yielded zero valid nodes") {
				t.Errorf("ordinary zero-node source must still error with zero nodes message, got %d %s", zCode, zBody)
			}
		})
	}
}

func lookupSingBoxForTest() string {
	if p := os.Getenv("SINGBOX_BIN"); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return ""
}
