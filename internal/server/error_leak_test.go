package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"subconverter/internal/profile"
)

func TestImportPreviewSaveErrorsDoNotLeakSecrets(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\n")
	key, _ := expertCreateSpace(t, env, "leak", 200)

	const secretToken = "TOKEN_SECRET_SHOULD_NOT_LEAK"
	const nodePass = "NODE_PASS_SHOULD_NOT_LEAK"
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	emptyUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not a node\n"))
	}))
	defer emptyUpstream.Close()

	badYAML := "dns:\n  enable: true\n  nameserver: [1.1.1.1]\nproxies:\n  - {name: x, type: ss, password: " + nodePass + "\n"
	do := func(method, path string, body any) (int, string) {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := env.do(method, path, raw, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
		return rec.Code, rec.Body.String()
	}
	assertClean := func(label string, code int, body string) {
		t.Helper()
		for _, bad := range []string{secretToken, nodePass, "dial tcp", "connectex", "Get \"http", "Post \"http", "error parsing regexp", "panic:"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s response leaked %q: %s", label, bad, body)
			}
		}
	}

	secretURL := failing.URL + "/sub?token=" + secretToken
	code, body := do("POST", "/api/expert/import", map[string]any{"url": secretURL})
	if code == 200 {
		t.Fatal("import from 500 url unexpectedly succeeded")
	}
	assertClean("import url fetch", code, body)
	if strings.Contains(body, failing.URL) {
		t.Errorf("import url fetch error leaked upstream URL: %s", body)
	}

	code, body = do("POST", "/api/expert/import", map[string]any{"content": badYAML, "filename": "bad.yaml"})
	if code != 422 {
		t.Fatalf("bad yaml import status = %d, want 422", code)
	}
	assertClean("import bad yaml", code, body)

	code, body = do("POST", "/api/expert/preview", map[string]any{
		"urls": []string{failing.URL + "/p?token=" + secretToken}, "target": "mihomo", "options": map[string]any{},
	})
	if code == 200 {
		t.Fatal("preview of failing source unexpectedly succeeded")
	}
	assertClean("preview fetch fail", code, body)
	if strings.Contains(body, secretToken) {
		t.Errorf("preview leaked query token: %s", body)
	}

	code, body = do("POST", "/api/expert/preview", map[string]any{
		"urls": []string{emptyUpstream.URL + "/?token=" + secretToken}, "target": "mihomo", "options": map[string]any{},
	})
	if code == 200 {
		t.Fatal("preview of zero-node source unexpectedly succeeded")
	}
	assertClean("preview zero nodes", code, body)

	code, body = do("POST", "/api/expert/preview", map[string]any{
		"urls": []string{emptyUpstream.URL}, "target": "mihomo",
		"options": map[string]any{"rename": []string{"(" + secretToken + "@x"}},
	})
	assertClean("preview bad rename", code, body)

	// 保存时构造内部错误外的非法输入，确认 mapProfileErr 不返回 Go 内部错误文本。
	in := profile.ProfileInput{
		Name: "bad", Target: "mihomo", Template: "balanced",
		URLs:    []string{"http://example.com/sub?token=" + secretToken},
		Options: profile.ProfileOptions{Rename: []string{"missing-at-sign-" + secretToken}},
	}
	code, body = do("POST", "/api/expert/profiles", in)
	if code != 400 {
		t.Fatalf("save bad rename status = %d body = %s", code, body)
	}
	assertClean("save bad rename", code, body)
}
