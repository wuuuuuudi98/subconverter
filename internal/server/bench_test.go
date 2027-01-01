package server_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/filter"
	"subconverter/internal/model"
	"subconverter/internal/parser"
	"subconverter/internal/server"
)

func makeBenchNodes(n int, colliding bool) []model.Proxy {
	regions := []string{"HK", "TW", "JP", "SG", "US"}
	nodes := make([]model.Proxy, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("%s-Node-%04d", regions[i%len(regions)], i)
		if colliding {
			name = "DupNode"
		}
		nodes[i] = model.Proxy{
			Type:   model.ProxyVLESS,
			Name:   name,
			Server: fmt.Sprintf("n%d.example.com", i),
			Port:   443,
			UDP:    model.BoolPtr(true),
			TLS: model.TLSConfig{
				Enabled:           true,
				SNI:               "sni.example.com",
				ClientFingerprint: "chrome",
				ALPN:              []string{"h2", "http/1.1"},
			},
			Transport: model.TransportConfig{
				Network: "ws",
				Path:    "/ws",
				Host:    "cdn.example.com",
			},
			VLESS: &model.VLESSConfig{
				UUID: "11111111-2222-3333-4444-555555555555",
			},
		}
	}
	return nodes
}

func makeRealisticClashYAML(nodeCount, ruleCount int) string {
	var b strings.Builder
	b.WriteString("port: 7890\nmode: rule\nproxies:\n")
	for i := 0; i < nodeCount; i++ {
		fmt.Fprintf(&b, "  - {name: HK-Node-%04d, type: vless, server: n%d.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, servername: sni.example.com, network: ws, ws-opts: {path: /ws, headers: {Host: cdn.example.com}}}\n", i, i)
	}
	b.WriteString("proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - DIRECT\nrules:\n")
	for i := 0; i < ruleCount; i++ {
		fmt.Fprintf(&b, "  - DOMAIN-SUFFIX,example%d.com,DIRECT\n", i)
	}
	b.WriteString("  - MATCH,Proxy\n")
	return b.String()
}

func makeRealisticSurgeConf(nodeCount, ruleCount int) string {
	var b strings.Builder
	b.WriteString("[General]\nloglevel = notify\n\n[Proxy]\n")
	for i := 0; i < nodeCount; i++ {
		fmt.Fprintf(&b, "US-Node-%04d = ss, n%d.example.com, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true\n", i, i)
	}
	b.WriteString("\n[Proxy Group]\nProxy = select, DIRECT\n\n[Rule]\n")
	for i := 0; i < ruleCount; i++ {
		fmt.Fprintf(&b, "DOMAIN-SUFFIX,example%d.com,DIRECT\n", i)
	}
	b.WriteString("FINAL,Proxy\n")
	return b.String()
}

func BenchmarkParseClashRealistic(b *testing.B) {
	raw := makeRealisticClashYAML(200, 5000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := parser.ParseSubscription(raw)
		if len(res.Nodes) != 200 {
			b.Fatalf("got %d nodes", len(res.Nodes))
		}
	}
}

func BenchmarkParseSurgeRealistic(b *testing.B) {
	raw := makeRealisticSurgeConf(200, 5000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := parser.ParseSubscription(raw)
		if len(res.Nodes) != 200 {
			b.Fatalf("got %d nodes", len(res.Nodes))
		}
	}
}

func BenchmarkFilterDedup1000Colliding(b *testing.B) {
	nodes := makeBenchNodes(1000, true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := filter.Apply(nodes, nil, nil)
		if len(out) != 1000 {
			b.Fatalf("got %d", len(out))
		}
	}
}

func BenchmarkExportMihomo1000(b *testing.B) {
	nodes := makeBenchNodes(1000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, rep, err := emit.ExportMihomoWithTemplate(nodes, emit.TemplateBalanced)
		if err != nil || rep.ExportedNodes != 1000 || len(out) == 0 {
			b.Fatalf("err=%v rep=%+v", err, rep)
		}
	}
}

func BenchmarkExportSurge1000(b *testing.B) {
	nodes := makeBenchNodes(1000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, rep := emit.ExportSurgeWithTemplate(nodes, model.SurgeVer6, "", emit.TemplateBalanced)
		if rep.ExportedNodes != 1000 || len(out) == 0 {
			b.Fatalf("rep=%+v", rep)
		}
	}
}

func BenchmarkExportMixed1000(b *testing.B) {
	nodes := makeBenchNodes(1000, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, rep := emit.ExportMixed(nodes, false)
		if rep.ExportedNodes != 1000 || len(out) == 0 {
			b.Fatalf("rep=%+v", rep)
		}
	}
}

func BenchmarkProxyChain500(b *testing.B) {
	nodes := make([]model.Proxy, 500)
	for i := 0; i < 500; i++ {
		nodes[i] = model.Proxy{
			Type:   model.ProxySS,
			Name:   fmt.Sprintf("hop-%04d", i),
			Server: "1.2.3.4",
			Port:   8388,
			SS:     &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"},
		}
		if i > 0 {
			nodes[i].UnderlyingProxy = fmt.Sprintf("hop-%04d", i-1)
		}
	}
	// Make root hop-0000 invalid so all 499 dependents cascade-drop
	nodes[0].Port = 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, rep, err := emit.ExportMihomoList(nodes)
		if err != nil || rep.SkippedNodes != 500 {
			b.Fatalf("err=%v rep=%+v", err, rep)
		}
	}
}

func BenchmarkEndToEndConvertClashToMihomo(b *testing.B) {
	envPath := filepath.Join(b.TempDir(), ".env")
	_ = os.WriteFile(envPath, []byte("SUBCONVERTER_ADMIN_ENABLED=false\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\n"), 0o600)
	cfgMgr, _, err := config.Load(config.Overrides{EnvFile: envPath})
	if err != nil {
		b.Fatal(err)
	}
	router := server.NewRouter(cfgMgr, nil, nil)
	body := []byte(makeRealisticClashYAML(200, 5000))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/convert?target=mihomo", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkMultiURLFetch4x25ms(b *testing.B) {
	envPath := filepath.Join(b.TempDir(), ".env")
	_ = os.WriteFile(envPath, []byte("SUBCONVERTER_ADMIN_ENABLED=false\nSUBCONVERTER_ALLOW_PRIVATE_FETCH=true\n"), 0o600)
	cfgMgr, _, err := config.Load(config.Overrides{EnvFile: envPath})
	if err != nil {
		b.Fatal(err)
	}
	router := server.NewRouter(cfgMgr, nil, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(25 * time.Millisecond)
		fmt.Fprintf(w, "ss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:8388#node-%s\n", r.URL.Query().Get("i"))
	}))
	defer srv.Close()
	q := url.Values{"target": {"mihomo"}}
	for i := 0; i < 4; i++ {
		q.Add("url", fmt.Sprintf("%s?i=%d", srv.URL, i))
	}
	target := "/sub?" + q.Encode()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}
