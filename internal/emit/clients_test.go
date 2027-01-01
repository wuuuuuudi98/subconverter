package emit_test

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"subconverter/internal/emit"
	"subconverter/internal/model"
)

func fullProtocolSampleNodes() []model.Proxy {
	wgPriv := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	wgPub := "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	return []model.Proxy{
		{Type: model.ProxySS, Name: "HK-SS", Server: "ss.example.com", Port: 8388, UDP: model.BoolPtr(true), SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "sspw", Plugin: "obfs", PluginOpts: map[string]string{"mode": "http", "host": "bing.com"}}},
		{Type: model.ProxySSR, Name: "JP-SSR", Server: "ssr.example.com", Port: 8389, SSR: &model.SSRConfig{Cipher: "aes-256-cfb", Password: "ssrpw", Protocol: "auth_sha1_v4", Obfs: "tls1.2_ticket_auth"}},
		{Type: model.ProxyVMess, Name: "US-VMess", Server: "vm.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "vm.example.com", SkipCertVerify: model.BoolPtr(true)}, Transport: model.TransportConfig{Network: "ws", Path: "/ws", Host: "cdn.example.com"}, VMess: &model.VMessConfig{UUID: "11111111-2222-3333-4444-555555555555", Cipher: "chacha20-ietf-poly1305"}},
		{Type: model.ProxyVLESS, Name: "SG-VLESS", Server: "vl.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "apple.com", Reality: &model.RealityConfig{PublicKey: "pubKey123", ShortID: "abcd"}}, VLESS: &model.VLESSConfig{UUID: "11111111-2222-3333-4444-555555555555", Flow: "xtls-rprx-vision"}},
		{Type: model.ProxyTrojan, Name: "TW-Trojan", Server: "tj.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "tj.example.com", ALPN: []string{"h2", "http/1.1"}}, Transport: model.TransportConfig{Network: "ws", Path: "/tj", Host: "tj.example.com"}, Trojan: &model.TrojanConfig{Password: "tjpw"}},
		{Type: model.ProxyHysteria2, Name: "US-HY2", Server: "hy2.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "hy2.example.com"}, Hysteria2: &model.Hysteria2Config{Password: "hy2pw", Ports: "443,20000-20100", HopInterval: "30", Down: "100 Mbps", Obfs: "salamander", ObfsPassword: "salpw"}},
		{Type: model.ProxyTUIC, Name: "JP-TUIC5", Server: "tuic.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "tuic.example.com", ALPN: []string{"h3"}}, TUIC: &model.TUICConfig{Version: 5, UUID: "11111111-2222-3333-4444-555555555555", Password: "t5pw", CongestionController: "bbr", UDPRelayMode: "native"}},
		{Type: model.ProxyAnyTLS, Name: "SG-AnyTLS", Server: "at.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "at.example.com"}, AnyTLS: &model.AnyTLSConfig{Password: "atpw", IdleSessionTimeout: 30}},
		{Type: model.ProxySnell, Name: "HK-Snell4", Server: "sn.example.com", Port: 443, Snell: &model.SnellConfig{PSK: "snpsk", Version: 4, ObfsMode: "http", ObfsHost: "bing.com"}},
		{Type: model.ProxyWireGuard, Name: "US-WG", Server: "wg.example.com", Port: 51820, WireGuard: &model.WireGuardConfig{PrivateKey: wgPriv, PublicKey: wgPub, SelfIP: "10.0.0.2/32", MTU: 1408, KeepAlive: 25}},
		{Type: model.ProxyHTTP, Name: "JP-HTTPS", Server: "https.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "https.example.com"}, HTTP: &model.HTTPConfig{Username: "u", Password: "p"}},
		{Type: model.ProxySOCKS5, Name: "US-SOCKS5", Server: "s5.example.com", Port: 1080, SOCKS5: &model.SOCKS5Config{Username: "u", Password: "p"}},
		{Type: model.ProxySSH, Name: "SG-SSH", Server: "ssh.example.com", Port: 22, SSH: &model.SSHConfig{Username: "root", Password: "spw"}},
	}
}

func TestExportLoonProtocolsTemplatesAndList(t *testing.T) {
	nodes := fullProtocolSampleNodes()
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		out, rep := emit.ExportLoonWithTemplate(nodes, "", tmpl)
		if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
			t.Fatalf("loon %s conservation mismatch: %+v", tmpl, rep)
		}
		if rep.ExportedNodes != 11 || rep.SkippedNodes != 2 {
			t.Fatalf("loon %s expected 11 exported / 2 skipped (tuic+ssh), got %+v", tmpl, rep)
		}
		if strings.Contains(out, "{{") || strings.Contains(out, "}}") || strings.Contains(out, ", ,") {
			t.Fatalf("loon %s placeholder/comma issue:\n%s", tmpl, out)
		}
		if strings.Contains(out, "RULE-SET,") {
			t.Fatalf("loon %s must use [Remote Rule], not Surge RULE-SET:\n%s", tmpl, out)
		}
		for _, want := range []string{"Shadowsocks,", "ShadowsocksR,", "VMess,", "VLESS,", "Trojan,", "Hysteria2,", "AnyTLS,", "Snell,", "WireGuard,", "peers=[{"} {
			if !strings.Contains(out, want) {
				t.Errorf("loon %s missing %q", tmpl, want)
			}
		}
	}
	listOut, listRep := emit.ExportLoonList(nodes)
	if listRep.ExportedNodes != 11 || strings.Contains(listOut, "[General]") || strings.Contains(listOut, "[Proxy]") {
		t.Fatalf("loon list mismatch: rep=%+v\n%s", listRep, listOut)
	}
}

func TestExportQuanXProtocolsTemplatesAndList(t *testing.T) {
	nodes := fullProtocolSampleNodes()
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		out, rep := emit.ExportQuanXWithTemplate(nodes, "", tmpl)
		if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
			t.Fatalf("quanx %s conservation mismatch: %+v", tmpl, rep)
		}
		// Supports SS, SSR, VMess, VLESS, Trojan, HY2, AnyTLS, HTTPS, SOCKS5 = 9; skips TUIC, Snell, WG, SSH = 4
		if rep.ExportedNodes != 9 || rep.SkippedNodes != 4 {
			t.Fatalf("quanx %s expected 9 exported / 4 skipped, got %+v", tmpl, rep)
		}
		if strings.Contains(out, "{{") || strings.Contains(out, "}}") || strings.Contains(out, "tls13=") {
			t.Fatalf("quanx %s invalid output:\n%s", tmpl, out)
		}
		for _, want := range []string{"shadowsocks=", "ssr-protocol=", "vmess=", "vless=", "reality-base64-pubkey=", "trojan=", "obfs=wss", "hysteria2=", "anytls=", "http=", "socks5=", "tls-alpn=02683208687474702f312e31"} {
			if !strings.Contains(out, want) {
				t.Errorf("quanx %s missing %q", tmpl, want)
			}
		}
	}
	listOut, listRep := emit.ExportQuanXList(nodes)
	if listRep.ExportedNodes != 9 || strings.Contains(listOut, "[general]") || strings.Contains(listOut, "[server_local]") {
		t.Fatalf("quanx list mismatch: rep=%+v\n%s", listRep, listOut)
	}
}

func TestExportSurfboardProtocolsTemplatesAndList(t *testing.T) {
	nodes := fullProtocolSampleNodes()
	managed := "#!MANAGED-CONFIG http://example.com/sub interval=3600 strict=true"
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		out, rep := emit.ExportSurfboardWithTemplate(nodes, managed, tmpl)
		if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
			t.Fatalf("surfboard %s conservation mismatch: %+v", tmpl, rep)
		}
		// Supports SS, VMess, VLESS, Trojan, HY2, TUIC5, AnyTLS, Snell4, WG, HTTPS, SOCKS5 = 11; skips SSR, SSH = 2
		if rep.ExportedNodes != 11 || rep.SkippedNodes != 2 {
			t.Fatalf("surfboard %s expected 11 exported / 2 skipped, got %+v", tmpl, rep)
		}
		if strings.Contains(out, "extended-matching") || strings.Contains(out, "{{") || strings.Contains(out, ", ,") {
			t.Fatalf("surfboard %s invalid output:\n%s", tmpl, out)
		}
		if !strings.HasPrefix(out, managed) || !strings.Contains(out, "tuic-v5,") || !strings.Contains(out, "[WireGuard ") {
			t.Errorf("surfboard %s missing expected sections/protocols", tmpl)
		}
	}
	listOut, listRep := emit.ExportSurfboardList(nodes)
	// list mode skips WireGuard (section-dependent) => 10 exported
	if listRep.ExportedNodes != 10 || strings.Contains(listOut, "[General]") || strings.Contains(listOut, "[WireGuard ") {
		t.Fatalf("surfboard list mismatch: rep=%+v\n%s", listRep, listOut)
	}
}

func TestExportSingBoxProtocolsTemplatesAndList(t *testing.T) {
	nodes := fullProtocolSampleNodes()
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		out, rep, err := emit.ExportSingBoxWithTemplate(nodes, tmpl)
		if err != nil {
			t.Fatalf("singbox %s err=%v", tmpl, err)
		}
		if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
			t.Fatalf("singbox %s conservation mismatch: %+v", tmpl, rep)
		}
		// Supports SS, VMess, VLESS, Trojan, HY2, TUIC5, AnyTLS, WG(endpoint), HTTPS, SOCKS5, SSH = 11; skips SSR, Snell = 2
		if rep.ExportedNodes != 11 || rep.SkippedNodes != 2 {
			t.Fatalf("singbox %s expected 11 exported / 2 skipped, got %+v", tmpl, rep)
		}
		if !json.Valid([]byte(out)) || strings.Contains(out, "{{") {
			t.Fatalf("singbox %s invalid JSON or residual placeholder:\n%s", tmpl, out)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("singbox %s unmarshal err: %v", tmpl, err)
		}
		eps, _ := doc["endpoints"].([]any)
		if len(eps) != 1 {
			t.Fatalf("singbox %s expected 1 WireGuard endpoint, got %d", tmpl, len(eps))
		}
		if strings.Contains(out, `"type": "dns"`) || strings.Contains(out, `"type": "block"`) {
			t.Errorf("singbox %s must not emit deprecated dns/block outbounds", tmpl)
		}
		if strings.Contains(out, "chacha20-ietf-poly1305") {
			t.Errorf("singbox %s must map chacha20-ietf-poly1305 to chacha20-poly1305", tmpl)
		}
	}
	listOut, listRep, err := emit.ExportSingBoxList(nodes)
	if err != nil || listRep.ExportedNodes != 11 || !json.Valid([]byte(listOut)) {
		t.Fatalf("singbox list failed: err=%v rep=%+v", err, listRep)
	}
}

func TestExportShadowrocketFormatAndRemarks(t *testing.T) {
	nodes := fullProtocolSampleNodes()
	// Enable SkipCertVerify on Trojan and TUIC to verify Shadowrocket-specific insecure params
	nodes[4].TLS.SkipCertVerify = model.BoolPtr(true)
	nodes[6].TLS.SkipCertVerify = model.BoolPtr(true)
	b64Out, rep := emit.ExportShadowrocket(nodes, false, "My Sub")
	if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
		t.Fatalf("shadowrocket conservation mismatch: %+v", rep)
	}
	rawBytes, err := base64.StdEncoding.DecodeString(b64Out)
	if err != nil {
		t.Fatalf("shadowrocket base64 decode failed: %v", err)
	}
	plain := string(rawBytes)
	if !strings.HasPrefix(plain, "REMARKS=My Sub\n") {
		t.Fatalf("shadowrocket missing REMARKS header:\n%s", plain)
	}
	for _, want := range []string{"allowInsecure=1", "peer=tj.example.com", "mport=443%2C20000-20100", "allow_insecure=1"} {
		if !strings.Contains(plain, want) {
			t.Errorf("shadowrocket output missing %q\n%s", want, plain)
		}
	}
	// Verify VMess JSON carries both allowInsecure and skip-cert-verify
	for _, line := range strings.Split(plain, "\n") {
		if strings.HasPrefix(line, "vmess://") {
			dec, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "vmess://"))
			if err != nil || !strings.Contains(string(dec), `"skip-cert-verify":true`) {
				t.Errorf("shadowrocket vmess JSON missing skip-cert-verify: err=%v body=%s", err, string(dec))
			}
		}
	}
}

func TestTemplateStoreCRUDHotReloadAndSecurity(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() {
		_ = emit.InitTemplateStore("", emit.TemplateBalanced)
	})
	if err := emit.InitTemplateStore(dir, emit.TemplateBalanced); err != nil {
		t.Fatalf("InitTemplateStore: %v", err)
	}

	// Path traversal must fail
	for _, bad := range []string{"../evil", "a/b", "A_BAD", ".hidden", ""} {
		if err := emit.SaveTemplate("mihomo", bad, "proxies:\n  {{PROXIES}}\n"); err == nil {
			t.Errorf("SaveTemplate accepted invalid name %q", bad)
		}
	}
	// Invalid syntax must be rejected before disk write
	if err := emit.SaveTemplate("mihomo", "broken-yaml", "proxies: [\n  unclosed"); err == nil {
		t.Errorf("expected invalid mihomo YAML template to be rejected")
	}
	if err := emit.SaveTemplate("singbox", "broken-json", "{invalid json"); err == nil {
		t.Errorf("expected invalid singbox JSON template to be rejected")
	}

	// Save valid custom template -> immediately hot-reloaded and usable
	customYAML := "mixed-port: 7891\nmode: rule\nproxies:\n  {{PROXIES}}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [{{ALL_NODES}}, DIRECT]}\nrules:\n  - MATCH,Proxy\n"
	if err := emit.SaveTemplate("mihomo", "my-office", customYAML); err != nil {
		t.Fatalf("SaveTemplate custom: %v", err)
	}
	nodes := []model.Proxy{{Type: model.ProxyHTTP, Name: "H1", Server: "h.test", Port: 80, HTTP: &model.HTTPConfig{}}}
	out, rep, err := emit.ExportMihomoWithTemplate(nodes, "my-office")
	if err != nil || rep.ExportedNodes != 1 || !strings.Contains(out, "mixed-port: 7891") {
		t.Fatalf("custom template render mismatch: err=%v rep=%+v\n%s", err, rep, out)
	}

	// Manual disk drop + ReloadTemplates hot-discovers template
	loonDir := filepath.Join(dir, "loon")
	if err := os.MkdirAll(loonDir, 0o755); err != nil {
		t.Fatal(err)
	}
	diskLoon := "[General]\n[Proxy]\n{{PROXIES}}\n[Proxy Group]\nCustomLoon = select, {{ALL_NODES}}, DIRECT\n[Rule]\nFINAL,CustomLoon\n"
	if err := os.WriteFile(filepath.Join(loonDir, "disk-custom.conf"), []byte(diskLoon), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := emit.ReloadTemplates(); err != nil {
		t.Fatalf("ReloadTemplates: %v", err)
	}
	lOut, lRep := emit.ExportLoonWithTemplate(nodes, "", "disk-custom")
	if lRep.ExportedNodes != 1 || !strings.Contains(lOut, "CustomLoon = select, H1, DIRECT") {
		t.Fatalf("disk-dropped loon template failed: rep=%+v\n%s", lRep, lOut)
	}

	// Override builtin -> delete restores builtin
	if err := emit.SaveTemplate("mihomo", "balanced", customYAML); err != nil {
		t.Fatalf("override builtin: %v", err)
	}
	det, ok := emit.GetTemplate("mihomo", "balanced")
	if !ok || det.Source != "override" {
		t.Fatalf("expected override source, got %+v (%v)", det, ok)
	}
	restored, err := emit.DeleteTemplate("mihomo", "balanced")
	if err != nil || !restored {
		t.Fatalf("DeleteTemplate override: restored=%v err=%v", restored, err)
	}
	det2, _ := emit.GetTemplate("mihomo", "balanced")
	if det2.Source != "builtin" {
		t.Fatalf("expected builtin restored, got %+v", det2)
	}

	// SetDefaultTemplate switches default dynamically
	if err := emit.SetDefaultTemplate("my-office"); err != nil {
		t.Fatalf("SetDefaultTemplate: %v", err)
	}
	if emit.DefaultTemplateName() != "my-office" {
		t.Fatalf("DefaultTemplateName = %q, want my-office", emit.DefaultTemplateName())
	}
	defOut, _, err := emit.ExportMihomo(nodes)
	if err != nil || !strings.Contains(defOut, "mixed-port: 7891") {
		t.Fatalf("default template switch did not take effect:\n%s", defOut)
	}
}

func TestReviewRound1Regressions(t *testing.T) {
	// 1. Loon chain with earlier skipped nodes must not panic or misattribute degrade
	chainNodes := []model.Proxy{
		{Type: model.ProxyTUIC, Name: "Skip-TUIC", Server: "t.example.com", Port: 443, TUIC: &model.TUICConfig{Version: 5, UUID: "u", Password: "p"}},
		{Type: model.ProxySSH, Name: "Skip-SSH", Server: "s.example.com", Port: 22, SSH: &model.SSHConfig{Username: "u", Password: "p"}},
		{Type: model.ProxySS, Name: "Relay", Server: "r.example.com", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}},
		{Type: model.ProxyTrojan, Name: "Exit", Server: "e.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, SNI: "e.example.com"}, Trojan: &model.TrojanConfig{Password: "pw"}, UnderlyingProxy: "Relay"},
	}
	loonOut, loonRep := emit.ExportLoonList(chainNodes)
	if loonRep.ExportedNodes != 2 || loonRep.SkippedNodes != 2 || loonRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("loon chain with skipped prefix mismatch: rep=%+v\n%s", loonRep, loonOut)
	}

	// 2. TLS certificate pinning mapping vs hard skip
	pinTrojan := model.Proxy{
		Type: model.ProxyTrojan, Name: "Pin-TJ", Server: "tj.example.com", Port: 443,
		TLS:    model.TLSConfig{Enabled: true, SNI: "tj.example.com", Fingerprint: "sha256:AA:BB:CC:DD"},
		Trojan: &model.TrojanConfig{Password: "pw"},
	}
	pinPlainHTTP := model.Proxy{
		Type: model.ProxyHTTP, Name: "Pin-HTTP", Server: "h.example.com", Port: 80,
		TLS:  model.TLSConfig{Fingerprint: "sha256:AA:BB:CC:DD"},
		HTTP: &model.HTTPConfig{},
	}
	pinVMessWS := model.Proxy{
		Type: model.ProxyVMess, Name: "Pin-VM", Server: "vm.example.com", Port: 443,
		TLS:       model.TLSConfig{Enabled: true, SNI: "vm.example.com", Fingerprint: "AA:BB:CC:DD"},
		Transport: model.TransportConfig{Network: "ws", Path: "/ws", Host: "vm.example.com"},
		VMess:     &model.VMessConfig{UUID: "11111111-2222-3333-4444-555555555555"},
	}
	pinHY2 := model.Proxy{
		Type: model.ProxyHysteria2, Name: "Pin-HY2", Server: "hy.example.com", Port: 443,
		TLS:       model.TLSConfig{Enabled: true, SNI: "hy.example.com", Fingerprint: "sha256:11:22:33"},
		Hysteria2: &model.Hysteria2Config{Password: "pw"},
	}
	lPinOut, lPinRep := emit.ExportLoonList([]model.Proxy{pinTrojan, pinPlainHTTP})
	if lPinRep.ExportedNodes != 1 || lPinRep.SkippedByReason["cert_pinning_not_supported"] != 1 || !strings.Contains(lPinOut, "tls-cert-sha256=aabbccdd") {
		t.Fatalf("loon cert pinning mismatch: rep=%+v\n%s", lPinRep, lPinOut)
	}
	qPinOut, qPinRep := emit.ExportQuanXList([]model.Proxy{pinTrojan, pinVMessWS, pinHY2, pinPlainHTTP})
	if qPinRep.ExportedNodes != 3 || qPinRep.SkippedByReason["cert_pinning_not_supported"] != 1 || strings.Count(qPinOut, "tls-cert-sha256=") != 3 {
		t.Fatalf("quanx cert pinning mismatch: rep=%+v\n%s", qPinRep, qPinOut)
	}
	_, sbPinRep, err := emit.ExportSingBoxList([]model.Proxy{pinTrojan})
	if err != nil || sbPinRep.ExportedNodes != 0 || sbPinRep.SkippedByReason["cert_pinning_not_supported"] != 1 {
		t.Fatalf("singbox cert pinning must skip: err=%v rep=%+v", err, sbPinRep)
	}
	srPinOut, srPinRep := emit.ExportShadowrocket([]model.Proxy{pinVMessWS, pinTrojan, pinHY2}, true, "")
	if srPinRep.ExportedNodes != 1 || srPinRep.SkippedByReason["cert_pinning_not_supported"] != 2 || !strings.Contains(srPinOut, "pinSHA256=") {
		t.Fatalf("shadowrocket cert pinning mismatch: rep=%+v\n%s", srPinRep, srPinOut)
	}

	// Shadowrocket TUIC congestion_controller spelling
	srTuicOut, _ := emit.ExportShadowrocket([]model.Proxy{fullProtocolSampleNodes()[6]}, true, "")
	if !strings.Contains(srTuicOut, "congestion_controller=bbr") {
		t.Fatalf("shadowrocket TUIC missing congestion_controller=bbr: %s", srTuicOut)
	}

	// 3. Quantumult X comma in credential or Reality must skip instead of corrupting
	commaNodes := []model.Proxy{
		{Type: model.ProxyTrojan, Name: "CommaPass", Server: "tj.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true}, Trojan: &model.TrojanConfig{Password: "a,b"}},
		{Type: model.ProxyVLESS, Name: "CommaPub", Server: "vl.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, Reality: &model.RealityConfig{PublicKey: "pk,injected=1"}}, VLESS: &model.VLESSConfig{UUID: "11111111-2222-3333-4444-555555555555"}},
	}
	_, qCommaRep := emit.ExportQuanXList(commaNodes)
	if qCommaRep.ExportedNodes != 0 || qCommaRep.SkippedByReason["invalid_quanx_delimiter"] != 2 {
		t.Fatalf("quanx comma injection/mutation not rejected: %+v", qCommaRep)
	}

	// 4. sing-box built-in templates use 1.12+ typed DNS (no legacy address field in dns.servers)
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		out, _, err := emit.ExportSingBoxWithTemplate(fullProtocolSampleNodes(), tmpl)
		if err != nil {
			t.Fatalf("singbox %s err: %v", tmpl, err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("singbox %s invalid JSON: %v", tmpl, err)
		}
		dnsObj, _ := doc["dns"].(map[string]any)
		servers, _ := dnsObj["servers"].([]any)
		if len(servers) < 2 {
			t.Fatalf("singbox %s missing dns.servers: %v", tmpl, dnsObj)
		}
		for _, srv := range servers {
			sm, _ := srv.(map[string]any)
			if _, hasLegacy := sm["address"]; hasLegacy {
				t.Fatalf("singbox %s still uses legacy dns server address: %v", tmpl, sm)
			}
			if sm["type"] == "" || sm["server"] == "" {
				t.Fatalf("singbox %s dns server missing typed fields: %v", tmpl, sm)
			}
		}
		routeObj, _ := doc["route"].(map[string]any)
		if routeObj["default_domain_resolver"] != "local" {
			t.Fatalf("singbox %s missing route.default_domain_resolver=local: %v", tmpl, routeObj)
		}
	}

	// 5. Template store validation, reserved name "default", oversized disk file, and per-target default fallback
	dir := t.TempDir()
	t.Cleanup(func() { _ = emit.InitTemplateStore("", emit.TemplateBalanced) })
	if err := emit.InitTemplateStore(dir, emit.TemplateBalanced); err != nil {
		t.Fatalf("InitTemplateStore: %v", err)
	}
	if err := emit.SaveTemplate("mihomo", "default", "proxies:\n  {{PROXIES}}\n"); err == nil {
		t.Errorf("SaveTemplate must reject reserved name 'default'")
	}
	if err := emit.SaveTemplate("loon", "no-proxies", "[General]\n[Proxy]\n"); err == nil {
		t.Errorf("SaveTemplate must reject CONF template missing {{PROXIES}}")
	}
	if err := emit.SaveTemplate("singbox", "bad-outbounds", `{"outbounds":{}}`); err == nil {
		t.Errorf("SaveTemplate must reject singbox template with non-array outbounds")
	}
	if err := emit.SaveTemplate("singbox", "no-placeholder", `{"outbounds":[{"type":"direct","tag":"direct"}]}`); err == nil {
		t.Errorf("SaveTemplate must reject singbox template missing {{OUTBOUNDS}}")
	}

	// Loon-only custom default must NOT break Mihomo or sing-box default exports
	loonOnly := "[General]\n[Proxy]\n{{PROXIES}}\n[Proxy Group]\nG = select, {{ALL_NODES}}, DIRECT\n[Rule]\nFINAL,G\n"
	if err := emit.SaveTemplate("loon", "loon-only", loonOnly); err != nil {
		t.Fatalf("SaveTemplate loon-only: %v", err)
	}
	if err := emit.SetDefaultTemplate("loon-only"); err != nil {
		t.Fatalf("SetDefaultTemplate loon-only: %v", err)
	}
	if got := emit.EffectiveDefaultTemplateFor("loon"); got != "loon-only" {
		t.Fatalf("EffectiveDefaultTemplateFor(loon) = %q, want loon-only", got)
	}
	if got := emit.EffectiveDefaultTemplateFor("mihomo"); got != emit.TemplateBalanced {
		t.Fatalf("EffectiveDefaultTemplateFor(mihomo) = %q, want balanced", got)
	}
	sample := []model.Proxy{{Type: model.ProxyHTTP, Name: "H1", Server: "h.test", Port: 80, HTTP: &model.HTTPConfig{}}}
	if _, _, err := emit.ExportMihomo(sample); err != nil {
		t.Fatalf("ExportMihomo failed under loon-only default: %v", err)
	}
	if _, _, err := emit.ExportSingBox(sample); err != nil {
		t.Fatalf("ExportSingBox failed under loon-only default: %v", err)
	}

	// Deleting the only copy of active default template falls back default to balanced
	if _, err := emit.DeleteTemplate("loon", "loon-only"); err != nil {
		t.Fatalf("DeleteTemplate loon-only: %v", err)
	}
	if got := emit.DefaultTemplateName(); got != emit.TemplateBalanced {
		t.Fatalf("DefaultTemplateName after deleting active default = %q, want balanced", got)
	}

	// Oversized disk file (>2 MiB) must fail ReloadTemplates without clobbering active registry
	bigPath := filepath.Join(dir, "loon", "huge.conf")
	if err := os.WriteFile(bigPath, []byte("[Proxy]\n{{PROXIES}}\n"+strings.Repeat("a", (2<<20)+16)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := emit.ReloadTemplates(); err == nil {
		t.Errorf("ReloadTemplates must reject >2 MiB disk template")
	}
	if _, ok := emit.GetTemplate("loon", "balanced"); !ok {
		t.Errorf("previous valid registry was lost after failed reload")
	}
	_ = os.Remove(bigPath)

	// Round 2 regressions:
	// A. Misplaced placeholders must be rejected (Loon in [General], sing-box in log.output, Mihomo outside proxies)
	if err := emit.SaveTemplate("loon", "wrong-sec", "[General]\n{{PROXIES}}\n[Proxy]\n[Rule]\nFINAL,DIRECT\n"); err == nil {
		t.Errorf("SaveTemplate must reject Loon template placing {{PROXIES}} in [General]")
	}
	if err := emit.SaveTemplate("singbox", "wrong-place", `{"log":{"output":"{{OUTBOUNDS}}"},"outbounds":[]}`); err == nil {
		t.Errorf("SaveTemplate must reject singbox template placing {{OUTBOUNDS}} outside outbounds array")
	}
	if err := emit.SaveTemplate("mihomo", "wrong-key", "other:\n  {{PROXIES}}\nproxies: []\n"); err == nil {
		t.Errorf("SaveTemplate must reject mihomo template placing {{PROXIES}} outside proxies list")
	}

	// B. Surfboard plain HTTP with cert pinning must skip, HTTPS must emit fingerprint
	pinHTTPS := model.Proxy{
		Type: model.ProxyHTTP, Name: "Pin-HTTPS", Server: "hs.example.com", Port: 443,
		TLS:  model.TLSConfig{Enabled: true, SNI: "hs.example.com", Fingerprint: "sha256:AA:BB:CC"},
		HTTP: &model.HTTPConfig{},
	}
	sbOut, sbRep := emit.ExportSurfboardList([]model.Proxy{pinPlainHTTP, pinHTTPS})
	if sbRep.ExportedNodes != 1 || sbRep.SkippedByReason["cert_pinning_not_supported"] != 1 || !strings.Contains(sbOut, "server-cert-fingerprint-sha256=aabbcc") {
		t.Fatalf("surfboard cert pinning mismatch: rep=%+v\n%s", sbRep, sbOut)
	}

	// C. Quantumult X comma-only node name must fall back to safe Node-N, never tag=,
	commaNameNode := model.Proxy{
		Type: model.ProxyHTTP, Name: ",", Server: "h.example.com", Port: 80, HTTP: &model.HTTPConfig{},
	}
	qxCommaNameOut, qxCommaNameRep := emit.ExportQuanXList([]model.Proxy{commaNameNode})
	if qxCommaNameRep.ExportedNodes != 1 || !strings.Contains(qxCommaNameOut, "tag=Node-1") || strings.Contains(qxCommaNameOut, "tag=,") {
		t.Fatalf("quanx comma-only node name fallback failed: rep=%+v\n%s", qxCommaNameRep, qxCommaNameOut)
	}

	// Round 3 regressions:
	// D. PrepareReloadTemplates + concurrent SaveTemplate + Commit must NOT overwrite newer saved template
	plan, err := emit.PrepareReloadTemplates("")
	if err != nil {
		t.Fatalf("PrepareReloadTemplates: %v", err)
	}
	newerContent := "[General]\n[Proxy]\n{{PROXIES}}\n[Rule]\nFINAL,DIRECT\n"
	if err := emit.SaveTemplate("loon", "newer-concurrent", newerContent); err != nil {
		t.Fatalf("SaveTemplate newer-concurrent: %v", err)
	}
	plan.Commit()
	if det, ok := emit.GetTemplate("loon", "newer-concurrent"); !ok || det.Content != newerContent {
		t.Fatalf("stale reload plan overwrote concurrently saved template: ok=%v det=%+v", ok, det)
	}

	// E. sing-box custom template omitting endpoints must auto-attach WireGuard endpoints; explicit empty endpoints without placeholder must be rejected
	if err := emit.SaveTemplate("singbox", "empty-ep", `{"outbounds":["{{OUTBOUNDS}}"],"endpoints":[]}`); err == nil {
		t.Errorf("SaveTemplate must reject singbox template with explicit endpoints:[] lacking {{ENDPOINTS}}")
	}
	if err := emit.SaveTemplate("singbox", "omit-ep", `{"outbounds":[{"type":"direct","tag":"direct"},"{{OUTBOUNDS}}"]}`); err != nil {
		t.Fatalf("SaveTemplate singbox omitting endpoints should succeed: %v", err)
	}
	wgNode := fullProtocolSampleNodes()[9]
	sbWGOut, sbWGRep, err := emit.ExportSingBoxWithTemplate([]model.Proxy{wgNode}, "omit-ep")
	if err != nil || sbWGRep.ExportedNodes != 1 || !strings.Contains(sbWGOut, `"endpoints"`) || !strings.Contains(sbWGOut, `"US-WG"`) {
		t.Fatalf("singbox template omitting endpoints silently dropped WireGuard: err=%v rep=%+v\n%s", err, sbWGRep, sbWGOut)
	}
}
