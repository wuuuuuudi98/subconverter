package emit_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
	"subconverter/internal/parser"
	"subconverter/internal/report"
)

const (
	testUUID = "11111111-2222-3333-4444-555555555555"
)

func baseProxy(t model.ProxyType, name, server string, port int) model.Proxy {
	return model.Proxy{Type: t, Name: name, Server: server, Port: port}
}

func findMihomoProxy(t *testing.T, proxies []map[string]any, name string) map[string]any {
	t.Helper()
	for _, p := range proxies {
		if p["name"] == name {
			return p
		}
	}
	t.Fatalf("mihomo proxy %q not found in %+v", name, proxies)
	return nil
}

func asMap(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any, got %T (%v)", v, v)
	}
	return m
}

func asStringSlice(t *testing.T, v any) []string {
	t.Helper()
	switch s := v.(type) {
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			str, ok := item.(string)
			if !ok {
				t.Fatalf("expected string item, got %T", item)
			}
			out = append(out, str)
		}
		return out
	case []string:
		return s
	default:
		t.Fatalf("expected slice, got %T (%v)", v, v)
		return nil
	}
}

func TestExportMihomoGoldenYAMLReadback(t *testing.T) {
	ss := baseProxy(model.ProxySS, "ss-node", "ss.example.com", 8388)
	ss.UDP = model.BoolPtr(true)
	ss.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "ss-pass"}
	ss.TLS.SNI = "ss-sni.example.com"

	ssr := baseProxy(model.ProxySSR, "ssr-node", "ssr.example.com", 8389)
	ssr.SSR = &model.SSRConfig{Cipher: "aes-128-cfb", Password: "ssr-pass", Protocol: "auth_sha1_v4", Obfs: "tls1.2_ticket_auth"}

	vmess := baseProxy(model.ProxyVMess, "vmess-node", "vmess.example.com", 443)
	vmess.TLS.Enabled = true
	vmess.TLS.SNI = "vmess-sni.example.com"
	vmess.VMess = &model.VMessConfig{UUID: testUUID, AlterID: 0, Cipher: "auto"}
	vmess.Transport = model.TransportConfig{Network: "ws", Path: "/ws", Host: "ws.example.com"}

	vlessReality := baseProxy(model.ProxyVLESS, "vless-reality", "vless.example.com", 443)
	vlessReality.TLS.Reality = &model.RealityConfig{PublicKey: "reality-pub-key", ShortID: "abcd1234"}
	vlessReality.VLESS = &model.VLESSConfig{UUID: testUUID, Flow: "xtls-rprx-vision", Encryption: "none"}

	vlessHU := baseProxy(model.ProxyVLESS, "vless-hu", "hu.example.com", 80)
	vlessHU.VLESS = &model.VLESSConfig{UUID: testUUID, Encryption: "none"}
	vlessHU.Transport = model.TransportConfig{Network: "httpupgrade", Path: "/upgrade", Host: "hu.example.com"}

	trojan := baseProxy(model.ProxyTrojan, "trojan-node", "trojan.example.com", 443)
	trojan.TLS.SNI = "trojan-sni.example.com"
	trojan.Trojan = &model.TrojanConfig{Password: "tj-pass"}

	snell := baseProxy(model.ProxySnell, "snell-node", "snell.example.com", 443)
	snell.Snell = &model.SnellConfig{PSK: "snell-psk", Version: 4, ObfsMode: "http", ObfsHost: "obfs.example.com"}

	hy2 := baseProxy(model.ProxyHysteria2, "hy2-node", "hy2.example.com", 443)
	hy2.TLS.SNI = "hy2.example.com"
	hy2.Hysteria2 = &model.Hysteria2Config{Password: "hy2-pass", Ports: "443,5000-6000", HopInterval: "20", Obfs: "salamander", ObfsPassword: "obfs-pw"}

	tuic4 := baseProxy(model.ProxyTUIC, "tuic-v4", "tuic4.example.com", 443)
	tuic4.TUIC = &model.TUICConfig{Version: 4, Token: "tuic-token", Ports: "443,8443"}

	tuic5 := baseProxy(model.ProxyTUIC, "tuic-v5", "tuic5.example.com", 443)
	tuic5.TUIC = &model.TUICConfig{Version: 5, UUID: testUUID, Password: "tuic-pass"}

	anytls := baseProxy(model.ProxyAnyTLS, "anytls-node", "anytls.example.com", 443)
	anytls.TLS.SNI = "anytls.example.com"
	anytls.AnyTLS = &model.AnyTLSConfig{Password: "anytls-pass"}

	wg := baseProxy(model.ProxyWireGuard, "wg-node", "wg.example.com", 51820)
	wg.WireGuard = &model.WireGuardConfig{
		PrivateKey: "wg-private", SelfIP: "10.0.0.2/32", PublicKey: "wg-public",
		AllowedIPs: []string{"0.0.0.0/0", "::/0"}, Reserved: []int{1, 2, 3},
	}

	tt := baseProxy(model.ProxyTrustTunnel, "tt-node", "tt.example.com", 443)
	tt.TrustTunnel = &model.TrustTunnelConfig{Username: "tt-user", Password: "tt-pass", QUIC: true}

	nodes := []model.Proxy{ss, ssr, vmess, vlessReality, vlessHU, trojan, snell, hy2, tuic4, tuic5, anytls, wg, tt}

	out, rep, err := emit.ExportMihomo(nodes)
	if err != nil {
		t.Fatalf("ExportMihomo error: %v", err)
	}
	if rep.ExportedNodes != len(nodes) || rep.SkippedNodes != 0 {
		t.Fatalf("report = %+v, want %d exported and 0 skipped", rep, len(nodes))
	}

	var cfg struct {
		MixedPort   int              `yaml:"mixed-port"`
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
		Rules       []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v\n%s", err, out)
	}
	if len(cfg.Proxies) != len(nodes) {
		t.Fatalf("len(proxies) = %d, want %d", len(cfg.Proxies), len(nodes))
	}
	if cfg.MixedPort != 7890 || len(cfg.Rules) == 0 || cfg.Rules[len(cfg.Rules)-1] != "MATCH,Final" {
		t.Errorf("unexpected mihomo skeleton: mixed-port=%d rules=%v", cfg.MixedPort, cfg.Rules)
	}
	if len(cfg.ProxyGroups) != 4 || cfg.ProxyGroups[0]["name"] != "Proxy" || cfg.ProxyGroups[1]["name"] != "Auto" || cfg.ProxyGroups[2]["name"] != "AI" || cfg.ProxyGroups[3]["name"] != "Final" {
		t.Fatalf("unexpected proxy-groups: %+v", cfg.ProxyGroups)
	}
	groupProxies := asStringSlice(t, cfg.ProxyGroups[0]["proxies"])
	if len(groupProxies) != len(nodes)+2 || groupProxies[0] != "Auto" || groupProxies[1] != "DIRECT" {
		t.Errorf("Proxy group proxies = %v", groupProxies)
	}

	pSS := findMihomoProxy(t, cfg.Proxies, "ss-node")
	if pSS["type"] != "ss" || pSS["cipher"] != "aes-256-gcm" || pSS["password"] != "ss-pass" || pSS["servername"] != "ss-sni.example.com" || pSS["udp"] != true {
		t.Errorf("ss mismatch: %+v", pSS)
	}

	pSSR := findMihomoProxy(t, cfg.Proxies, "ssr-node")
	if pSSR["type"] != "ssr" || pSSR["protocol"] != "auth_sha1_v4" || pSSR["obfs"] != "tls1.2_ticket_auth" {
		t.Errorf("ssr mismatch: %+v", pSSR)
	}

	pVM := findMihomoProxy(t, cfg.Proxies, "vmess-node")
	if pVM["type"] != "vmess" || pVM["servername"] != "vmess-sni.example.com" || pVM["uuid"] != testUUID || pVM["network"] != "ws" {
		t.Errorf("vmess mismatch: %+v", pVM)
	}

	pVR := findMihomoProxy(t, cfg.Proxies, "vless-reality")
	if pVR["type"] != "vless" || pVR["flow"] != "xtls-rprx-vision" || pVR["tls"] != true {
		t.Errorf("vless reality mismatch: %+v", pVR)
	}
	ro := asMap(t, pVR["reality-opts"])
	if ro["public-key"] != "reality-pub-key" || ro["short-id"] != "abcd1234" {
		t.Errorf("reality-opts mismatch: %+v", ro)
	}

	pHU := findMihomoProxy(t, cfg.Proxies, "vless-hu")
	wsOpts := asMap(t, pHU["ws-opts"])
	if pHU["network"] != "ws" || wsOpts["v2ray-http-upgrade"] != true || wsOpts["path"] != "/upgrade" {
		t.Errorf("httpupgrade mismatch: proxy=%+v ws-opts=%+v", pHU, wsOpts)
	}

	pTJ := findMihomoProxy(t, cfg.Proxies, "trojan-node")
	if pTJ["type"] != "trojan" || pTJ["sni"] != "trojan-sni.example.com" || pTJ["password"] != "tj-pass" {
		t.Errorf("trojan mismatch: %+v", pTJ)
	}

	pSnell := findMihomoProxy(t, cfg.Proxies, "snell-node")
	if pSnell["type"] != "snell" || pSnell["version"] != 4 || asMap(t, pSnell["obfs-opts"])["mode"] != "http" {
		t.Errorf("snell mismatch: %+v", pSnell)
	}

	pHy2 := findMihomoProxy(t, cfg.Proxies, "hy2-node")
	if pHy2["type"] != "hysteria2" || pHy2["ports"] != "443,5000-6000" || pHy2["obfs"] != "salamander" {
		t.Errorf("hy2 mismatch: %+v", pHy2)
	}

	pT4 := findMihomoProxy(t, cfg.Proxies, "tuic-v4")
	if pT4["type"] != "tuic" || pT4["token"] != "tuic-token" {
		t.Errorf("tuic v4 mismatch: %+v", pT4)
	}
	pT5 := findMihomoProxy(t, cfg.Proxies, "tuic-v5")
	if pT5["type"] != "tuic" || pT5["uuid"] != testUUID || pT5["password"] != "tuic-pass" {
		t.Errorf("tuic v5 mismatch: %+v", pT5)
	}

	pAT := findMihomoProxy(t, cfg.Proxies, "anytls-node")
	if pAT["type"] != "anytls" || pAT["password"] != "anytls-pass" {
		t.Errorf("anytls mismatch: %+v", pAT)
	}

	pWG := findMihomoProxy(t, cfg.Proxies, "wg-node")
	if pWG["type"] != "wireguard" || pWG["private-key"] != "wg-private" || pWG["ip"] != "10.0.0.2/32" {
		t.Errorf("wireguard mismatch: %+v", pWG)
	}
	if got := asStringSlice(t, pWG["allowed-ips"]); len(got) != 2 {
		t.Errorf("wg allowed-ips = %v", got)
	}

	pTT := findMihomoProxy(t, cfg.Proxies, "tt-node")
	if pTT["type"] != "trusttunnel" || pTT["quic"] != true {
		t.Errorf("trusttunnel mismatch: %+v", pTT)
	}
}

func proxyLines(out string) map[string]string {
	lines := map[string]string{}
	inProxy := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "[Proxy]":
			inProxy = true
			continue
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			inProxy = false
		}
		if inProxy && line != "" {
			if idx := strings.Index(line, " = "); idx > 0 {
				lines[strings.Trim(line[:idx], `"`)] = line
			}
		}
	}
	return lines
}

func TestSurge5VsSurge6TierRegression(t *testing.T) {
	t.Run("Surge5 skips Mac6-only features and degrades omitted TLS params", func(t *testing.T) {
		vless := baseProxy(model.ProxyVLESS, "n-vless", "v.example.com", 443)
		vless.VLESS = &model.VLESSConfig{UUID: testUUID}
		anytls := baseProxy(model.ProxyAnyTLS, "n-anytls", "a.example.com", 443)
		anytls.AnyTLS = &model.AnyTLSConfig{Password: "pw"}
		tt := baseProxy(model.ProxyTrustTunnel, "n-tt", "tt.example.com", 443)
		tt.TrustTunnel = &model.TrustTunnelConfig{Username: "u", Password: "p"}
		snell6 := baseProxy(model.ProxySnell, "n-snell6", "s6.example.com", 443)
		snell6.Snell = &model.SnellConfig{PSK: "psk", Version: 6}
		vmessHU := baseProxy(model.ProxyVMess, "n-vmess-hu", "vmhu.example.com", 80)
		vmessHU.VMess = &model.VMessConfig{UUID: testUUID, AlterID: 0, Cipher: "auto"}
		vmessHU.Transport = model.TransportConfig{Network: "httpupgrade", Path: "/"}
		hy2Obfs := baseProxy(model.ProxyHysteria2, "n-hy2-obfs", "hy2.example.com", 443)
		hy2Obfs.Hysteria2 = &model.Hysteria2Config{Password: "pw", Obfs: "salamander", ObfsPassword: "ob"}

		ss := baseProxy(model.ProxySS, "ok-ss", "ss.example.com", 8388)
		ss.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
		vmess := baseProxy(model.ProxyVMess, "ok-vmess", "vm.example.com", 8388)
		vmess.VMess = &model.VMessConfig{UUID: testUUID, AlterID: 0, Cipher: "auto"}
		trojan := baseProxy(model.ProxyTrojan, "ok-trojan", "tj.example.com", 443)
		trojan.Trojan = &model.TrojanConfig{Password: "pw"}
		trojan.TLS.Enabled = true
		trojan.TLS.ALPN = []string{"h2"}
		trojan.TLS.ServerCertVerifyName = "verify.example.com"
		trojan.TLS.ClientFingerprint = "chrome"
		trojan.TLS.ECH = &model.ECHConfig{Enable: true, Config: "ECHCONFIGBASE64"}
		hy2 := baseProxy(model.ProxyHysteria2, "ok-hy2", "hy2ok.example.com", 443)
		hy2.Hysteria2 = &model.Hysteria2Config{Password: "pw"}
		hy2.TLS.ALPN = []string{"h3"} // default h3 omitted silently
		tuic := baseProxy(model.ProxyTUIC, "ok-tuic", "tuic.example.com", 443)
		tuic.TUIC = &model.TUICConfig{Version: 5, UUID: testUUID, Password: "pw"}

		nodes := []model.Proxy{vless, anytls, tt, snell6, vmessHU, hy2Obfs, ss, vmess, trojan, hy2, tuic}
		out, rep := emit.ExportSurge(nodes, model.SurgeVer5, "")

		if rep.ExportedNodes != 5 || rep.SkippedNodes != 6 {
			t.Fatalf("exported=%d skipped=%d, want 5 and 6 (rep=%+v)", rep.ExportedNodes, rep.SkippedNodes, rep)
		}
		wantSkips := map[string]int{
			"surge5_vless":       1,
			"surge5_anytls":      1,
			"surge5_trusttunnel": 1,
			"surge5_snell_v6":    1,
			"surge5_httpupgrade": 1,
			"surge5_hy2_obfs":    1,
		}
		for reason, want := range wantSkips {
			if rep.SkippedByReason[reason] != want {
				t.Errorf("SkippedByReason[%q] = %d, want %d (all=%v)", reason, rep.SkippedByReason[reason], want, rep.SkippedByReason)
			}
		}

		lines := proxyLines(out)
		for _, name := range []string{"n-vless", "n-anytls", "n-tt", "n-snell6", "n-vmess-hu", "n-hy2-obfs"} {
			if _, ok := lines[name]; ok {
				t.Errorf("unexpected Surge5 export of %s: %s", name, lines[name])
			}
		}
		for _, name := range []string{"ok-ss", "ok-vmess", "ok-trojan", "ok-hy2", "ok-tuic"} {
			if _, ok := lines[name]; !ok {
				t.Errorf("expected Surge5 export of %s", name)
			}
		}
		tjLine := lines["ok-trojan"]
		for _, banned := range []string{"alpn=", "server-cert-verify-name", "client-fingerprint", "ech-config"} {
			if strings.Contains(tjLine, banned) {
				t.Errorf("Surge5 trojan line must omit %q: %s", banned, tjLine)
			}
		}
		wantDegrades := map[string]int{
			"surge5_alpn_omitted":               1,
			"surge5_cert_verify_name_omitted":   1,
			"surge5_client_fingerprint_omitted": 1,
			"surge5_ech_omitted":                1,
		}
		for reason, want := range wantDegrades {
			if rep.DegradedByReason[reason] != want {
				t.Errorf("DegradedByReason[%q] = %d, want %d (all=%v)", reason, rep.DegradedByReason[reason], want, rep.DegradedByReason)
			}
		}
	})

	t.Run("Surge6 exports all v6 features and TLS params", func(t *testing.T) {
		vlessReality := baseProxy(model.ProxyVLESS, "vless-reality", "vr.example.com", 443)
		vlessReality.TLS.Reality = &model.RealityConfig{PublicKey: "realitypubkey", ShortID: "sid123"}
		vlessReality.VLESS = &model.VLESSConfig{UUID: testUUID, Flow: "xtls-rprx-vision"}
		vlessReality.Transport = model.TransportConfig{Network: "tcp"}

		vlessGRPC := baseProxy(model.ProxyVLESS, "vless-grpc", "vg.example.com", 443)
		vlessGRPC.TLS.Enabled = true
		vlessGRPC.VLESS = &model.VLESSConfig{UUID: testUUID}
		vlessGRPC.Transport = model.TransportConfig{Network: "grpc", ServiceName: "my-grpc-svc"}

		vlessXHTTP := baseProxy(model.ProxyVLESS, "vless-xhttp", "vx.example.com", 443)
		vlessXHTTP.TLS.Enabled = true
		vlessXHTTP.VLESS = &model.VLESSConfig{UUID: testUUID}
		vlessXHTTP.Transport = model.TransportConfig{Network: "xhttp", Path: "/xhttp", XHTTPMode: "auto"}

		anytls := baseProxy(model.ProxyAnyTLS, "anytls", "at.example.com", 443)
		anytls.AnyTLS = &model.AnyTLSConfig{Password: "at-pass"}
		anytls.TLS.SNI = "at.example.com"

		tt := baseProxy(model.ProxyTrustTunnel, "tt", "tt.example.com", 443)
		tt.TrustTunnel = &model.TrustTunnelConfig{Username: "user", Password: "pass", QUIC: true}

		snell6 := baseProxy(model.ProxySnell, "snell6", "snell6.example.com", 443)
		snell6.Snell = &model.SnellConfig{PSK: "psk6", Version: 6, Mode: "unshaped"}

		vmessHU := baseProxy(model.ProxyVMess, "vmess-hu", "vmhu.example.com", 80)
		vmessHU.VMess = &model.VMessConfig{UUID: testUUID, Cipher: "auto"}
		vmessHU.Transport = model.TransportConfig{Network: "httpupgrade", Path: "/hu", Host: "hu.example.com"}

		hy2Salamander := baseProxy(model.ProxyHysteria2, "hy2-salamander", "hs.example.com", 443)
		hy2Salamander.Hysteria2 = &model.Hysteria2Config{Password: "pw", Obfs: "salamander", ObfsPassword: "sala-pw"}
		hy2Gecko := baseProxy(model.ProxyHysteria2, "hy2-gecko", "hg.example.com", 443)
		hy2Gecko.Hysteria2 = &model.Hysteria2Config{Password: "pw", Obfs: "gecko", ObfsPassword: "gecko-pw"}

		tlsParams := baseProxy(model.ProxyTrojan, "tls-params", "tp.example.com", 443)
		tlsParams.Trojan = &model.TrojanConfig{Password: "pw"}
		tlsParams.TLS = model.TLSConfig{
			Enabled:              true,
			ALPN:                 []string{"h2", "http/1.1"},
			ServerCertVerifyName: "cert.example.com",
			ClientFingerprint:    "chrome",
			ECH:                  &model.ECHConfig{Enable: true, Config: "ECHCONFIGBASE64"},
		}
		fpSafari := baseProxy(model.ProxyAnyTLS, "fp-safari", "fps.example.com", 443)
		fpSafari.AnyTLS = &model.AnyTLSConfig{Password: "pw"}
		fpSafari.TLS.ClientFingerprint = "safari"
		fpFirefox := baseProxy(model.ProxyAnyTLS, "fp-firefox", "fpf.example.com", 443)
		fpFirefox.AnyTLS = &model.AnyTLSConfig{Password: "pw"}
		fpFirefox.TLS.ClientFingerprint = "firefox"

		nodes := []model.Proxy{vlessReality, vlessGRPC, vlessXHTTP, anytls, tt, snell6, vmessHU, hy2Salamander, hy2Gecko, tlsParams, fpSafari, fpFirefox}
		out, rep := emit.ExportSurge(nodes, model.SurgeVer6, "#!MANAGED-CONFIG http://example.com interval=3600 strict=true")
		if rep.ExportedNodes != len(nodes) || rep.SkippedNodes != 0 {
			t.Fatalf("Surge6 exported=%d skipped=%d rep=%+v\n%s", rep.ExportedNodes, rep.SkippedNodes, rep, out)
		}
		if !strings.HasPrefix(out, "#!MANAGED-CONFIG http://example.com interval=3600 strict=true\n") {
			t.Errorf("managed line not on first line:\n%s", out)
		}

		lines := proxyLines(out)
		checks := map[string][]string{
			"vless-reality":  {"vless", "flow=xtls-rprx-vision", "reality-public-key=realitypubkey", "reality-short-id=sid123"},
			"vless-grpc":     {"vless", "grpc=true", "grpc-service-name=my-grpc-svc", "tls=true"},
			"vless-xhttp":    {"vless", "xhttp=true", "xhttp-path=/xhttp", "xhttp-mode=auto"},
			"anytls":         {"anytls", "password=at-pass", "sni=at.example.com"},
			"tt":             {"trust-tunnel", "username=user", "password=pass", "h3=true"},
			"snell6":         {"snell", "version=6", "mode=unshaped"},
			"vmess-hu":       {"vmess", "ws=true", "ws-http-upgrade=true"},
			"hy2-salamander": {"hysteria2", "salamander-password=sala-pw"},
			"hy2-gecko":      {"hysteria2", "gecko-password=gecko-pw"},
			"tls-params": {
				`alpn="h2,http/1.1"`,
				"server-cert-verify-name=cert.example.com",
				"client-fingerprint=chromium-155",
				"ech-config=ECHCONFIGBASE64",
			},
			"fp-safari":  {"client-fingerprint=apple-26"},
			"fp-firefox": {"client-fingerprint=auto"},
		}
		for name, subs := range checks {
			line, ok := lines[name]
			if !ok {
				t.Errorf("missing Surge6 line for %s", name)
				continue
			}
			for _, sub := range subs {
				if !strings.Contains(line, sub) {
					t.Errorf("Surge6 %s line missing %q: %s", name, sub, line)
				}
			}
		}
	})
}

func TestSurgeHardSkipAndDegradationRules(t *testing.T) {
	cases := []struct {
		name        string
		ver         model.SurgeVer
		node        model.Proxy
		wantSkip    string
		wantSubstr  string
		wantAbsent  []string
		wantDegrade string
	}{
		{
			name: "vmess alterId != 0 skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVMess, "vmess-aid", "vm.example.com", 8388)
				n.VMess = &model.VMessConfig{UUID: testUUID, AlterID: 2, Cipher: "auto"}
				return n
			}(),
			wantSkip: "vmess_alter_id",
		},
		{
			name: "vmess alterId 0 forces vmess-aead=true",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVMess, "vmess-aead", "vm.example.com", 8388)
				n.VMess = &model.VMessConfig{UUID: testUUID, AlterID: 0, Cipher: "aes-128-gcm"}
				return n
			}(),
			wantSubstr: "vmess-aead=true",
		},
		{
			name: "vmess none cipher skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVMess, "vmess-none", "vm.example.com", 8388)
				n.VMess = &model.VMessConfig{UUID: testUUID, Cipher: "none"}
				return n
			}(),
			wantSkip: "vmess_cipher_unsupported",
		},
		{
			name: "vmess zero cipher skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVMess, "vmess-zero", "vm.example.com", 8388)
				n.VMess = &model.VMessConfig{UUID: testUUID, Cipher: "zero"}
				return n
			}(),
			wantSkip: "vmess_cipher_unsupported",
		},
		{
			name: "trojan grpc skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyTrojan, "tj-grpc", "tj.example.com", 443)
				n.Trojan = &model.TrojanConfig{Password: "pw"}
				n.Transport = model.TransportConfig{Network: "grpc", ServiceName: "svc"}
				return n
			}(),
			wantSkip: "trojan_transport_unsupported",
		},
		{
			name: "trojan reality skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyTrojan, "tj-reality", "tj.example.com", 443)
				n.Trojan = &model.TrojanConfig{Password: "pw"}
				n.TLS.Reality = &model.RealityConfig{PublicKey: "pk"}
				return n
			}(),
			wantSkip: "reality_not_supported",
		},
		{
			name: "trojan ss-opts skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyTrojan, "tj-ssopts", "tj.example.com", 443)
				n.Trojan = &model.TrojanConfig{Password: "pw", SSOptsEnabled: true, SSOptsMethod: "aes-256-gcm", SSOptsPassword: "p2"}
				return n
			}(),
			wantSkip: "trojan_ss_opts_unsupported",
		},
		{
			name: "ss unsupported 2022 chacha cipher skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySS, "ss-2022", "ss.example.com", 8388)
				n.SS = &model.SSConfig{Cipher: "2022-blake3-chacha20-poly1305", Password: "pw"}
				return n
			}(),
			wantSkip: "ss_cipher",
		},
		{
			name: "ss v2ray-plugin skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySS, "ss-plugin", "ss.example.com", 8388)
				n.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw", Plugin: "v2ray-plugin"}
				return n
			}(),
			wantSkip: "ss_plugin",
		},
		{
			name: "ss shadow-tls v3 without sni skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySS, "ss-st3", "ss.example.com", 8388)
				n.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
				n.TLS.ShadowTLS = &model.ShadowTLSConfig{Version: 3, Password: "stpass"}
				return n
			}(),
			wantSkip: "shadow_tls_v3_missing_sni",
		},
		{
			name: "ss shadow-tls v3 with sni exports shadow-tls args",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySS, "ss-st3-ok", "ss.example.com", 8388)
				n.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
				n.TLS.ShadowTLS = &model.ShadowTLSConfig{Version: 3, Password: "stpass", SNI: "cover.example.com"}
				return n
			}(),
			wantSubstr: "shadow-tls-sni=cover.example.com",
		},
		{
			name: "snell version 0 defaults to explicit version=1",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySnell, "snell-default", "sn.example.com", 8388)
				n.Snell = &model.SnellConfig{PSK: "psk"}
				return n
			}(),
			wantSubstr: "version=1",
		},
		{
			name: "snell v4 obfs=tls skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySnell, "snell-v4-tls", "sn.example.com", 8388)
				n.Snell = &model.SnellConfig{PSK: "psk", Version: 4, ObfsMode: "tls"}
				return n
			}(),
			wantSkip: "snell_obfs_tls_unsupported",
		},
		{
			name: "snell v5 obfs=tls skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySnell, "snell-v5-tls", "sn.example.com", 8388)
				n.Snell = &model.SnellConfig{PSK: "psk", Version: 5, ObfsMode: "tls"}
				return n
			}(),
			wantSkip: "snell_obfs_tls_unsupported",
		},
		{
			name: "snell v6 with obfs skipped in Surge6",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySnell, "snell-v6-obfs", "sn.example.com", 8388)
				n.Snell = &model.SnellConfig{PSK: "psk", Version: 6, ObfsMode: "http"}
				return n
			}(),
			wantSkip: "snell_obfs_unsupported",
		},
		{
			name: "snell v4 mode omitted and degraded",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySnell, "snell-v4-mode", "sn.example.com", 8388)
				n.Snell = &model.SnellConfig{PSK: "psk", Version: 4, Mode: "unshaped"}
				return n
			}(),
			wantSubstr:  "version=4",
			wantAbsent:  []string{"mode="},
			wantDegrade: "snell_mode_omitted",
		},
		{
			name: "hy2 port-hopping semicolon separator",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyHysteria2, "hy2-hop", "hy2.example.com", 443)
				n.Hysteria2 = &model.Hysteria2Config{Password: "pw", Ports: "443, 5000-6000", HopInterval: "25"}
				return n
			}(),
			wantSubstr: "port-hopping=443;5000-6000",
		},
		{
			name: "hy2 port-hopping with underlying-proxy skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyHysteria2, "hy2-hop-under", "hy2.example.com", 443)
				n.Hysteria2 = &model.Hysteria2Config{Password: "pw", Ports: "443,8443"}
				n.UnderlyingProxy = "dialer"
				return n
			}(),
			wantSkip: "port_hopping_underlying_conflict",
		},
		{
			name: "hy2 realm-opts skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyHysteria2, "hy2-realm", "hy2.example.com", 443)
				n.Hysteria2 = &model.Hysteria2Config{Password: "pw", RealmOpts: true}
				return n
			}(),
			wantSkip: "hy2_realm_unsupported",
		},
		{
			name: "vless grpc with none security skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVLESS, "v-grpc-none", "v.example.com", 443)
				n.VLESS = &model.VLESSConfig{UUID: testUUID}
				n.Transport = model.TransportConfig{Network: "grpc", ServiceName: "svc"}
				return n
			}(),
			wantSkip: "vless_grpc_requires_tls",
		},
		{
			name: "vless grpc with vision skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVLESS, "v-grpc-vision", "v.example.com", 443)
				n.TLS.Enabled = true
				n.VLESS = &model.VLESSConfig{UUID: testUUID, Flow: "xtls-rprx-vision"}
				n.Transport = model.TransportConfig{Network: "grpc", ServiceName: "svc"}
				return n
			}(),
			wantSkip: "vless_vision_unsupported",
		},
		{
			name: "vless ech with reality conflict skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVLESS, "v-ech-reality", "v.example.com", 443)
				n.TLS.Reality = &model.RealityConfig{PublicKey: "pk"}
				n.TLS.ECH = &model.ECHConfig{Enable: true, Config: "ECHCFG"}
				n.VLESS = &model.VLESSConfig{UUID: testUUID}
				return n
			}(),
			wantSkip: "ech_reality_conflict",
		},
		{
			name: "vless reality missing public-key skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyVLESS, "v-reality-nopk", "v.example.com", 443)
				n.TLS.Reality = &model.RealityConfig{PublicKey: "  "}
				n.VLESS = &model.VLESSConfig{UUID: testUUID}
				return n
			}(),
			wantSkip: "reality_missing_public_key",
		},
		{
			name: "wireguard amneziawg skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxyWireGuard, "wg-amnezia", "wg.example.com", 51820)
				n.WireGuard = &model.WireGuardConfig{PrivateKey: "priv", SelfIP: "10.0.0.2/32", PublicKey: "pub", AmneziaWG: true}
				return n
			}(),
			wantSkip: "amneziawg_not_supported",
		},
		{
			name: "ssh passphrase protected private key skipped",
			ver:  model.SurgeVer6,
			node: func() model.Proxy {
				n := baseProxy(model.ProxySSH, "ssh-enc", "ssh.example.com", 22)
				n.SSH = &model.SSHConfig{Username: "root", PrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n", PrivateKeyPassphrase: "pass"}
				return n
			}(),
			wantSkip: "ssh_key_passphrase_unsupported",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, rep := emit.ExportSurge([]model.Proxy{tc.node}, tc.ver, "")
			if tc.wantSkip != "" {
				if rep.SkippedNodes != 1 || rep.ExportedNodes != 0 || rep.SkippedByReason[tc.wantSkip] != 1 {
					t.Fatalf("expected skip %q, got report=%+v\nout=%s", tc.wantSkip, rep, out)
				}
				if _, ok := proxyLines(out)[tc.node.Name]; ok {
					t.Fatalf("skipped node %q present in output:\n%s", tc.node.Name, out)
				}
				return
			}
			if rep.ExportedNodes != 1 || rep.SkippedNodes != 0 {
				t.Fatalf("expected 1 exported, got report=%+v\nout=%s", rep, out)
			}
			line := proxyLines(out)[tc.node.Name]
			if tc.wantSubstr != "" && !strings.Contains(line, tc.wantSubstr) {
				t.Errorf("line missing %q: %s", tc.wantSubstr, line)
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(line, absent) {
					t.Errorf("line must not contain %q: %s", absent, line)
				}
			}
			if tc.wantDegrade != "" && rep.DegradedByReason[tc.wantDegrade] != 1 {
				t.Errorf("DegradedByReason[%q] missing in %+v", tc.wantDegrade, rep.DegradedByReason)
			}
		})
	}
}

func TestSurgeWireGuardAndSSHSections(t *testing.T) {
	t.Run("WireGuard fields and deduplicated section names", func(t *testing.T) {
		mk := func(port int) model.Proxy {
			n := baseProxy(model.ProxyWireGuard, "wgsame", "wg.example.com", port)
			n.WireGuard = &model.WireGuardConfig{
				PrivateKey:   "privkey",
				SelfIP:       "10.1.2.3/32",
				SelfIPv6:     "fd00::2/128",
				PublicKey:    "peerpubkey",
				PreSharedKey: "sharedkey",
				AllowedIPs:   []string{"0.0.0.0/0", "::/0"},
				Reserved:     []int{10, 20, 30},
			}
			return n
		}
		out, rep := emit.ExportSurge([]model.Proxy{mk(51820), mk(51821)}, model.SurgeVer6, "")
		if rep.ExportedNodes != 2 || rep.SkippedNodes != 0 {
			t.Fatalf("wg report = %+v", rep)
		}
		if !strings.Contains(out, "[WireGuard wgsame]") || !strings.Contains(out, "[WireGuard wgsame-2]") {
			t.Fatalf("expected deduplicated WireGuard sections:\n%s", out)
		}
		lines := proxyLines(out)
		if !strings.Contains(lines["wgsame"], "section-name=wgsame") || !strings.Contains(lines["wgsame-2"], "section-name=wgsame-2") {
			t.Errorf("proxy section-name mismatch: %v", lines)
		}
		for _, want := range []string{
			"self-ip = 10.1.2.3",
			"self-ip-v6 = fd00::2",
			`allowed-ips = "0.0.0.0/0, ::/0"`,
			"client-id = 10/20/30",
			"preshared-key = sharedkey",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("WireGuard output missing %q\n%s", want, out)
			}
		}
		for _, unwanted := range []string{"self-ip = 10.1.2.3/", "self-ip-v6 = fd00::2/", "pre-shared-key ="} {
			if strings.Contains(out, unwanted) {
				t.Errorf("WireGuard output must not contain %q\n%s", unwanted, out)
			}
		}
	})

	t.Run("SSH keystore generation and deduplicated entry names", func(t *testing.T) {
		pem1 := "-----BEGIN OPENSSH PRIVATE KEY-----\nKEYONE\n-----END OPENSSH PRIVATE KEY-----"
		pem2 := "-----BEGIN OPENSSH PRIVATE KEY-----\nKEYTWO\n-----END OPENSSH PRIVATE KEY-----"
		mk := func(port int, pem string) model.Proxy {
			n := baseProxy(model.ProxySSH, "sshsame", "ssh.example.com", port)
			n.UDP = model.BoolPtr(true)
			n.SSH = &model.SSHConfig{Username: "ubuntu", PrivateKey: pem}
			return n
		}
		out, rep := emit.ExportSurge([]model.Proxy{mk(22, pem1), mk(22, pem2)}, model.SurgeVer6, "")
		if rep.ExportedNodes != 2 {
			t.Fatalf("ssh report = %+v", rep)
		}
		ksIdx := strings.Index(out, "\n[Keystore]\n")
		if ksIdx < 0 {
			t.Fatalf("missing [Keystore] section:\n%s", out)
		}
		ksEntries := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(out[ksIdx+len("\n[Keystore]\n"):]), "\n") {
			if line == "" || strings.HasPrefix(line, "[") {
				continue
			}
			parts := strings.SplitN(line, " = ", 2)
			if len(parts) != 2 || !strings.Contains(parts[1], "type=openssh-private-key, base64=") {
				t.Errorf("malformed keystore entry: %q", line)
				continue
			}
			if ksEntries[parts[0]] {
				t.Errorf("duplicate keystore entry name: %s", parts[0])
			}
			ksEntries[parts[0]] = true
		}
		if len(ksEntries) != 2 {
			t.Errorf("expected 2 unique keystore entries, got %v", ksEntries)
		}
		lines := proxyLines(out)
		for _, name := range []string{"sshsame", "sshsame-2"} {
			line := lines[name]
			if line == "" {
				t.Fatalf("missing ssh proxy line %q", name)
			}
			if strings.Contains(line, "udp-relay") {
				t.Errorf("SSH line must not contain udp-relay: %s", line)
			}
			matched := false
			for ksName := range ksEntries {
				if strings.Contains(line, "private-key="+ksName) || strings.Contains(line, `private-key="`+ksName+`"`) {
					matched = true
				}
			}
			if !matched {
				t.Errorf("SSH line does not reference any keystore entry: %s", line)
			}
		}
	})
}

func TestSurgeUDPRelayPrecision(t *testing.T) {
	truePtr := model.BoolPtr(true)
	cases := []struct {
		typ         model.ProxyType
		name        string
		wantUDPFlag bool
		wantDegrade string
		build       func(*model.Proxy)
	}{
		{typ: model.ProxySS, name: "ss-udp", wantUDPFlag: true, build: func(p *model.Proxy) { p.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"} }},
		{typ: model.ProxySOCKS5, name: "socks-udp", wantUDPFlag: true, build: func(p *model.Proxy) { p.SOCKS5 = &model.SOCKS5Config{} }},
		{typ: model.ProxyVMess, name: "vmess-udp", build: func(p *model.Proxy) { p.VMess = &model.VMessConfig{UUID: testUUID, Cipher: "auto"} }},
		{typ: model.ProxyTrojan, name: "trojan-udp", build: func(p *model.Proxy) { p.Trojan = &model.TrojanConfig{Password: "pw"} }},
		{typ: model.ProxySnell, name: "snell-udp", build: func(p *model.Proxy) { p.Snell = &model.SnellConfig{PSK: "psk", Version: 3} }},
		{typ: model.ProxyHysteria2, name: "hy2-udp", build: func(p *model.Proxy) { p.Hysteria2 = &model.Hysteria2Config{Password: "pw"} }},
		{typ: model.ProxyTUIC, name: "tuic-udp", build: func(p *model.Proxy) { p.TUIC = &model.TUICConfig{Version: 5, UUID: testUUID, Password: "pw"} }},
		{typ: model.ProxyAnyTLS, name: "anytls-udp", build: func(p *model.Proxy) { p.AnyTLS = &model.AnyTLSConfig{Password: "pw"} }},
		{typ: model.ProxyHTTP, name: "http-udp", wantDegrade: "http_udp_unsupported", build: func(p *model.Proxy) { p.HTTP = &model.HTTPConfig{} }},
		{typ: model.ProxySSH, name: "ssh-udp", build: func(p *model.Proxy) { p.SSH = &model.SSHConfig{Username: "u", Password: "pw"} }},
		{typ: model.ProxyTrustTunnel, name: "tt-udp", build: func(p *model.Proxy) { p.TrustTunnel = &model.TrustTunnelConfig{Username: "u", Password: "pw"} }},
	}

	nodes := make([]model.Proxy, 0, len(cases))
	for _, tc := range cases {
		n := baseProxy(tc.typ, tc.name, "example.com", 1080)
		n.UDP = truePtr
		tc.build(&n)
		nodes = append(nodes, n)
	}

	for _, ver := range []model.SurgeVer{model.SurgeVer5, model.SurgeVer6} {
		t.Run(fmt.Sprintf("ver=%d", ver), func(t *testing.T) {
			out, rep := emit.ExportSurge(nodes, ver, "")
			wantExported := len(nodes)
			if ver == model.SurgeVer5 {
				wantExported -= 2 // AnyTLS and TrustTunnel are skipped by Surge5 policy
			}
			if rep.ExportedNodes != wantExported {
				t.Fatalf("exported = %d, want %d (report=%+v)", rep.ExportedNodes, wantExported, rep)
			}
			lines := proxyLines(out)
			for _, tc := range cases {
				if ver == model.SurgeVer5 && (tc.typ == model.ProxyAnyTLS || tc.typ == model.ProxyTrustTunnel) {
					continue
				}
				line := lines[tc.name]
				hasUDP := strings.Contains(line, "udp-relay=true")
				if hasUDP != tc.wantUDPFlag {
					t.Errorf("%s line udp-relay=%v, want %v: %s", tc.name, hasUDP, tc.wantUDPFlag, line)
				}
				if tc.wantDegrade != "" && rep.DegradedByReason[tc.wantDegrade] != 1 {
					t.Errorf("expected degrade %q for %s, report=%+v", tc.wantDegrade, tc.name, rep.DegradedByReason)
				}
			}
		})
	}
}

func TestMihomoSkipsInvalidNodesAndDeduplicatesNames(t *testing.T) {
	a := baseProxy(model.ProxySS, "dup", "a.example.com", 8388)
	a.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
	b := baseProxy(model.ProxySS, "dup", "b.example.com", 8388)
	b.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
	bad := baseProxy(model.ProxyVMess, "bad-vmess", "bad.example.com", 8388)
	bad.VMess = &model.VMessConfig{UUID: "", AlterID: 0}

	out, rep, err := emit.ExportMihomo([]model.Proxy{a, b, bad})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ExportedNodes != 2 || rep.SkippedNodes != 1 || rep.SkippedByReason["missing_uuid"] != 1 {
		t.Fatalf("report = %+v", rep)
	}
	var cfg struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	findMihomoProxy(t, cfg.Proxies, "dup")
	findMihomoProxy(t, cfg.Proxies, "dup-2")
}

var _ = report.Report{}

func TestReviewRegressionEmitFixes(t *testing.T) {
	t.Run("SS obfs-local tls normalized in Surge and mihomo", func(t *testing.T) {
		node := model.Proxy{
			Type:   model.ProxySS,
			Name:   "#obfs-tls",
			Server: "ss.example.com",
			Port:   8388,
			SS: &model.SSConfig{
				Cipher:   "aes-256-gcm",
				Password: "pw",
				Plugin:   "obfs-local",
				PluginOpts: map[string]string{
					"obfs":      "tls",
					"obfs-host": "cdn.example.com",
				},
			},
		}
		surgeOut, rep := emit.ExportSurge([]model.Proxy{node}, model.SurgeVer6, "")
		if rep.ExportedNodes != 1 {
			t.Fatalf("Surge exported = %d, rep=%+v", rep.ExportedNodes, rep)
		}
		if !strings.Contains(surgeOut, `"#obfs-tls" = ss,`) || !strings.Contains(surgeOut, "obfs=tls") || !strings.Contains(surgeOut, "obfs-host=cdn.example.com") {
			t.Errorf("unexpected Surge SS obfs output:\n%s", surgeOut)
		}

		mihomoOut, mrep, err := emit.ExportMihomo([]model.Proxy{node})
		if err != nil || mrep.ExportedNodes != 1 {
			t.Fatalf("Mihomo export failed: err=%v rep=%+v", err, mrep)
		}
		if !strings.Contains(mihomoOut, "plugin: obfs") || !strings.Contains(mihomoOut, "mode: tls") || !strings.Contains(mihomoOut, "host: cdn.example.com") {
			t.Errorf("unexpected mihomo SS obfs output:\n%s", mihomoOut)
		}
	})

	t.Run("VLESS TCP+Encryption+Vision allowed and encryption=none omitted", func(t *testing.T) {
		encNode := model.Proxy{
			Type:   model.ProxyVLESS,
			Name:   "vless-enc-vision",
			Server: "v.example.com",
			Port:   443,
			VLESS: &model.VLESSConfig{
				UUID:       "11111111-2222-3333-4444-555555555555",
				Flow:       "xtls-rprx-vision",
				Encryption: "mlkem768x25519plus.native.0rtt",
			},
			Transport: model.TransportConfig{Network: "tcp"},
		}
		plainNode := model.Proxy{
			Type:   model.ProxyVLESS,
			Name:   "vless-plain",
			Server: "v2.example.com",
			Port:   443,
			TLS:    model.TLSConfig{Enabled: true},
			VLESS: &model.VLESSConfig{
				UUID:       "11111111-2222-3333-4444-555555555555",
				Encryption: "none",
			},
			Transport: model.TransportConfig{Network: "tcp"},
		}
		out, rep := emit.ExportSurge([]model.Proxy{encNode, plainNode}, model.SurgeVer6, "")
		if rep.ExportedNodes != 2 {
			t.Fatalf("exported = %d, rep=%+v", rep.ExportedNodes, rep)
		}
		if strings.Contains(out, "encryption=none") {
			t.Errorf("plain VLESS must not emit encryption=none:\n%s", out)
		}
	})

	t.Run("Trojan ShadowTLS v3 missing SNI skipped & HTTPS/SOCKS5-TLS preserve SNI", func(t *testing.T) {
		nodes := []model.Proxy{
			{
				Type:   model.ProxyTrojan,
				Name:   "tj-st-bad",
				Server: "tj.example.com",
				Port:   443,
				TLS: model.TLSConfig{
					Enabled:   true,
					ShadowTLS: &model.ShadowTLSConfig{Version: 3, Password: "p"},
				},
				Trojan: &model.TrojanConfig{Password: "pw"},
			},
			{
				Type:   model.ProxyHTTP,
				Name:   "https-sni",
				Server: "h.example.com",
				Port:   443,
				TLS:    model.TLSConfig{Enabled: true, SNI: "https-sni.example.com"},
			},
			{
				Type:   model.ProxySOCKS5,
				Name:   "socks-tls-sni",
				Server: "s.example.com",
				Port:   1080,
				TLS:    model.TLSConfig{Enabled: true, SNI: "socks-sni.example.com"},
			},
		}
		out, rep := emit.ExportSurge(nodes, model.SurgeVer6, "")
		if rep.ExportedNodes != 2 || rep.SkippedByReason["shadow_tls_v3_missing_sni"] != 1 {
			t.Fatalf("rep=%+v\n%s", rep, out)
		}
		if !strings.Contains(out, "sni=https-sni.example.com") || !strings.Contains(out, "sni=socks-sni.example.com") {
			t.Errorf("expected SNI preserved for https and socks5-tls:\n%s", out)
		}
	})

	t.Run("VLESS XHTTP host exported in mihomo", func(t *testing.T) {
		node := model.Proxy{
			Type:   model.ProxyVLESS,
			Name:   "vless-xhttp",
			Server: "x.example.com",
			Port:   443,
			TLS:    model.TLSConfig{Enabled: true},
			VLESS:  &model.VLESSConfig{UUID: "11111111-2222-3333-4444-555555555555"},
			Transport: model.TransportConfig{
				Network:   "xhttp",
				Path:      "/xh",
				XHTTPHost: "xh.example.com",
				XHTTPMode: "stream-up",
			},
		}
		out, rep, err := emit.ExportMihomo([]model.Proxy{node})
		if err != nil || rep.ExportedNodes != 1 {
			t.Fatalf("err=%v rep=%+v", err, rep)
		}
		if !strings.Contains(out, "host: xh.example.com") {
			t.Errorf("expected xhttp-opts.host in mihomo output:\n%s", out)
		}
	})
}

func mixedRoundTripNodes() []model.Proxy {
	ss := baseProxy(model.ProxySS, "rt-ss", "ss.example.com", 8388)
	ss.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "sspw", Plugin: "obfs", PluginOpts: map[string]string{"mode": "http", "host": "obfs.example.com"}}

	ssr := baseProxy(model.ProxySSR, "rt-ssr", "ssr.example.com", 8389)
	ssr.SSR = &model.SSRConfig{Cipher: "aes-256-cfb", Password: "ssrpw", Protocol: "auth_sha1_v4", Obfs: "tls1.2_ticket_auth"}

	vm := baseProxy(model.ProxyVMess, "rt-vmess", "vm.example.com", 443)
	vm.TLS.Enabled = true
	vm.VMess = &model.VMessConfig{UUID: testUUID, Cipher: "auto"}
	vm.Transport = model.TransportConfig{Network: "ws", Path: "/ws", Host: "ws.example.com"}

	vl := baseProxy(model.ProxyVLESS, "rt-vless-reality", "vl.example.com", 443)
	vl.VLESS = &model.VLESSConfig{UUID: testUUID, Flow: "xtls-rprx-vision", Encryption: "none"}
	vl.TLS.Reality = &model.RealityConfig{PublicKey: "realitypk", ShortID: "abcd"}

	tj := baseProxy(model.ProxyTrojan, "rt-trojan", "tj.example.com", 443)
	tj.Trojan = &model.TrojanConfig{Password: "tjpw"}
	tj.TLS.Enabled = true
	tj.TLS.SNI = "tj.example.com"

	hy2 := baseProxy(model.ProxyHysteria2, "rt-hy2", "hy2.example.com", 443)
	hy2.Hysteria2 = &model.Hysteria2Config{Password: "hypw", Obfs: "salamander", ObfsPassword: "hyobfs"}

	t4 := baseProxy(model.ProxyTUIC, "rt-tuic4", "t4.example.com", 8443)
	t4.TUIC = &model.TUICConfig{Version: 4, Token: "tok4"}

	t5 := baseProxy(model.ProxyTUIC, "rt-tuic5", "t5.example.com", 8443)
	t5.TUIC = &model.TUICConfig{Version: 5, UUID: testUUID, Password: "t5pw"}

	at := baseProxy(model.ProxyAnyTLS, "rt-anytls", "at.example.com", 443)
	at.AnyTLS = &model.AnyTLSConfig{Password: "atpw"}

	sn := baseProxy(model.ProxySnell, "rt-snell", "sn.example.com", 8388)
	sn.Snell = &model.SnellConfig{PSK: "snpsk", Version: 4}

	httpP := baseProxy(model.ProxyHTTP, "rt-http", "http.example.com", 8080)
	httpP.HTTP = &model.HTTPConfig{Username: "hu", Password: "hp"}

	s5 := baseProxy(model.ProxySOCKS5, "rt-socks5", "s5.example.com", 1080)
	s5.SOCKS5 = &model.SOCKS5Config{Username: "su", Password: "sp"}

	wg := baseProxy(model.ProxyWireGuard, "rt-wg", "wg.example.com", 51820)
	wg.WireGuard = &model.WireGuardConfig{PrivateKey: "wgpriv", PublicKey: "wgpub", SelfIP: "10.0.0.2/32"}

	return []model.Proxy{ss, ssr, vm, vl, tj, hy2, t4, t5, at, sn, httpP, s5, wg}
}

func TestExportMixedBase64RawAndRoundTrip(t *testing.T) {
	nodes := mixedRoundTripNodes()

	ssh := baseProxy(model.ProxySSH, "skip-ssh", "ssh.example.com", 22)
	ssh.SSH = &model.SSHConfig{Username: "u", Password: "p"}
	tt := baseProxy(model.ProxyTrustTunnel, "skip-tt", "tt.example.com", 443)
	tt.TrustTunnel = &model.TrustTunnelConfig{Username: "u"}
	hy1 := baseProxy(model.ProxyHysteria, "skip-hy1", "hy1.example.com", 443)
	badPort := baseProxy(model.ProxySS, "skip-badport", "bad.example.com", 0)
	badPort.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "x"}
	nodes = append(nodes, ssh, tt, hy1, badPort)

	t.Run("rawLinks=false returns base64 and roundtrips", func(t *testing.T) {
		out, rep := emit.ExportMixed(nodes, false)
		if rep.ExportedNodes != 13 || rep.SkippedNodes != 4 {
			t.Fatalf("report = %+v, want 13 exported 4 skipped", rep)
		}
		for reason, want := range map[string]int{
			"ssh_not_supported":         1,
			"trusttunnel_not_supported": 1,
			"hysteria_not_supported":    1,
			"invalid_port":              1,
		} {
			if rep.SkippedByReason[reason] != want {
				t.Errorf("SkippedByReason[%q] = %d, want %d", reason, rep.SkippedByReason[reason], want)
			}
		}
		raw, err := base64.StdEncoding.DecodeString(out)
		if err != nil {
			t.Fatalf("ExportMixed output not base64: %v", err)
		}
		pr := parser.ParseSubscription(string(raw))
		if len(pr.Nodes) != 13 || pr.BadLines != 0 {
			t.Fatalf("roundtrip parsed %d nodes bad=%d, want 13/0", len(pr.Nodes), pr.BadLines)
		}
		byName := map[string]model.Proxy{}
		for _, p := range pr.Nodes {
			byName[p.Name] = p
		}
		for _, orig := range mixedRoundTripNodes() {
			got, ok := byName[orig.Name]
			if !ok {
				t.Errorf("missing node %q after mixed roundtrip", orig.Name)
				continue
			}
			if got.Type != orig.Type || got.Server != orig.Server || got.Port != orig.Port {
				t.Errorf("node %q identity mismatch: got %s/%s/%d, want %s/%s/%d", orig.Name, got.Type, got.Server, got.Port, orig.Type, orig.Server, orig.Port)
			}
		}
		if got := byName["rt-vless-reality"]; got.TLS.Reality == nil || got.TLS.Reality.PublicKey != "realitypk" || got.VLESS.Flow != "xtls-rprx-vision" {
			t.Errorf("reality roundtrip mismatch: %+v", got.TLS)
		}
		if got := byName["rt-ss"]; got.SS.Plugin != "obfs" || got.SS.PluginOpts["mode"] != "http" {
			t.Errorf("ss obfs roundtrip mismatch: %+v", got.SS)
		}
	})

	t.Run("rawLinks=true returns plain share links", func(t *testing.T) {
		out, rep := emit.ExportMixed(mixedRoundTripNodes(), true)
		if rep.ExportedNodes != 13 || strings.HasPrefix(out, "c3M6Ly8") {
			t.Fatalf("rawLinks=true should return plain text, rep=%+v out=%.60s", rep, out)
		}
		lines := strings.Split(out, "\n")
		if len(lines) != 13 {
			t.Fatalf("plain link lines = %d, want 13", len(lines))
		}
		for i, scheme := range []string{"ss://", "ssr://", "vmess://", "vless://", "trojan://"} {
			if !strings.HasPrefix(lines[i], scheme) {
				t.Errorf("line %d = %q..., want prefix %s", i, lines[i][:min(12, len(lines[i]))], scheme)
			}
		}
		pr := parser.ParseSubscription(out)
		if len(pr.Nodes) != 13 || pr.BadLines != 0 {
			t.Errorf("reparse raw links got %d nodes bad=%d", len(pr.Nodes), pr.BadLines)
		}
	})
}

func TestExportMihomoListAndSurgeList(t *testing.T) {
	ss := baseProxy(model.ProxySS, "list-ss", "ss.example.com", 8388)
	ss.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}

	wg := baseProxy(model.ProxyWireGuard, "list-wg", "wg.example.com", 51820)
	wg.WireGuard = &model.WireGuardConfig{
		PrivateKey: "wgpriv", SelfIP: "10.0.0.2/32", PublicKey: "wgpub",
		AllowedIPs: []string{"0.0.0.0/0"}, MTU: 1380,
	}

	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nlist-key\n-----END OPENSSH PRIVATE KEY-----"
	ssh := baseProxy(model.ProxySSH, "list-ssh", "ssh.example.com", 22)
	ssh.SSH = &model.SSHConfig{Username: "admin", PrivateKey: pem}

	bad := baseProxy(model.ProxyVLESS, "list-bad-vless", "bad.example.com", 443) // missing UUID

	t.Run("ExportMihomoList has only proxies key", func(t *testing.T) {
		out, rep, err := emit.ExportMihomoList([]model.Proxy{ss, wg, ssh, bad})
		if err != nil {
			t.Fatal(err)
		}
		if rep.ExportedNodes != 3 || rep.SkippedNodes != 1 {
			t.Fatalf("ExportMihomoList report = %+v", rep)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc) != 1 {
			t.Errorf("ExportMihomoList top-level keys = %v, want only [proxies]", doc)
		}
		proxies, ok := doc["proxies"].([]any)
		if !ok || len(proxies) != 3 {
			t.Errorf("ExportMihomoList proxies count = %T/%v, want 3 items", doc["proxies"], doc["proxies"])
		}
		if !strings.Contains(out, "type: wireguard") || !strings.Contains(out, "type: ssh") {
			t.Errorf("ExportMihomoList missing expected proxy types:\n%s", out)
		}
	})

	t.Run("ExportSurgeList emits self-contained bare lines and skips section-dependent nodes", func(t *testing.T) {
		sshPw := baseProxy(model.ProxySSH, "list-ssh-pw", "ssh2.example.com", 22)
		sshPw.SSH = &model.SSHConfig{Username: "admin", Password: "pw"}

		out, rep := emit.ExportSurgeList([]model.Proxy{ss, sshPw, wg, ssh, bad}, model.SurgeVer6)
		if rep.ExportedNodes != 2 || rep.SkippedNodes != 3 {
			t.Fatalf("ExportSurgeList report = %+v", rep)
		}
		if rep.SkippedByReason["surge_list_wireguard_unsupported"] != 1 || rep.SkippedByReason["surge_list_keystore_unsupported"] != 1 || rep.SkippedByReason["missing_uuid"] != 1 {
			t.Fatalf("ExportSurgeList skipped reasons = %+v", rep.SkippedByReason)
		}
		for _, banned := range []string{"[General]", "[Rule]", "[Proxy]\n", "[WireGuard", "[Keystore]", "MANAGED-CONFIG", "bad-vless"} {
			if strings.Contains(out, banned) {
				t.Errorf("ExportSurgeList must not contain %q:\n%s", banned, out)
			}
		}
		for _, want := range []string{
			"list-ss = ss, ss.example.com, 8388,",
			"list-ssh-pw = ssh, ssh2.example.com, 22,",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("ExportSurgeList missing %q:\n%s", want, out)
			}
		}

		back := parser.ParseSubscription(out)
		if len(back.Nodes) != 2 || back.BadLines != 0 {
			t.Errorf("ExportSurgeList roundtrip got %d nodes bad=%d, want 2/0:\n%s", len(back.Nodes), back.BadLines, out)
		}
	})

	t.Run("Independent review P1 regression: Surge control chars, Mixed params, Mihomo ShadowTLS & AmneziaWG", func(t *testing.T) {
		// 1. Surge rejects newline / control character injection
		injSS := baseProxy(model.ProxySS, "inj-ss", "evil.example.com\n[Rule]\nFINAL,DIRECT", 8388)
		injSS.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
		injWG := baseProxy(model.ProxyWireGuard, "inj-wg", "wg.example.com", 51820)
		injWG.WireGuard = &model.WireGuardConfig{PrivateKey: "priv\n[Rule]\nFINAL,DIRECT", SelfIP: "10.0.0.2/32", PublicKey: "pub"}
		_, sRep := emit.ExportSurge([]model.Proxy{injSS, injWG}, model.SurgeVer6, "")
		if sRep.ExportedNodes != 0 || sRep.SkippedByReason["invalid_control_char"] != 2 {
			t.Fatalf("expected Surge control char rejection, rep=%+v", sRep)
		}

		// 2. Mixed preserves SS ShadowTLS and skips non-expressible cert pinning / Trojan ShadowTLS / AmneziaWG
		ssST := baseProxy(model.ProxySS, "ss-st", "ss.example.com", 8388)
		ssST.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
		ssST.TLS = model.TLSConfig{Enabled: true, ShadowTLS: &model.ShadowTLSConfig{Version: 3, Password: "stpw", SNI: "st.example.com"}}
		vmPin := baseProxy(model.ProxyVMess, "vm-pin", "vm.example.com", 443)
		vmPin.VMess = &model.VMessConfig{UUID: testUUID, Cipher: "auto"}
		vmPin.TLS = model.TLSConfig{Enabled: true, Fingerprint: "deadbeef"}
		tjST := baseProxy(model.ProxyTrojan, "tj-st", "tj.example.com", 443)
		tjST.Trojan = &model.TrojanConfig{Password: "pw"}
		tjST.TLS = model.TLSConfig{Enabled: true, ShadowTLS: &model.ShadowTLSConfig{Version: 3, Password: "stpw", SNI: "st.example.com"}}
		wgAmn := baseProxy(model.ProxyWireGuard, "wg-amn", "wg.example.com", 51820)
		wgAmn.WireGuard = &model.WireGuardConfig{PrivateKey: "priv", PublicKey: "pub", SelfIP: "10.0.0.2/32", AmneziaWG: true, AmneziaWGOpts: map[string]any{"jc": 5, "jmin": 10}}

		mixOut, mixRep := emit.ExportMixed([]model.Proxy{ssST, vmPin, tjST, wgAmn}, true)
		if mixRep.ExportedNodes != 1 || mixRep.SkippedByReason["cert_pinning_not_supported"] != 1 ||
			mixRep.SkippedByReason["shadow_tls_not_supported"] != 1 || mixRep.SkippedByReason["amneziawg_not_supported"] != 1 {
			t.Fatalf("Mixed P1 skip report mismatch: %+v\n%s", mixRep, mixOut)
		}
		backST := parser.ParseSubscription(mixOut)
		if len(backST.Nodes) != 1 || backST.Nodes[0].TLS.ShadowTLS == nil || backST.Nodes[0].TLS.ShadowTLS.SNI != "st.example.com" || backST.Nodes[0].TLS.ShadowTLS.Version != 3 {
			t.Fatalf("Mixed SS ShadowTLS roundtrip mismatch: %+v", backST)
		}

		// 3. Mihomo SS ShadowTLS uses plugin: shadow-tls + plugin-opts.host; AmneziaWG preserves exact options
		miOut, miRep, err := emit.ExportMihomo([]model.Proxy{ssST, wgAmn})
		if err != nil || miRep.ExportedNodes != 2 {
			t.Fatalf("ExportMihomo err=%v rep=%+v", err, miRep)
		}
		if !strings.Contains(miOut, "plugin: shadow-tls") || !strings.Contains(miOut, "host: st.example.com") || strings.Contains(miOut, "shadow-tls-opts") {
			t.Errorf("Mihomo SS ShadowTLS format mismatch:\n%s", miOut)
		}
		if !strings.Contains(miOut, "jc: 5") || !strings.Contains(miOut, "jmin: 10") {
			t.Errorf("Mihomo AmneziaWG options not preserved:\n%s", miOut)
		}
		wgAmnNoOpts := baseProxy(model.ProxyWireGuard, "wg-amn-empty", "wg.example.com", 51820)
		wgAmnNoOpts.WireGuard = &model.WireGuardConfig{PrivateKey: "priv", PublicKey: "pub", SelfIP: "10.0.0.2/32", AmneziaWG: true}
		_, miRep2, err := emit.ExportMihomo([]model.Proxy{wgAmnNoOpts})
		if err != nil || miRep2.ExportedNodes != 0 || miRep2.SkippedByReason["amneziawg_missing_options"] != 1 {
			t.Fatalf("expected amneziawg_missing_options skip, err=%v rep=%+v", err, miRep2)
		}
	})

	t.Run("Round 2 P1/P2 regression: Surge delimiters, SIP002 ShadowTLS escaping, ShadowTLS cert opts, hex WG keys, proxy chains", func(t *testing.T) {
		// 1. Surge delimiter rejection on server and WireGuard fields
		delimSS := baseProxy(model.ProxySS, "delim-ss", "evil.example.com,obfs=http", 8388)
		delimSS.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
		delimWG := baseProxy(model.ProxyWireGuard, "delim-wg", "wg.example.com", 51820)
		delimWG.WireGuard = &model.WireGuardConfig{PrivateKey: "priv,extra=1", SelfIP: "10.0.0.2/32", PublicKey: "pub"}
		_, sRep := emit.ExportSurge([]model.Proxy{delimSS, delimWG}, model.SurgeVer6, "")
		if sRep.ExportedNodes != 0 || sRep.SkippedByReason["invalid_server"] != 1 || sRep.SkippedByReason["invalid_wireguard_field"] != 1 {
			t.Fatalf("expected Surge delimiter rejections, rep=%+v", sRep)
		}

		// 2. Mixed SIP002 ShadowTLS password byte-for-byte roundtrip with ';', '=', ':', '\', leading/trailing spaces
		specialPw := " p;w:x=\\1 "
		ssSpecial := baseProxy(model.ProxySS, "ss-st-esc", "ss.example.com", 8388)
		ssSpecial.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "sspw"}
		ssSpecial.TLS = model.TLSConfig{Enabled: true, ShadowTLS: &model.ShadowTLSConfig{Version: 3, Password: specialPw, SNI: "st.example.com"}}
		mixOut, mixRep := emit.ExportMixed([]model.Proxy{ssSpecial}, true)
		if mixRep.ExportedNodes != 1 {
			t.Fatalf("ExportMixed special ShadowTLS rep=%+v", mixRep)
		}
		if !strings.Contains(mixOut, "%5C%3A") {
			t.Errorf("SIP002 plugin must escape ':' in password: %s", mixOut)
		}
		back := parser.ParseSubscription(mixOut)
		if len(back.Nodes) != 1 || back.Nodes[0].TLS.ShadowTLS == nil || back.Nodes[0].TLS.ShadowTLS.Password != specialPw {
			t.Fatalf("SIP002 ShadowTLS password mismatch: got %q, want %q (link=%s)",
				func() string {
					if len(back.Nodes) == 1 && back.Nodes[0].TLS.ShadowTLS != nil {
						return back.Nodes[0].TLS.ShadowTLS.Password
					}
					return "<missing>"
				}(), specialPw, mixOut)
		}

		// 3. Mihomo SS ShadowTLS preserves plugin-opts cert verification & plugin-scoped skip-cert-verify overrides top-level
		clashST := `proxies:
  - name: ss-st-cert
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-256-gcm
    password: sspw
    skip-cert-verify: true
    plugin: shadow-tls
    plugin-opts:
      host: st.example.com
      password: stpw
      version: 3
      skip-cert-verify: false
      fingerprint: abcdef123456
      name-cert-verify: verify.example.com
      client-fingerprint: chrome
      alpn: [h2, http/1.1]
`
		stParsed := parser.ParseSubscription(clashST)
		if len(stParsed.Nodes) != 1 || stParsed.Nodes[0].TLS.Fingerprint != "abcdef123456" ||
			stParsed.Nodes[0].TLS.ServerCertVerifyName != "verify.example.com" ||
			stParsed.Nodes[0].TLS.SkipCertVerify == nil || *stParsed.Nodes[0].TLS.SkipCertVerify {
			t.Fatalf("Clash SS ShadowTLS cert opts parse mismatch: %+v", stParsed.Nodes)
		}
		stMihomo, stRep, err := emit.ExportMihomo(stParsed.Nodes)
		if err != nil || stRep.ExportedNodes != 1 {
			t.Fatalf("ExportMihomo SS ShadowTLS err=%v rep=%+v", err, stRep)
		}
		var stDoc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal([]byte(stMihomo), &stDoc); err != nil || len(stDoc.Proxies) != 1 {
			t.Fatalf("unmarshal SS ShadowTLS mihomo failed: %v\n%s", err, stMihomo)
		}
		po, _ := stDoc.Proxies[0]["plugin-opts"].(map[string]any)
		if scv, ok := po["skip-cert-verify"].(bool); !ok || scv {
			t.Errorf("plugin-opts.skip-cert-verify = %#v, want false (must override top-level true)", po["skip-cert-verify"])
		}
		for _, want := range []string{"plugin: shadow-tls", "fingerprint: abcdef123456", "name-cert-verify: verify.example.com", "client-fingerprint: chrome"} {
			if !strings.Contains(stMihomo, want) {
				t.Errorf("Mihomo SS ShadowTLS missing %q:\n%s", want, stMihomo)
			}
		}

		// 4. Surge hex WireGuard Keystore private key & hex peer public key -> standard 44-char base64 in mihomo
		hexPriv := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
		hexPub := "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00112233445566778899aabbccddeeff"
		wantPrivB64 := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
		wantPubB64 := "8PHy8/T19vf4+fr7/P3+/wARIjNEVWZ3iJmqu8zd7v8="
		surgeHexWG := `[Proxy]
wg-hex = wireguard, section-name=wg-hex-sec

[WireGuard wg-hex-sec]
private-key-keystore-name = wg-hex-ks
self-ip = 10.0.0.2
peer = (public-key = ` + hexPub + `, allowed-ips = "0.0.0.0/0", endpoint = 1.2.3.4:51820)

[Keystore]
wg-hex-ks = type=wireguard-private-key, key=` + hexPriv + `
`
		wgParsed := parser.ParseSubscription(surgeHexWG)
		if len(wgParsed.Nodes) != 1 || wgParsed.Nodes[0].WireGuard == nil {
			t.Fatalf("Surge hex WireGuard parse failed: %+v", wgParsed)
		}
		if wgParsed.Nodes[0].WireGuard.PrivateKey != wantPrivB64 || wgParsed.Nodes[0].WireGuard.PublicKey != wantPubB64 {
			t.Fatalf("Surge hex WireGuard key normalization mismatch: priv=%q pub=%q",
				wgParsed.Nodes[0].WireGuard.PrivateKey, wgParsed.Nodes[0].WireGuard.PublicKey)
		}
		wgMihomo, wgRep, err := emit.ExportMihomo(wgParsed.Nodes)
		if err != nil || wgRep.ExportedNodes != 1 {
			t.Fatalf("ExportMihomo hex WireGuard err=%v rep=%+v", err, wgRep)
		}
		if !strings.Contains(wgMihomo, "private-key: "+wantPrivB64) || !strings.Contains(wgMihomo, "public-key: "+wantPubB64) {
			t.Errorf("Mihomo hex WireGuard base64 keys missing:\n%s", wgMihomo)
		}
		// Standard 44-char base64 WireGuard keys (ending with '=') must also export cleanly to Surge
		wgSurge, wgSurgeRep := emit.ExportSurge(wgParsed.Nodes, model.SurgeVer6, "")
		if wgSurgeRep.ExportedNodes != 1 || wgSurgeRep.SkippedNodes != 0 {
			t.Fatalf("ExportSurge standard base64 WireGuard failed: rep=%+v\n%s", wgSurgeRep, wgSurge)
		}
		if !strings.Contains(wgSurge, "private-key = "+wantPrivB64) || !strings.Contains(wgSurge, "public-key = "+wantPubB64) {
			t.Errorf("Surge WireGuard base64 keys missing:\n%s", wgSurge)
		}

		// 5. Proxy chain underlying-proxy missing dependency skipped; external group preserved
		droppedRelay := baseProxy(model.ProxyVLESS, "relay-vless", "r.example.com", 443)
		droppedRelay.VLESS = &model.VLESSConfig{UUID: testUUID}
		dependent := baseProxy(model.ProxySS, "ss-dep", "s.example.com", 8388)
		dependent.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
		dependent.UnderlyingProxy = "relay-vless"
		externalChain := baseProxy(model.ProxySS, "ss-ext", "s2.example.com", 8388)
		externalChain.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
		externalChain.UnderlyingProxy = "ExternalGroup"

		chainOut, chainRep := emit.ExportSurge([]model.Proxy{droppedRelay, dependent, externalChain}, model.SurgeVer5, "")
		if chainRep.ExportedNodes != 1 || chainRep.SkippedByReason["surge5_vless"] != 1 || chainRep.SkippedByReason["underlying_proxy_missing"] != 1 {
			t.Fatalf("Surge chain skip mismatch: rep=%+v\n%s", chainRep, chainOut)
		}
		if !strings.Contains(chainOut, "underlying-proxy=ExternalGroup") {
			t.Errorf("External group underlying-proxy should be preserved:\n%s", chainOut)
		}

		// 6. TUIC v5 without CongestionController must not emit empty congestion_control= param,
		// and base64-wrapped hex WireGuard key normalizes consistently in model/emit.
		tuicNoCC := baseProxy(model.ProxyTUIC, "tuic-nocc", "t.example.com", 8443)
		tuicNoCC.TUIC = &model.TUICConfig{Version: 5, UUID: testUUID, Password: "pw"}
		tuicOut, tuicRep := emit.ExportMixed([]model.Proxy{tuicNoCC}, true)
		if tuicRep.ExportedNodes != 1 || strings.Contains(tuicOut, "congestion_control=") {
			t.Errorf("TUIC v5 without CongestionController emitted unexpected param: %s", tuicOut)
		}
		b64WrappedHex := base64.StdEncoding.EncodeToString([]byte(hexPriv))
		if got := model.NormalizeWireGuardKey(b64WrappedHex); got != wantPrivB64 {
			t.Errorf("NormalizeWireGuardKey(base64(hex)) = %q, want %q", got, wantPrivB64)
		}
	})

	t.Run("ExportMihomo has no duplicate tls key for Reality, HTTPS, SOCKS5-TLS", func(t *testing.T) {
		in := `proxies:
  - {name: vr, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, reality-opts: {public-key: pk, short-id: abcd}}
  - {name: https-node, type: http, server: h.example.com, port: 443, tls: true}
  - {name: socks-tls-node, type: socks5, server: s.example.com, port: 1080, tls: true}
`
		pr := parser.ParseSubscription(in)
		if len(pr.Nodes) != 3 {
			t.Fatalf("parsed %d nodes, want 3", len(pr.Nodes))
		}
		out, rep, err := emit.ExportMihomo(pr.Nodes)
		if err != nil || rep.ExportedNodes != 3 {
			t.Fatalf("ExportMihomo err=%v rep=%+v", err, rep)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("ExportMihomo produced invalid YAML (duplicate key?): %v\n%s", err, out)
		}
		back := parser.ParseSubscription(out)
		if len(back.Nodes) != 3 || back.BadLines != 0 {
			t.Fatalf("ExportMihomo roundtrip got %d nodes bad=%d:\n%s", len(back.Nodes), back.BadLines, out)
		}
	})
}

func TestClashSurgeMihomoBidirectionalInterop(t *testing.T) {
	clashYAML := `proxies:
  - {name: c-ss, type: ss, server: ss.example.com, port: 8388, cipher: aes-256-gcm, password: sspw, udp: true}
  - {name: c-vmess, type: vmess, server: vm.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws, headers: {Host: ws.example.com}}}
  - {name: c-vless, type: vless, server: v.example.com, port: 443, uuid: 11111111-2222-3333-4444-555555555555, flow: xtls-rprx-vision, tls: true, sni: v.example.com}
  - {name: c-trojan, type: trojan, server: tj.example.com, port: 443, password: tjpw, sni: tj.example.com}
  - {name: c-snell, type: snell, server: sn.example.com, port: 443, psk: snpsk, version: 4}
  - {name: c-hy2, type: hysteria2, server: hy2.example.com, port: 443, password: hypw, sni: hy2.example.com}
  - {name: c-tuic5, type: tuic, server: tuic.example.com, port: 8443, uuid: tuicuid, password: tuicpw}
  - {name: c-anytls, type: anytls, server: at.example.com, port: 443, password: atpw}
  - {name: c-http, type: http, server: http.example.com, port: 8080, username: hu, password: hp}
  - {name: c-socks5, type: socks5, server: s5.example.com, port: 1080}
  - {name: c-wg, type: wireguard, server: wg.example.com, port: 51820, private-key: wgpriv, public-key: wgpub, ip: 10.0.0.2/32}
`
	origRes := parser.ParseSubscription(clashYAML)
	if len(origRes.Nodes) != 11 || origRes.BadLines != 0 {
		t.Fatalf("initial Clash parse nodes=%d bad=%d, want 11/0", len(origRes.Nodes), origRes.BadLines)
	}

	assertMihomoNodes := func(t *testing.T, mihomoYAML string, expectedCount int) {
		t.Helper()
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
		}
		if err := yaml.Unmarshal([]byte(mihomoYAML), &doc); err != nil {
			t.Fatalf("final mihomo YAML invalid: %v\n%s", err, mihomoYAML)
		}
		if len(doc.Proxies) != expectedCount {
			t.Fatalf("final mihomo proxies = %d, want %d\n%s", len(doc.Proxies), expectedCount, mihomoYAML)
		}
		names := map[string]bool{}
		for _, p := range doc.Proxies {
			name, _ := p["name"].(string)
			names[name] = true
		}
		for _, want := range []string{"c-ss", "c-vmess", "c-vless", "c-trojan", "c-snell", "c-hy2", "c-tuic5", "c-anytls", "c-http", "c-socks5", "c-wg"} {
			if !names[want] {
				t.Errorf("final mihomo missing node %q: %v", want, names)
			}
		}
		wantType := map[string]string{
			"c-ss": "ss", "c-vmess": "vmess", "c-vless": "vless", "c-trojan": "trojan",
			"c-snell": "snell", "c-hy2": "hysteria2", "c-tuic5": "tuic", "c-anytls": "anytls",
			"c-http": "http", "c-socks5": "socks5", "c-wg": "wireguard",
		}
		for _, p := range doc.Proxies {
			if wantT, ok := wantType[p["name"].(string)]; ok && p["type"] != wantT {
				t.Errorf("node %q type = %v, want %s", p["name"], p["type"], wantT)
			}
			if p["server"] == "" || p["port"] == nil {
				t.Errorf("node %q missing server/port after roundtrip: %+v", p["name"], p)
			}
		}
	}

	t.Run("Clash YAML -> Surge 6 -> mihomo YAML", func(t *testing.T) {
		surgeOut, sRep := emit.ExportSurge(origRes.Nodes, model.SurgeVer6, "")
		if sRep.ExportedNodes != 11 || sRep.SkippedNodes != 0 {
			t.Fatalf("Surge export rep=%+v\n%s", sRep, surgeOut)
		}
		midRes := parser.ParseSubscription(surgeOut)
		if len(midRes.Nodes) != 11 || midRes.BadLines != 0 {
			t.Fatalf("reparse Surge 6 config nodes=%d bad=%d, want 11/0 (nodes=%+v)", len(midRes.Nodes), midRes.BadLines, midRes.Nodes)
		}
		mihomoOut, mRep, err := emit.ExportMihomo(midRes.Nodes)
		if err != nil || mRep.ExportedNodes != 11 {
			t.Fatalf("mihomo export err=%v rep=%+v", err, mRep)
		}
		assertMihomoNodes(t, mihomoOut, 11)
	})

	t.Run("mihomo YAML -> Surge 6 -> mihomo YAML", func(t *testing.T) {
		mihomoOrig, _, err := emit.ExportMihomo(origRes.Nodes)
		if err != nil {
			t.Fatal(err)
		}
		midRes := parser.ParseSubscription(mihomoOrig)
		if len(midRes.Nodes) != 11 {
			t.Fatalf("reparse initial mihomo nodes = %d, want 11", len(midRes.Nodes))
		}
		surgeOut, sRep := emit.ExportSurge(midRes.Nodes, model.SurgeVer6, "")
		if sRep.ExportedNodes != 11 || sRep.SkippedNodes != 0 {
			t.Fatalf("Surge export from mihomo rep=%+v\n%s", sRep, surgeOut)
		}
		finalNodes := parser.ParseSubscription(surgeOut)
		if len(finalNodes.Nodes) != 11 {
			t.Fatalf("reparse Surge nodes = %d, want 11", len(finalNodes.Nodes))
		}
		mihomoFinal, _, err := emit.ExportMihomo(finalNodes.Nodes)
		if err != nil {
			t.Fatal(err)
		}
		assertMihomoNodes(t, mihomoFinal, 11)
	})
}

func TestTemplatesAndNodePlaceholders(t *testing.T) {
	nodes := []model.Proxy{
		baseProxy(model.ProxySS, "香港:01 #HK", "hk.example.com", 8388),
		baseProxy(model.ProxySS, "US 硅谷 [01]", "us.example.com", 8388),
		baseProxy(model.ProxySS, "Node-Plain", "plain.example.com", 8388),
	}
	for i := range nodes {
		nodes[i].SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
	}

	templates := []string{
		emit.TemplateBalanced,
		emit.TemplateRegion,
		emit.TemplateWhitelist,
		emit.TemplateMinimal,
	}

	for _, tmpl := range templates {
		t.Run("mihomo_"+tmpl, func(t *testing.T) {
			out, rep, err := emit.ExportMihomoWithTemplate(nodes, tmpl)
			if err != nil {
				t.Fatalf("ExportMihomoWithTemplate(%s) err: %v", tmpl, err)
			}
			if rep.ExportedNodes != len(nodes) {
				t.Fatalf("exported = %d, want %d", rep.ExportedNodes, len(nodes))
			}
			if strings.Contains(out, "{{") || strings.Contains(out, "}}") {
				t.Fatalf("unreplaced placeholder in mihomo %s:\n%s", tmpl, out)
			}
			var doc struct {
				Proxies       []map[string]any `yaml:"proxies"`
				ProxyGroups   []map[string]any `yaml:"proxy-groups"`
				RuleProviders map[string]any   `yaml:"rule-providers"`
				Rules         []string         `yaml:"rules"`
			}
			if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("invalid YAML for mihomo %s: %v\n%s", tmpl, err, out)
			}
			if len(doc.Proxies) != len(nodes) {
				t.Fatalf("proxies count = %d, want %d", len(doc.Proxies), len(nodes))
			}
			if tmpl == emit.TemplateRegion {
				names := map[string]bool{}
				for _, g := range doc.ProxyGroups {
					if n, ok := g["name"].(string); ok {
						names[n] = true
					}
				}
				if !names["HK"] || !names["US"] {
					t.Errorf("region template missing HK/US groups: %v", names)
				}
				if names["JP"] || names["SG"] || names["TW"] {
					t.Errorf("region template should prune empty JP/SG/TW groups: %v", names)
				}
			}
			if tmpl == emit.TemplateMinimal && len(doc.RuleProviders) != 0 {
				t.Errorf("minimal template should have zero rule-providers, got %d", len(doc.RuleProviders))
			}
		})

		t.Run("surge_"+tmpl, func(t *testing.T) {
			out, rep := emit.ExportSurgeWithTemplate(nodes, model.SurgeVer6, "#!MANAGED-CONFIG http://example.com/sub interval=3600 strict=true", tmpl)
			if rep.ExportedNodes != len(nodes) {
				t.Fatalf("exported = %d, want %d", rep.ExportedNodes, len(nodes))
			}
			if strings.Contains(out, "{{") || strings.Contains(out, "}}") {
				t.Fatalf("unreplaced placeholder in surge %s:\n%s", tmpl, out)
			}
			if strings.Contains(out, ", ,") {
				t.Fatalf("dangling empty comma in surge %s:\n%s", tmpl, out)
			}
			if !strings.HasPrefix(out, "#!MANAGED-CONFIG http://example.com/sub") {
				t.Fatalf("missing managed header in surge %s:\n%s", tmpl, out)
			}
			if tmpl == emit.TemplateRegion {
				if !strings.Contains(out, "\nHK = url-test,") || !strings.Contains(out, "\nUS = url-test,") {
					t.Errorf("surge region template missing HK/US groups:\n%s", out)
				}
				if strings.Contains(out, "\nJP = url-test,") || strings.Contains(out, "\nSG = url-test,") {
					t.Errorf("surge region template should prune empty JP/SG groups:\n%s", out)
				}
			}
		})
	}

	t.Run("empty_regions_and_hk_only_ai_fallback", func(t *testing.T) {
		hkOnly := []model.Proxy{nodes[0]}
		mOut, _, err := emit.ExportMihomoWithTemplate(hkOnly, emit.TemplateBalanced)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			ProxyGroups []map[string]any `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(mOut), &doc); err != nil {
			t.Fatalf("invalid yaml: %v\n%s", err, mOut)
		}
		for _, g := range doc.ProxyGroups {
			if g["name"] == "AI" {
				ps := asStringSlice(t, g["proxies"])
				if len(ps) != 2 || ps[0] != "Proxy" || ps[1] != "Auto" {
					t.Errorf("HK-only AI group = %v, want [Proxy Auto]", ps)
				}
			}
		}

		noRegion := []model.Proxy{nodes[2]}
		sOut, _ := emit.ExportSurgeWithTemplate(noRegion, model.SurgeVer6, "", emit.TemplateRegion)
		if strings.Contains(sOut, ", ,") || strings.Contains(sOut, "{{") {
			t.Fatalf("no-region surge output malformed:\n%s", sOut)
		}
		if !strings.Contains(sOut, "AI = select, Proxy, Auto\n") {
			t.Errorf("no-region surge AI fallback unexpected:\n%s", sOut)
		}
	})

	t.Run("zero_nodes_safe_rendering", func(t *testing.T) {
		mOut, _, err := emit.ExportMihomoWithTemplate(nil, emit.TemplateBalanced)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(mOut), &doc); err != nil {
			t.Fatalf("zero-node mihomo YAML invalid: %v\n%s", err, mOut)
		}
		sOut, _ := emit.ExportSurgeWithTemplate(nil, model.SurgeVer6, "", emit.TemplateMinimal)
		if strings.Contains(sOut, "{{") || strings.Contains(sOut, ", ,") {
			t.Fatalf("zero-node surge invalid:\n%s", sOut)
		}
	})

	t.Run("normalize_template", func(t *testing.T) {
		for _, tc := range []struct {
			in   string
			want string
			ok   bool
		}{
			{"", emit.TemplateBalanced, true},
			{"default", emit.TemplateBalanced, true},
			{"BALANCED", emit.TemplateBalanced, true},
			{"region", emit.TemplateRegion, true},
			{"whitelist", emit.TemplateWhitelist, true},
			{"minimal", emit.TemplateMinimal, true},
			{"unknown", "", false},
		} {
			got, ok := emit.NormalizeTemplate(tc.in)
			if got != tc.want || ok != tc.ok {
				t.Errorf("NormalizeTemplate(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
			}
		}
	})
}
