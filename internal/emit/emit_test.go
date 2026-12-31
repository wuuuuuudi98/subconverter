package emit_test

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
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
	if cfg.MixedPort != 7890 || len(cfg.Rules) == 0 || cfg.Rules[len(cfg.Rules)-1] != "MATCH,Proxy" {
		t.Errorf("unexpected mihomo skeleton: mixed-port=%d rules=%v", cfg.MixedPort, cfg.Rules)
	}
	if len(cfg.ProxyGroups) != 2 || cfg.ProxyGroups[0]["name"] != "Proxy" || cfg.ProxyGroups[1]["name"] != "Auto" {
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
