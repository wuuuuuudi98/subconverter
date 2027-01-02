package emit

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"subconverter/internal/model"
	"subconverter/internal/parser"
)

func sbTestBool(v bool) *bool { return &v }

func sbTestSSNode(name string) model.Proxy {
	return model.Proxy{Type: model.ProxySS, Name: name, Server: "203.0.113.90", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "fake-merge-pw"}}
}

func TestSingBoxOutboundParserRoundTrip(t *testing.T) {
	nodes := []model.Proxy{
		{Type: model.ProxySS, Name: "ss-plain", Server: "203.0.113.1", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "pw1"}},
		{Type: model.ProxySS, Name: "ss-obfs", Server: "203.0.113.2", Port: 8389, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw2", Plugin: "obfs", PluginOpts: map[string]string{"mode": "http", "host": "cdn.example.test"}, UDPOverTCP: true}},
		{Type: model.ProxySS, Name: "ss-v2p", Server: "203.0.113.3", Port: 8390, SS: &model.SSConfig{Cipher: "chacha20-ietf-poly1305", Password: "pw3", Plugin: "v2ray-plugin", PluginOpts: map[string]string{"mode": "websocket", "path": "/ray"}}},
		{Type: model.ProxyVMess, Name: "vmess-ws", Server: "203.0.113.4", Port: 443, VMess: &model.VMessConfig{UUID: "aaaaaaaa-1111-2222-3333-444444444444", Cipher: "chacha20-ietf-poly1305", AlterID: 2},
			TLS:       model.TLSConfig{Enabled: true, SNI: "vm.example.test", ALPN: []string{"h2", "http/1.1"}, ClientFingerprint: "chrome", SkipCertVerify: sbTestBool(true)},
			Transport: model.TransportConfig{Network: "ws", Path: "/vm", Host: "vm.example.test", Headers: map[string]string{"X-Mode": "a"}}},
		{Type: model.ProxyVLESS, Name: "vless-reality", Server: "203.0.113.5", Port: 443, VLESS: &model.VLESSConfig{UUID: "bbbbbbbb-1111-2222-3333-444444444444", Flow: "xtls-rprx-vision"},
			TLS:       model.TLSConfig{Enabled: true, SNI: "r.example.test", Reality: &model.RealityConfig{PublicKey: "pubkey-example-32bytes-base64-value", ShortID: "abcd1234"}},
			Transport: model.TransportConfig{Network: "grpc", ServiceName: "grpc-svc"}},
		{Type: model.ProxyVLESS, Name: "vless-httpupgrade", Server: "203.0.113.6", Port: 80, VLESS: &model.VLESSConfig{UUID: "cccccccc-1111-2222-3333-444444444444"},
			Transport: model.TransportConfig{Network: "httpupgrade", Path: "/up", Host: "up.example.test"}},
		{Type: model.ProxyTrojan, Name: "trojan-http", Server: "203.0.113.7", Port: 443, Trojan: &model.TrojanConfig{Password: "tr-pw"},
			TLS: model.TLSConfig{Enabled: true, SNI: "tr.example.test"}, Transport: model.TransportConfig{Network: "http", Path: "/http", Host: "tr.example.test"}},
		{Type: model.ProxyHysteria2, Name: "hy2", Server: "203.0.113.8", Port: 443, Hysteria2: &model.Hysteria2Config{Password: "hy-pw", Ports: "8000:8000,9000:9005", HopInterval: "30s", Up: "20", Down: "100", Obfs: "salamander", ObfsPassword: "ob-pw"},
			TLS: model.TLSConfig{Enabled: true, SNI: "hy.example.test"}},
		{Type: model.ProxyTUIC, Name: "tuic", Server: "203.0.113.9", Port: 443, TUIC: &model.TUICConfig{Version: 5, UUID: "dddddddd-1111-2222-3333-444444444444", Password: "tu-pw", CongestionController: "bbr", UDPRelayMode: "quic", ReduceRTT: sbTestBool(true), HeartbeatInterval: 15},
			TLS: model.TLSConfig{Enabled: true, SNI: "tu.example.test"}},
		{Type: model.ProxyAnyTLS, Name: "anytls", Server: "203.0.113.10", Port: 443, AnyTLS: &model.AnyTLSConfig{Password: "at-pw", IdleSessionCheckInterval: 20, IdleSessionTimeout: 60, MinIdleSession: 3},
			TLS: model.TLSConfig{Enabled: true, SNI: "at.example.test"}},
		{Type: model.ProxySSH, Name: "ssh", Server: "203.0.113.11", Port: 22, SSH: &model.SSHConfig{Username: "u", PrivateKey: "fake-private-key-line", PrivateKeyPassphrase: "kp", HostKeys: []string{"host-key-a"}}},
		{Type: model.ProxySOCKS5, Name: "socks", Server: "203.0.113.12", Port: 1080, SOCKS5: &model.SOCKS5Config{Username: "su", Password: "sp"}},
		{Type: model.ProxyHTTP, Name: "https", Server: "203.0.113.13", Port: 8443, HTTP: &model.HTTPConfig{Username: "hu", Password: "hp", Headers: map[string]string{"X-H": "v"}}, TLS: model.TLSConfig{Enabled: true, SNI: "h.example.test"}},
		{Type: model.ProxyHTTP, Name: "http-chained", Server: "203.0.113.14", Port: 8080, HTTP: &model.HTTPConfig{}, UnderlyingProxy: "ss-plain"},
	}
	first, rep, err := ExportSingBoxList(nodes)
	if err != nil || rep.ExportedNodes != len(nodes) {
		t.Fatalf("ExportSingBoxList rep=%+v err=%v", rep, err)
	}
	pr := parser.ParseSubscription(first)
	if len(pr.Nodes) != len(nodes) || pr.BadLines != 0 {
		t.Fatalf("parsed %d nodes bad=%d, want %d/0", len(pr.Nodes), pr.BadLines, len(nodes))
	}
	second, rep2, err := ExportSingBoxList(pr.Nodes)
	if err != nil || rep2.ExportedNodes != len(nodes) {
		t.Fatalf("re-export rep=%+v err=%v", rep2, err)
	}
	var a, b map[string]any
	if json.Unmarshal([]byte(first), &a) != nil || json.Unmarshal([]byte(second), &b) != nil {
		t.Fatal("unmarshal exports failed")
	}
	if !reflect.DeepEqual(a["outbounds"], b["outbounds"]) {
		t.Errorf("roundtrip outbounds mismatch:\nfirst: %s\nsecond: %s", first, second)
	}
}

const sbHappyImportFixture = `// sing-box 完整配置示例 "https://not-a-comment.example"
{
  /* 块注释包含引号 " 与换行 */
  "$schema": "https://sing-box.sagernet.org/schema.json",
  "log": {"level": "info", "timestamp": true},
  "dns": {
    "servers": [
      {"tag": "local", "type": "udp", "server": "223.5.5.5"},
      {"tag": "remote", "type": "https", "server": "1.1.1.1"}
    ],
    "rules": [{"domain_suffix": ["cn"], "server": "local"}],
    "final": "remote"
  },
  "ntp": {"enabled": true, "server": "time.example.test", "server_port": 123, "interval": "30m"},
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080}],
  "endpoints": [
    {"type": "wireguard", "tag": "wg1", "address": ["10.0.0.2/32"], "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
     "peers": [{"address": "203.0.113.50", "port": 51820, "public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "allowed_ips": ["0.0.0.0/0"]}]}
  ],
  "outbounds": [
    {"type": "selector", "tag": "Proxy", "outbounds": ["Auto", "hk-1", "hk-2", "us-1", "wg1", "direct"], "default": "Auto", "interrupt_exist_connections": true},
    {"type": "urltest", "tag": "Auto", "outbounds": ["hk-1", "hk-2"], "url": "http://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50, "idle_timeout": "30m", "interrupt_exist_connections": false},
    {"type": "direct", "tag": "direct"},
    {"type": "block", "tag": "block"},
    {"type": "shadowsocks", "tag": "hk-1", "server": "203.0.113.11", "server_port": 8388, "method": "aes-128-gcm", "password": "fake-pw-hk1"},
    {"type": "vmess", "tag": "hk-2", "server": "203.0.113.12", "server_port": 443, "uuid": "11111111-1111-1111-1111-111111111111", "alter_id": 0, "security": "auto", "tls": {"enabled": true, "server_name": "hk2.example.test"}, "transport": {"type": "ws", "path": "/ws", "headers": {"Host": ["hk2.example.test"]}}},
    {"type": "trojan", "tag": "us-1", "server": "203.0.113.13", "server_port": 443, "password": "fake-pw-us1", "tls": {"enabled": true, "server_name": "us1.example.test"}}
  ],
  "route": {
    "rules": [
      {"action": "sniff"},
      {"protocol": "dns", "action": "hijack-dns"},
      {"domain_suffix": "ads.example.test", "action": "reject"},
      {"domain_suffix": ["a.com", "b.com"], "action": "route", "outbound": "direct"},
      {"domain": "multi.example.test", "ip_cidr": "1.0.0.0/8", "action": "route", "outbound": "Proxy"},
      {"domain": "invert.example.test", "invert": true, "action": "route", "outbound": "block"},
      {"type": "logical", "mode": "and", "rules": [{"domain_suffix": "logic.example.test"}, {"network": "tcp"}], "action": "route", "outbound": "Auto"},
      {"domain_suffix": "resolve.example.test", "action": "resolve", "server": "remote"},
      {"rule_set": "geosite-cn", "action": "route", "outbound": "direct"},
      {"rule_set": "ads", "action": "route-options", "override_address": "127.0.0.1"},
      {"domain_keyword": "kw", "action": "route", "outbound": "Proxy", "network_strategy": "hybrid"}
    ],
    "rule_set": [
      {"tag": "geosite-cn", "type": "remote", "format": "binary", "url": "https://rules.example.test/geosite-cn.srs", "download_detour": "Proxy", "update_interval": "24h"},
      {"tag": "ads", "type": "remote", "format": "binary", "url": "https://rules.example.test/ads.srs", "download_detour": "direct"}
    ],
    "final": "Proxy",
    "auto_detect_interface": true,
    "default_domain_resolver": "local"
  },
  "experimental": {"cache_file": {"enabled": true}}
}`

func sbImportHappy(t *testing.T) (*ImportedConfig, []model.Proxy) {
	t.Helper()
	pr := parser.ParseSubscription(sbHappyImportFixture)
	if len(pr.Nodes) != 3 || pr.BadLines != 0 {
		t.Fatalf("fixture nodes=%d bad=%d", len(pr.Nodes), pr.BadLines)
	}
	names := make([]string, len(pr.Nodes))
	for i, n := range pr.Nodes {
		names[i] = n.Name
	}
	imp, err := ImportFullConfig(sbHappyImportFixture, "", names)
	if err != nil {
		t.Fatalf("ImportFullConfig: %v", err)
	}
	if imp.Target != "singbox" || imp.Modules.Target != "singbox" {
		t.Fatalf("target = %s / %s", imp.Target, imp.Modules.Target)
	}
	return imp, pr.Nodes
}

func sbImportModulesMap(out string) map[string]any {
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		panic(err)
	}
	return doc
}

func sbFindOutbound(doc map[string]any, tag string) map[string]any {
	for _, item := range doc["outbounds"].([]any) {
		if m, ok := item.(map[string]any); ok && m["tag"] == tag {
			return m
		}
	}
	return nil
}

func singBoxCoreBin(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("SINGBOX_BIN"); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	t.Skip("sing-box binary not available (set SINGBOX_BIN to enable core check)")
	return ""
}

func mihomoCoreBin(t *testing.T) string {
	t.Helper()
	if p := lookupCoreBin("MIHOMO_BIN", "mihomo"); p != "" {
		return p
	}
	t.Skip("mihomo binary not available (set MIHOMO_BIN to enable core check)")
	return ""
}

func lookupCoreBin(envVar, name string) string {
	if p := os.Getenv(envVar); p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

func runSingBoxCheck(t *testing.T, out string) int {
	t.Helper()
	code := 0
	t.Run("sing-box check", func(t *testing.T) {
		sb := singBoxCoreBin(t)
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config.json")
		if err := os.WriteFile(cfgPath, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(sb, "check", "-c", cfgPath)
		cmd.Dir = dir
		combined, err := cmd.CombinedOutput()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		t.Logf("sing-box check exit=%d output=%s", code, strings.TrimSpace(string(combined)))
		if code != 0 {
			t.Fatalf("sing-box check failed (exit %d): %s\nconfig:\n%s", code, combined, out)
		}
	})
	return code
}

func TestImportSingBoxSplitRestoreAndMerge(t *testing.T) {
	imp, origNodes := sbImportHappy(t)
	gm := groupMap(imp.Modules)
	proxyG, autoG := gm["Proxy"], gm["Auto"]
	if proxyG.Type != "select" || autoG.Type != "url-test" || autoG.Interval != 300 || autoG.Tolerance != 50 {
		t.Fatalf("groups = %+v", imp.Modules.Groups)
	}
	var proxyExtra, autoExtra map[string]any
	if json.Unmarshal([]byte(proxyG.Extra), &proxyExtra) != nil || json.Unmarshal([]byte(autoG.Extra), &autoExtra) != nil {
		t.Fatalf("invalid group extra: %q %q", proxyG.Extra, autoG.Extra)
	}
	if proxyExtra["default"] != "Auto" || proxyExtra["interrupt_exist_connections"] != true || autoExtra["idle_timeout"] != "30m" || autoExtra["interrupt_exist_connections"] != false {
		t.Fatalf("extra params lost: %v %v", proxyExtra, autoExtra)
	}
	// 成员含全部解析节点时换成 {{ALL_NODES}}，方便合入其他订阅节点；wg1 与 direct 保留。
	foundAll := false
	for _, m := range proxyG.Members {
		if m == "{{ALL_NODES}}" {
			foundAll = true
		}
	}
	if !foundAll {
		t.Fatalf("Proxy members = %v, want {{ALL_NODES}}", proxyG.Members)
	}

	rules := imp.Modules.Rules
	if len(rules) != 13 {
		t.Fatalf("rules len = %d, want 13: %+v", len(rules), rules)
	}
	wantTypes := []string{"JSON", "JSON", "DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "DOMAIN-SUFFIX", "JSON", "JSON", "JSON", "JSON", "RULE-SET", "JSON", "JSON", "MATCH"}
	wantPols := []string{"-", "-", "REJECT", "direct", "direct", "Proxy", "block", "Auto", "-", "direct", "-", "Proxy", "Proxy"}
	for i := range rules {
		if rules[i].Type != wantTypes[i] || rules[i].Policy != wantPols[i] {
			t.Fatalf("rule[%d] = %+v, want type=%s pol=%s", i, rules[i], wantTypes[i], wantPols[i])
		}
		if rules[i].Type == "JSON" {
			if _, err := CleanSingBoxRule(rules[i].Value); err != nil || strings.Contains(rules[i].Value, "\n") {
				t.Fatalf("raw rule Value not clean compact JSON: %v %q", err, rules[i].Value)
			}
		}
	}

	// 普通节点凭据不能留在“其他设置”。
	for _, secret := range []string{"fake-pw-hk1", "fake-pw-us1", "11111111-1111-1111-1111-111111111111", "203.0.113.11", "hk2.example.test"} {
		if strings.Contains(imp.Settings, secret) {
			t.Fatalf("Settings leaked node secret %q", secret)
		}
	}
	for _, want := range []string{`"inbounds"`, `"endpoints"`, `"wg1"`, `"rule_set"`, `"experimental"`, `"default_domain_resolver"`, `"direct"`, `"block"`} {
		if !strings.Contains(imp.Settings, want) {
			t.Errorf("Settings missing %s", want)
		}
	}

	mods := imp.Modules
	mods.PruneRefs = true
	merged := append(append([]model.Proxy(nil), origNodes...), sbTestSSNode("OtherSub-1"), sbTestSSNode("OtherSub-2"))
	out, rep, err := ExportSingBoxWithModules(merged, ResolveImportedTemplate("singbox", imp.Settings), mods)
	if err != nil {
		t.Fatalf("ExportSingBoxWithModules: %v", err)
	}
	doc := sbImportModulesMap(out)
	proxyOut := sbFindOutbound(doc, "Proxy")
	if proxyOut == nil || proxyOut["default"] != "Auto" || proxyOut["interrupt_exist_connections"] != true {
		t.Fatalf("selector params not preserved: %v", proxyOut)
	}
	proxyMembers, _ := proxyOut["outbounds"].([]any)
	hasMerged := 0
	for _, m := range proxyMembers {
		s, _ := m.(string)
		if strings.HasPrefix(s, "OtherSub-") {
			hasMerged++
		}
	}
	if hasMerged != 2 {
		t.Fatalf("merged nodes not in group: %v", proxyMembers)
	}
	autoOut := sbFindOutbound(doc, "Auto")
	if autoOut["idle_timeout"] != "30m" || autoOut["interval"] != "300s" || autoOut["interrupt_exist_connections"] != false {
		t.Fatalf("urltest params not preserved: %v", autoOut)
	}
	if _, ok := autoOut["default"]; ok {
		t.Errorf("urltest should not get unsupported default field: %v", autoOut)
	}

	routeObj := doc["route"].(map[string]any)
	outRules := routeObj["rules"].([]any)
	// 导入不额外插入 sniff / hijack-dns，顺序与非终结动作原位保留。
	if len(outRules) != 12 || routeObj["final"] != "Proxy" {
		t.Fatalf("out rules len=%d final=%v", len(outRules), routeObj["final"])
	}
	for i, wantAction := range map[int]string{0: "sniff", 1: "hijack-dns", 8: "resolve", 10: "route-options"} {
		m := outRules[i].(map[string]any)
		if m["action"] != wantAction {
			t.Fatalf("rule[%d] action = %v, want %s", i, m["action"], wantAction)
		}
		if _, hasOut := m["outbound"]; hasOut && wantAction != "route" {
			t.Fatalf("non-outbound action %s got outbound: %v", wantAction, m)
		}
	}
	multiOut := outRules[5].(map[string]any)
	if multiOut["domain"] != "multi.example.test" || multiOut["ip_cidr"] == nil || multiOut["outbound"] != "Proxy" {
		t.Fatalf("multi-condition rule changed semantics: %v", multiOut)
	}
	logicOut := outRules[7].(map[string]any)
	if logicOut["type"] != "logical" || logicOut["mode"] != "and" {
		t.Fatalf("logical rule not preserved: %v", logicOut)
	}
	// sniff + hijack-dns 各恰好一次，没有重复插入。
	sniffCount := 0
	for _, item := range outRules {
		m := item.(map[string]any)
		if m["action"] == "sniff" {
			sniffCount++
		}
	}
	if sniffCount != 1 {
		t.Fatalf("sniff count = %d, want 1", sniffCount)
	}
	epArr, _ := doc["endpoints"].([]any)
	if len(epArr) != 1 {
		t.Fatalf("settings endpoint lost: %v", doc["endpoints"])
	}
	if rep.DegradedParams != 0 {
		t.Errorf("unexpected degrades on clean roundtrip: %+v", rep.DegradedByReason)
	}
	runSingBoxCheck(t, out)

	// 改名后原始 JSON 规则的 outbound 跟随 Policy；下载 detour 悬空时清理，输出仍通过 check。
	renamed := mods
	renamed.Groups = append([]ModuleGroup(nil), mods.Groups...)
	for i := range renamed.Groups {
		if renamed.Groups[i].Name == "Proxy" {
			renamed.Groups[i].Name = "ProxyRenamed"
		}
	}
	renamed.Rules = append([]ModuleRule(nil), mods.Rules...)
	for i := range renamed.Rules {
		if renamed.Rules[i].Policy == "Proxy" {
			renamed.Rules[i].Policy = "ProxyRenamed"
		}
	}
	// 改一条无出站规则 Value 中的多余 outbound 不应在 Policy="-" 时写入。
	out2, _, err := ExportSingBoxWithModules(merged, ResolveImportedTemplate("singbox", imp.Settings), renamed)
	if err != nil {
		t.Fatal(err)
	}
	doc2 := sbImportModulesMap(out2)
	for i, item := range doc2["route"].(map[string]any)["rules"].([]any) {
		m := item.(map[string]any)
		switch i {
		case 5, 11:
			if m["outbound"] != "ProxyRenamed" {
				t.Fatalf("renamed rule[%d] outbound = %v", i, m["outbound"])
			}
		case 0, 1, 8, 10:
			if _, has := m["outbound"]; has {
				t.Fatalf("rule[%d] must have no outbound: %v", i, m)
			}
		}
	}
	for _, item := range doc2["route"].(map[string]any)["rule_set"].([]any) {
		m := item.(map[string]any)
		if dd, ok := m["download_detour"].(string); ok && dd == "Proxy" {
			t.Fatalf("dangling download_detour kept after group rename: %v", m)
		}
	}
	runSingBoxCheck(t, out2)
}

func TestSingBoxDanglingRefsAndCyclesCleaned(t *testing.T) {
	imp, _ := sbImportHappy(t)
	mods := TemplateModules{
		Target: "singbox", PruneRefs: true, DNS: imp.Modules.DNS,
		Groups: []ModuleGroup{
			{Name: "G1", Type: "select", Members: []string{"missing-node", "G2", "direct"}, Extra: `{"default":"missing-default","interrupt_exist_connections":true}`},
			{Name: "G2", Type: "url-test", Members: []string{"G1", "G2", "missing-2"}, Extra: `{"idle_timeout":"20m"}`},
			{Name: "G3", Type: "select", Members: []string{"only-gone"}},
		},
		Rules: []ModuleRule{
			{Type: "DOMAIN", Value: "keep.example", Policy: "missing-outbound"},
			{Type: "RULE-SET", Value: "missing-rule-set", Policy: "direct"},
			{Type: "JSON", Value: `{"rule_set":["missing-a","geosite-cn"],"action":"route","outbound":"missing-raw-out"}`, Policy: "missing-raw-out"},
			{Type: "JSON", Value: `{"rule_set":"only-missing-rs","action":"route","outbound":"direct"}`, Policy: "direct"},
			{Type: "JSON", Value: `{broken-json`, Policy: "direct"},
			{Type: "JSON", Value: `{"protocol":"dns","action":"hijack-dns"}`, Policy: "-"},
			{Type: "MATCH", Policy: "missing-final"},
		},
	}
	// 让 rule_set 里的 download_detour 指向不存在的组。
	settings := strings.Replace(imp.Settings, `"download_detour": "direct"`, `"download_detour": "missing-detour"`, 1)
	out, rep, err := ExportSingBoxWithModules([]model.Proxy{sbTestSSNode("only-node")}, ResolveImportedTemplate("singbox", settings), mods)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"missing-node", "missing-default", "missing-2", "only-gone", "missing-outbound", "missing-rule-set", "only-missing-rs", "missing-raw-out", "missing-final", "missing-detour", "{broken-json"} {
		if strings.Contains(out, bad) {
			t.Errorf("dangling ref %q left in output:\n%s", bad, out)
		}
	}
	doc := sbImportModulesMap(out)
	if doc["route"].(map[string]any)["final"] != "direct" {
		t.Fatalf("final fallback = %v", doc["route"].(map[string]any)["final"])
	}
	if g1 := sbFindOutbound(doc, "G1"); g1 == nil || len(g1["outbounds"].([]any)) == 0 {
		t.Fatalf("G1 missing or empty: %v", g1)
	}
	if rep.DegradedParams == 0 {
		t.Fatal("expected degrade report for pruned references")
	}
	runSingBoxCheck(t, out)
}

func TestSingBoxLegacyWarningsWithoutMigration(t *testing.T) {
	raw := `{
  "dns": {"servers": [{"tag": "old", "address": "tls://8.8.8.8"}], "final": "old"},
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 1080, "sniff": true, "sniff_timeout": "300ms"}],
  "outbounds": [
    {"type": "selector", "tag": "Proxy", "outbounds": ["node1", "dns-out"], "default": "node1"},
    {"type": "dns", "tag": "dns-out"},
    {"type": "direct", "tag": "direct"},
    {"type": "shadowsocks", "tag": "node1", "server": "203.0.113.21", "server_port": 8388, "method": "aes-128-gcm", "password": "legacy-secret-pw"}
  ],
  "route": {
    "geoip": [{"tag": "geoip-cn", "path": "./geoip.db"}],
    "rules": [
      {"geosite": "cn", "action": "route", "outbound": "direct"},
      {"source_geoip": "us", "action": "reject"}
    ],
    "final": "Proxy"
  }
}`
	pr := parser.ParseSubscription(raw)
	names := []string{pr.Nodes[0].Name}
	imp, err := ImportFullConfig(raw, "", names)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(imp.Warnings, "\n")
	for _, want := range []string{"旧版 DNS address", "type=dns", "sniff", "geoip", "未做自动迁移", "拒绝启动"} {
		if !strings.Contains(joined, want) {
			t.Errorf("Warnings missing %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "legacy-secret-pw") || strings.Contains(joined, "203.0.113.21") {
		t.Fatalf("Warnings leaked credentials: %s", joined)
	}
	var dnsObj map[string]any
	if json.Unmarshal([]byte(imp.Modules.DNS), &dnsObj) != nil {
		t.Fatalf("DNS not JSON: %s", imp.Modules.DNS)
	}
	srv0 := dnsObj["servers"].([]any)[0].(map[string]any)
	if _, ok := srv0["address"]; !ok {
		t.Fatalf("legacy DNS address migrated unexpectedly: %v", srv0)
	}
	if !strings.Contains(imp.Settings, `"sniff": true`) || !strings.Contains(imp.Settings, `"dns-out"`) || !strings.Contains(imp.Settings, `"geoip"`) {
		t.Fatalf("legacy fields not preserved in Settings: %s", imp.Settings)
	}
	// 原始 geoip/geosite 规则保留在 JSON 规则中，不被改写或丢弃。
	legacyRawFound := false
	for _, r := range imp.Modules.Rules {
		if r.Type == "JSON" && strings.Contains(r.Value, `"geosite":"cn"`) {
			legacyRawFound = true
		}
	}
	if !legacyRawFound {
		t.Fatalf("legacy geosite rule missing from JSON rules: %+v", imp.Modules.Rules)
	}
}

func TestSingBoxCleanHelpersAndSettings(t *testing.T) {
	cleaned, err := CleanImportedSettings("singbox", `// 注释`+"\n"+`{"log":{"level":"warn"},"outbounds":[{"type":"block","tag":"blk"}],"route":{"auto_detect_interface":true}}`)
	if err != nil || !strings.HasPrefix(strings.TrimSpace(cleaned), "{") || !strings.Contains(cleaned, "\n") {
		t.Fatalf("clean settings failed: %q %v", cleaned, err)
	}
	for _, bad := range []string{
		`[1,2]`, `{"dns":{}}`, `{"outbounds":[{"type":"selector","tag":"G"}]}`, `{"outbounds":[{"type":"shadowsocks","tag":"n"}]}`,
		`{"route":{"rules":[]}}`, `{"route":{"final":"direct"}}`, `{"log":`, `{"log":{"x":"{{OUTBOUNDS}}"}}`,
	} {
		if _, err := CleanImportedSettings("singbox", bad); err == nil {
			t.Errorf("CleanImportedSettings accepted %s", bad)
		}
	}

	ex, err := CleanGroupExtra("singbox", `{"default":"n1","idle_timeout":"20m","interrupt_exist_connections":false}`)
	if err != nil || !strings.HasPrefix(ex, `{"default":"n1"`) {
		t.Fatalf("clean group extra: %q %v", ex, err)
	}
	for _, bad := range []string{`[]`, `{"outbounds":["a"]}`, `{"type":"select"}`, `{"interval":300}`, `{"url":"https://x"}`, `{"tolerance":50}`, `{"tag":"x"}`, `{"unknown":1}`, `{"default":123}`, `{"idle_timeout":"a"}`, `{"interrupt_exist_connections":"yes"}`, strings.Repeat("x", singBoxGroupExtraMaxBytes+10)} {
		if _, err := cleanSingBoxGroupExtra(bad); err == nil {
			t.Errorf("cleanSingBoxGroupExtra accepted %s", bad[:min(len(bad), 60)])
		}
	}

	ruleVal, err := CleanSingBoxRule("// c\n{\n \"domain\": \"a.com\", \"action\": \"route\", \"outbound\": \"Proxy\" }")
	if err != nil || ruleVal != `{"action":"route","domain":"a.com","outbound":"Proxy"}` {
		t.Fatalf("CleanSingBoxRule = %q %v", ruleVal, err)
	}
	for _, bad := range []string{`[]`, `{"a":1`, `{"action":123}`, strings.Repeat("a", singBoxRawRuleMaxBytes+10)} {
		if _, err := CleanSingBoxRule(bad); err == nil {
			t.Errorf("CleanSingBoxRule accepted %s", bad[:min(len(bad), 50)])
		}
	}
}

func TestSingBoxImportMaliciousInputsNoPanicNoLeak(t *testing.T) {
	secrets := []string{"Passw0rd!SuperSecret", "99999999-8888-7777-6666-555555555555", "PRIVATE-KEY-DATA-xyz", "sub.example.test/secret-sub-token"}
	secretJSON := `"password":"Passw0rd!SuperSecret","uuid":"99999999-8888-7777-6666-555555555555","private_key":"PRIVATE-KEY-DATA-xyz","url":"https://sub.example.test/secret-sub-token.srs"`
	cases := []string{
		`{"outbounds":[{"type":"shadowsocks","tag":"n",` + secretJSON + `,"server":"1.1.1.1"}`,
		`/* unclosed ` + secretJSON,
		`{"outbounds":[],"route":{}} trailing ` + secretJSON,
		`{"outbounds":` + strings.Repeat("[", 300) + `1` + strings.Repeat("]", 300) + `,"route":{},"secret":"` + secretJSON + `"}`,
		`{"outbounds":[` + strings.Repeat(`{"type":"bad",`+secretJSON+`},`, 2000) + `],"route":{}}`,
	}
	for i, raw := range cases {
		t.Run(strings.TrimSpace(string(rune('a'+i))), func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic on hostile input: %v", r)
				}
			}()
			pr := parser.ParseSubscription(raw)
			_ = pr
			imp, err := ImportFullConfig(raw, "", nil)
			if imp != nil {
				for _, s := range secrets {
					if strings.Contains(strings.Join(imp.Warnings, "\n"), s) {
						t.Fatalf("warning leaked secret fragment %q", s)
					}
				}
			}
			if err != nil {
				for _, s := range secrets {
					if strings.Contains(err.Error(), s) {
						t.Fatalf("error leaked secret fragment %q: %v", s, err)
					}
				}
			}
		})
	}
	// 合法但含远程规则集 URL 的配置，Warnings 也不能带出 URL。
	raw := strings.Replace(sbHappyImportFixture, `"https://rules.example.test/geosite-cn.srs"`, `"https://sub.example.test/secret-sub-token.srs"`, 1)
	imp, err := ImportFullConfig(raw, "", []string{"hk-1", "hk-2", "us-1"})
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(imp.Warnings, "\n")
	for _, s := range append([]string{"secret-sub-token"}, secrets...) {
		if strings.Contains(w, s) {
			t.Fatalf("warning leaked %q: %s", s, w)
		}
	}
}

func TestSingBoxBuiltInModulesUnchanged(t *testing.T) {
	mods, err := ExtractTemplateModules("singbox", "minimal")
	if err != nil {
		t.Fatal(err)
	}
	if mods.PruneRefs {
		t.Fatal("built-in modules must not set PruneRefs")
	}
	rt, ok := ResolveTemplateFor("singbox", "minimal")
	if !ok {
		t.Fatal("minimal sing-box template not found")
	}
	nodes := []model.Proxy{sbTestSSNode("n1")}
	out, _, err := ExportSingBoxWithModules(nodes, rt, mods)
	if err != nil {
		t.Fatal(err)
	}
	// 内置路径仍然带默认 sniff / hijack-dns，且不启用导入清理。
	doc := sbImportModulesMap(out)
	rules := doc["route"].(map[string]any)["rules"].([]any)
	if len(rules) < 4 {
		t.Fatalf("built-in rules unexpectedly rewritten: %s", out)
	}
	m0, _ := rules[0].(map[string]any)
	m1, _ := rules[1].(map[string]any)
	if m0["action"] != "sniff" || m1["action"] != "hijack-dns" {
		t.Errorf("built-in default sniff/hijack-dns changed: %v %v", m0, m1)
	}
}
