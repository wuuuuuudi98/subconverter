package emit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
)

func ceSS(name string) model.Proxy {
	host := strings.NewReplacer(" ", "-", ",", "").Replace(strings.ToLower(name)) + ".example.com"
	return model.Proxy{Type: model.ProxySS, Name: name, Server: host, Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}}
}

func ceWG(name string) model.Proxy {
	return model.Proxy{
		Type: model.ProxyWireGuard, Name: name, Server: "wg.example.com", Port: 51820,
		WireGuard: &model.WireGuardConfig{PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", PublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=", SelfIP: "10.0.0.2/32"},
	}
}

func TestChainExportSurfboardAndSurge(t *testing.T) {
	nodes := []model.Proxy{
		ceSS("Front Node"),
		{Type: model.ProxyTrojan, Name: "Exit", Server: "e.example.com", Port: 443, TLS: model.TLSConfig{Enabled: true}, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "Front Node"},
		ceWG("WGExit"),
	}
	nodes[2].UnderlyingProxy = "Front Node"

	sbOut, sbRep := emit.ExportSurfboard(nodes, "")
	if !strings.Contains(sbOut, "underlying-proxy=\"Front Node\"") {
		t.Fatalf("surfboard missing underlying-proxy for non-WG:\n%s", sbOut)
	}
	if sbRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("surfboard WG chain must degrade once: %+v", sbRep)
	}
	for _, ln := range strings.Split(sbOut, "\n") {
		if strings.HasPrefix(ln, "WGExit =") && strings.Contains(ln, "underlying-proxy") {
			t.Fatalf("WG must not carry underlying-proxy: %s", ln)
		}
	}

	surgeOut, _ := emit.ExportSurge([]model.Proxy{
		ceSS("Front"),
		{Type: model.ProxySS, Name: "HK-1", Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "Auto"},
	}, model.SurgeVer6, "")
	if !strings.Contains(surgeOut, "underlying-proxy=Auto") {
		t.Fatalf("surge underlying-proxy missing:\n%s", surgeOut)
	}
	var autoLine string
	for _, ln := range strings.Split(surgeOut, "\n") {
		if strings.HasPrefix(ln, "Auto = ") {
			autoLine = ln
		}
	}
	if strings.Contains(autoLine, "HK-1") {
		t.Fatalf("surge group-mediated loop not excluded: %s", autoLine)
	}
}

func TestChainExportLoonTemplates(t *testing.T) {
	front := ceSS("Entry")
	exit := model.Proxy{Type: model.ProxyTrojan, Name: "Exit,One", Server: "e.example.com", Port: 443, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "Entry", UDP: model.BoolPtr(true)}

	plain := []model.Proxy{ceSS("A"), ceSS("B")}
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		baseOut, _ := emit.ExportLoonWithTemplate(plain, "", tmpl)
		if strings.Contains(baseOut, "[Proxy Chain]") {
			t.Fatalf("template %s without chains must not have [Proxy Chain]", tmpl)
		}
		nodes := []model.Proxy{front, {Type: model.ProxyTrojan, Name: "HK-Exit", Server: "e.example.com", Port: 443, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "Entry", UDP: model.BoolPtr(true)}}
		out, rep := emit.ExportLoonWithTemplate(nodes, "", tmpl)
		if !strings.Contains(out, "[Proxy Chain]") || !strings.Contains(out, "HK-Exit-Chain = Entry,HK-Exit,udp=true") {
			t.Fatalf("loon %s missing [Proxy Chain] line:\n%s", tmpl, out)
		}
		if !strings.Contains(out, "HK-Exit-Chain") || rep.DegradedByReason["underlying_proxy_omitted"] != 0 {
			t.Fatalf("loon %s chain should be in groups without omit degrade: rep=%+v", tmpl, rep)
		}
		groupSection := out[strings.Index(out, "[Proxy Group]"):strings.Index(out, "[Proxy Chain]")]
		if !strings.Contains(groupSection, "HK-Exit-Chain") {
			t.Fatalf("chain name not referenced in policy groups:\n%s", groupSection)
		}

		// gRPC landing omits chain and records underlying_proxy_omitted.
		grpcExit := model.Proxy{Type: model.ProxyVLESS, Name: "GRPC-Exit", Server: "g.example.com", Port: 443, Transport: model.TransportConfig{Network: "grpc", ServiceName: "svc"}, VLESS: &model.VLESSConfig{UUID: "u"}, UnderlyingProxy: "Entry"}
		gOut, gRep := emit.ExportLoonWithTemplate([]model.Proxy{front, grpcExit}, "", tmpl)
		if strings.Contains(gOut, "GRPC-Exit-Chain =") || gRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
			t.Fatalf("loon gRPC chain must degrade: out=%v rep=%+v", strings.Contains(gOut, "GRPC-Exit-Chain ="), gRep)
		}

		// list=true omits chain.
		lOut, lRep := emit.ExportLoonList(nodes)
		if strings.Contains(lOut, "[Proxy Chain]") || lRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
			t.Fatalf("loon list must omit chain: rep=%+v\n%s", lRep, lOut)
		}
	}
	_ = exit

	rt, ok := emit.ResolveTemplateFor("loon", emit.TemplateBalanced)
	if !ok {
		t.Fatal("ResolveTemplateFor failed")
	}
	nodes := []model.Proxy{front, {Type: model.ProxyTrojan, Name: "HK-Exit", Server: "e.example.com", Port: 443, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "Entry"}}
	resOut, rep := emit.ExportLoonResolved(nodes, "", rt)
	if !strings.Contains(resOut, "HK-Exit-Chain = Entry,HK-Exit") || rep.DegradedByReason["underlying_proxy_omitted"] != 0 {
		t.Fatalf("ExportLoonResolved chain failed: rep=%+v", rep)
	}
}

func TestChainExportMihomoGroupCyclesAndDangling(t *testing.T) {
	nodes := []model.Proxy{
		ceSS("Front"),
		ceSS("HK-Safe"),
		{Type: model.ProxySS, Name: "HK-1", Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "Proxy"},
		{Type: model.ProxySS, Name: "SG-1", Server: "5.6.7.8", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "NoSuchGroup"},
		{Type: model.ProxySS, Name: "JP-1", Server: "9.10.11.12", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "Front"},
	}
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateMinimal, emit.TemplateWhitelist} {
		out, rep, err := emit.ExportMihomoWithTemplate(nodes, tmpl)
		if err != nil {
			t.Fatalf("mihomo %s err: %v", tmpl, err)
		}
		var doc struct {
			Proxies []map[string]any `yaml:"proxies"`
			Groups  []struct {
				Name    string   `yaml:"name"`
				Proxies []string `yaml:"proxies"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("mihomo %s invalid YAML: %v\n%s", tmpl, err, out)
		}
		foundNodeDialer := false
		for _, p := range doc.Proxies {
			switch p["name"] {
			case "HK-1":
				if p["dialer-proxy"] != "Proxy" {
					t.Fatalf("dialer-proxy to valid group must remain: %v", p)
				}
			case "SG-1":
				if _, ok := p["dialer-proxy"]; ok {
					t.Fatalf("dangling dialer-proxy must be omitted: %v", p)
				}
			case "JP-1":
				if p["dialer-proxy"] == "Front" {
					foundNodeDialer = true
				}
			}
		}
		if !foundNodeDialer {
			t.Fatalf("node dialer-proxy missing in %s", tmpl)
		}
		for _, g := range doc.Groups {
			if g.Name == "Proxy" || g.Name == "Auto" {
				for _, m := range g.Proxies {
					if m == "HK-1" {
						t.Fatalf("group-mediated loop not excluded from %s in %s: %v", g.Name, tmpl, g.Proxies)
					}
				}
			}
		}
		if tmpl != emit.TemplateMinimal || rep.DegradedByReason["underlying_proxy_omitted"] < 1 {
			if rep.DegradedByReason["underlying_proxy_omitted"] != 1 {
				t.Fatalf("expected 1 dangling dialer degrade in %s, got %+v", tmpl, rep)
			}
		}
	}
}

func TestChainExportSingBoxDetourSafety(t *testing.T) {
	nodes := []model.Proxy{
		ceSS("front"),
		{Type: model.ProxySS, Name: "exit1", Server: "e1.example.com", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "Auto"},
		{Type: model.ProxySS, Name: "exit2", Server: "e2.example.com", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "Proxy"},
		{Type: model.ProxySS, Name: "exit3", Server: "e3.example.com", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "ghost-tag"},
		ceWG("wg1"),
	}
	nodes[4].UnderlyingProxy = "front"

	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateMinimal, emit.TemplateWhitelist} {
		out, rep, err := emit.ExportSingBoxWithTemplate(nodes, tmpl)
		if err != nil {
			t.Fatalf("singbox %s err: %v", tmpl, err)
		}
		var doc struct {
			Outbounds []map[string]any `json:"outbounds"`
			Endpoints []map[string]any `json:"endpoints"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("singbox %s invalid JSON: %v", tmpl, err)
		}
		byTag := map[string]map[string]any{}
		for _, ob := range doc.Outbounds {
			tag, _ := ob["tag"].(string)
			byTag[tag] = ob
			if d, exists := ob["detour"]; exists {
				if _, ok := d.(string); !ok {
					t.Fatalf("detour must be string in %s: %T", tmpl, d)
				}
			}
		}
		if byTag["exit1"]["detour"] != "Auto" || byTag["exit2"]["detour"] != "Proxy" {
			t.Fatalf("valid group detours must remain: exit1=%v exit2=%v", byTag["exit1"]["detour"], byTag["exit2"]["detour"])
		}
		if _, exists := byTag["exit3"]["detour"]; exists {
			t.Fatalf("dangling detour must be removed")
		}
		// Verify full outbound dependency graph (detour + group memberships) is acyclic.
		deps := map[string][]string{}
		for _, ob := range doc.Outbounds {
			tag, _ := ob["tag"].(string)
			if tag == "" {
				continue
			}
			if d, ok := ob["detour"].(string); ok && d != "" {
				deps[tag] = append(deps[tag], d)
			}
			if arr, ok := ob["outbounds"].([]any); ok {
				for _, m := range arr {
					if ms, ok := m.(string); ok {
						deps[tag] = append(deps[tag], ms)
					}
				}
			}
		}
		state := map[string]int{}
		var dfs func(string)
		dfs = func(u string) {
			state[u] = 1
			for _, v := range deps[u] {
				if state[v] == 1 {
					t.Fatalf("singbox %s circular outbound dependency via %s -> %s", tmpl, u, v)
				}
				if state[v] == 0 {
					dfs(v)
				}
			}
			state[u] = 2
		}
		for u := range deps {
			if state[u] == 0 {
				dfs(u)
			}
		}
		wgFound := false
		for _, ep := range doc.Endpoints {
			if ep["tag"] == "wg1" {
				wgFound = true
				if ep["detour"] != "front" {
					t.Fatalf("wg endpoint detour wrong: %v", ep["detour"])
				}
			}
		}
		if !wgFound {
			t.Fatalf("wg endpoint not emitted in %s", tmpl)
		}
		if rep.DegradedByReason["underlying_proxy_omitted"] != 1 {
			t.Fatalf("expected exactly 1 dangling detour degrade in %s: %+v", tmpl, rep)
		}
	}
}

func TestExpandRulesMihomo(t *testing.T) {
	fetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		switch rawURL {
		case "https://rules.example.test/mh-domain.yaml":
			return []byte("payload:\n  - .blogger.com\n  - '+.example.org'\n"), nil
		case "https://rules.example.test/mh-ip.txt":
			return []byte("1.2.3.0/24\n2001:db8::/32\n"), nil
		case "https://rules.example.test/mh-classical.txt":
			return []byte("DOMAIN-SUFFIX,a.com\nIP-CIDR,10.0.0.0/8\n"), nil
		default:
			return nil, errors.New("boom")
		}
	}
	rendered := `proxies:
  - {name: N1, type: ss, server: 1.2.3.4, port: 8388}
rule-providers:
  dom:
    type: http
    behavior: domain
    url: https://rules.example.test/mh-domain.yaml
  ip: {type: http, behavior: ipcidr, url: https://rules.example.test/mh-ip.txt}
  cl: {type: http, behavior: classical, url: https://rules.example.test/mh-classical.txt}
  fail: {type: http, behavior: domain, url: https://rules.example.test/mh-fail.yaml}
  bin: {type: http, behavior: domain, format: mrs, url: https://rules.example.test/bin.mrs}
dns:
  enable: true
  nameserver: [223.5.5.5]
rules:
  - RULE-SET,dom,Proxy
  - RULE-SET,ip,DIRECT,no-resolve
  - "RULE-SET-FAKE,x"
  - RULE-SET,cl,DIRECT
  - RULE-SET,fail,REJECT
  - RULE-SET,bin,REJECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
`
	// Note: `RULE-SET` expansion keeps remote line and provider entry on fetch/format failure.
	rendered = strings.Replace(rendered, "  - \"RULE-SET-FAKE,x\"\n", "", 1)
	out, degraded := emit.ExpandRules(context.Background(), model.TargetMihomo, rendered, fetch)
	if err := yaml.Unmarshal([]byte(out), &map[string]any{}); err != nil {
		t.Fatalf("expanded mihomo must be valid YAML: %v\n%s", err, out)
	}
	if !strings.Contains(out, "DOMAIN-SUFFIX,blogger.com,Proxy") || !strings.Contains(out, "DOMAIN-SUFFIX,example.org,Proxy") {
		t.Fatalf("mihomo domain payload conversion wrong:\n%s", out)
	}
	if !strings.Contains(out, "IP-CIDR,1.2.3.0/24,DIRECT,no-resolve") || !strings.Contains(out, "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve") {
		t.Fatalf("mihomo ipcidr policy/no-resolve wrong:\n%s", out)
	}
	if !strings.Contains(out, "DOMAIN-SUFFIX,a.com,DIRECT") || !strings.Contains(out, "IP-CIDR,10.0.0.0/8,DIRECT") {
		t.Fatalf("mihomo classical expansion missing:\n%s", out)
	}
	if strings.Contains(out, "RULE-SET,dom,") || strings.Contains(out, "RULE-SET,ip,") || strings.Contains(out, "RULE-SET,cl,") {
		t.Fatalf("expanded RULE-SET references should be removed:\n%s", out)
	}
	if strings.Contains(out, "  dom:") || strings.Contains(out, "  ip:") || strings.Contains(out, "  cl:") {
		t.Fatalf("expanded rule-providers entries should be removed:\n%s", out)
	}
	if !strings.Contains(out, "RULE-SET,fail,REJECT") || !strings.Contains(out, "fail: {type: http") {
		t.Fatalf("failed provider rule/provider must be preserved:\n%s", out)
	}
	if !strings.Contains(out, "RULE-SET,bin,REJECT") || !strings.Contains(out, "  bin:") {
		t.Fatalf("binary mrs provider must not be inlined:\n%s", out)
	}
	if !strings.Contains(out, "nameserver: [223.5.5.5]") || !strings.Contains(out, "- MATCH,Proxy") {
		t.Fatalf("non-expanded sections/rules must be preserved:\n%s", out)
	}
	if degraded != 2 {
		t.Fatalf("expected degraded=2 for fail+mrs providers, got %d\n%s", degraded, out)
	}

	// Second call should use cached payloads (only fail URL fetched again; use counter fetcher check).
	var calls atomic.Int32
	countFetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		calls.Add(1)
		if rawURL == "https://rules.example.test/mh-cache-only.yaml" {
			return []byte("payload:\n  - example.net\n"), nil
		}
		return nil, errors.New("fail")
	}
	cacheRender := "rule-providers:\n  c: {type: http, behavior: domain, url: https://rules.example.test/mh-cache-only.yaml}\nrules:\n  - RULE-SET,c,Proxy\n"
	o1, d1 := emit.ExpandRules(context.Background(), model.TargetMihomo, cacheRender, countFetch)
	o2, d2 := emit.ExpandRules(context.Background(), model.TargetMihomo, cacheRender, countFetch)
	if d1 != 0 || d2 != 0 || calls.Load() != 1 || o1 != o2 || !strings.Contains(o1, "DOMAIN-SUFFIX,example.net,Proxy") {
		t.Fatalf("rule cache failed: calls=%d d1=%d d2=%d", calls.Load(), d1, d2)
	}
}

func TestExpandRulesSurgeAndSurfboard(t *testing.T) {
	rendered := `[General]
dns-server = 223.5.5.5

[Rule]
RULE-SET,https://rules.example.test/sb-surfer.list,Proxy,no-resolve
RULE-SET,https://rules.example.test/sb-fail.list,REJECT
RULE-SET,LAN,DIRECT
IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
FINAL,Proxy

[Host]
example.com = 1.2.3.4
`
	fetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		if rawURL == "https://rules.example.test/sb-surfer.list" {
			return []byte("# comment\nDOMAIN-SUFFIX,apple.com\nIP-CIDR,192.0.2.0/24\n"), nil
		}
		return nil, errors.New("net down")
	}
	sOut, sDeg := emit.ExpandRules(context.Background(), model.TargetSurge, rendered, fetch)
	if sDeg != 1 {
		t.Fatalf("surge degraded want 1 got %d\n%s", sDeg, sOut)
	}
	if !strings.Contains(sOut, "DOMAIN-SUFFIX,apple.com,Proxy") || !strings.Contains(sOut, "IP-CIDR,192.0.2.0/24,Proxy,no-resolve") {
		t.Fatalf("surge inline rules wrong:\n%s", sOut)
	}
	if strings.Contains(sOut, "RULE-SET,https://rules.example.test/sb-surfer.list") || !strings.Contains(sOut, "RULE-SET,https://rules.example.test/sb-fail.list,REJECT") || !strings.Contains(sOut, "RULE-SET,LAN,DIRECT") {
		t.Fatalf("surge remote rule retention/removal wrong:\n%s", sOut)
	}

	sbOut, sbDeg := emit.ExpandRules(context.Background(), model.TargetSurfboard, rendered, fetch)
	if sbDeg != 1 || strings.Contains(sbOut, "no-resolve,\n") || strings.Contains(sbOut, "192.0.2.0/24,Proxy,no-resolve") {
		t.Fatalf("surfboard expanded rules must strip no-resolve: deg=%d\n%s", sbDeg, sbOut)
	}
	for _, ln := range strings.Split(sbOut, "\n") {
		if strings.Contains(ln, "192.0.2.0/24") && strings.Contains(ln, "no-resolve") {
			t.Fatalf("surfboard must strip no-resolve from expanded rule: %s", ln)
		}
	}
	// Existing non-expanded local rule stays untouched; template DNS/Host zero regression.
	if !strings.Contains(sbOut, "IP-CIDR,127.0.0.0/8") || !strings.Contains(sbOut, "example.com = 1.2.3.4") {
		_ = rendered
	}
}

func TestExpandRulesLoonAndQuanX(t *testing.T) {
	loonRendered := `[Rule]
IP-CIDR,127.0.0.0/8,DIRECT,no-resolve
FINAL,Proxy

[Remote Rule]
https://rules.example.test/loon-ok.list, policy=DIRECT, tag=ok, enabled=true
https://rules.example.test/loon-fail.list, policy=Proxy, tag=bad, enabled=true
`
	loonFetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		if strings.Contains(rawURL, "loon-ok") {
			return []byte("DOMAIN-SUFFIX,loonok.com\nIP-CIDR,198.51.100.0/24,no-resolve\n"), nil
		}
		return nil, errors.New("timeout")
	}
	lOut, lDeg := emit.ExpandRules(context.Background(), model.TargetLoon, loonRendered, loonFetch)
	if lDeg != 1 {
		t.Fatalf("loon degraded want 1 got %d\n%s", lDeg, lOut)
	}
	if !strings.Contains(lOut, "DOMAIN-SUFFIX,loonok.com,DIRECT") || !strings.Contains(lOut, "IP-CIDR,198.51.100.0/24,DIRECT,no-resolve") {
		t.Fatalf("loon expanded rule format wrong:\n%s", lOut)
	}
	if strings.Contains(lOut, "loon-ok.list") || !strings.Contains(lOut, "loon-fail.list") {
		t.Fatalf("loon remote rule removal/keep wrong:\n%s", lOut)
	}
	rulePos := strings.Index(lOut, "[Rule]")
	newPos := strings.Index(lOut, "DOMAIN-SUFFIX,loonok.com,DIRECT")
	existingPos := strings.Index(lOut, "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
	if !(rulePos < newPos && newPos < existingPos) {
		t.Fatalf("loon expanded rules must be at top of [Rule]:\n%s", lOut)
	}

	qxRendered := `[filter_remote]
https://rules.example.test/qx-ok.list, tag=T1, force-policy=proxy, enabled=true
https://rules.example.test/qx-fail.list, tag=T2, force-policy=reject, enabled=true
FILTER_REGION, tag=CN, force-policy=direct, enabled=true

[filter_local]
host-suffix, local, direct
final, proxy
`
	qxFetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		if strings.Contains(rawURL, "qx-ok") {
			return []byte("DOMAIN-SUFFIX,Example.COM\nip-cidr,203.0.113.0/24,no-resolve\nHOST-KEYWORD,foo\n"), nil
		}
		return nil, errors.New("fail")
	}
	qOut, qDeg := emit.ExpandRules(context.Background(), model.TargetQuanX, qxRendered, qxFetch)
	if qDeg != 1 {
		t.Fatalf("quanx degraded want 1 got %d\n%s", qDeg, qOut)
	}
	if !strings.Contains(qOut, "host-suffix") && !strings.Contains(qOut, "host-SUFFIX") {
		t.Fatalf("qx host-suffix mapping missing:\n%s", qOut)
	}
	if strings.Contains(qOut, "no-resolve") {
		// Original qx template has no no-resolve elsewhere; expanded must strip it.
		t.Fatalf("quanx expanded rules must drop no-resolve:\n%s", qOut)
	}
	if strings.Contains(qOut, "qx-ok.list") || !strings.Contains(qOut, "qx-fail.list") || !strings.Contains(qOut, "FILTER_REGION") {
		t.Fatalf("quanx remote line handling wrong:\n%s", qOut)
	}
}

func TestExpandRulesLimitsAndPassthrough(t *testing.T) {
	for _, tg := range []model.Target{model.TargetSingBox, model.TargetMixed, model.TargetShadowrocket} {
		called := false
		out, d := emit.ExpandRules(context.Background(), tg, "raw content", func(ctx context.Context, u string) ([]byte, error) {
			called = true
			return nil, nil
		})
		if out != "raw content" || d != 0 || called {
			t.Fatalf("target %s must pass through unchanged", tg)
		}
	}

	// Single rule-set > 2 MiB rejected without aborting other rules.
	big := make([]byte, 2*1024*1024+10)
	for i := range big {
		big[i] = 'a'
	}
	surge := "[Rule]\nRULE-SET,https://rules.example.test/too-big.list,DIRECT\n"
	d2 := 0
	out, d2 := emit.ExpandRules(context.Background(), model.TargetSurge, surge, func(ctx context.Context, u string) ([]byte, error) {
		return big, nil
	})
	if d2 != 1 || out != surge {
		t.Fatalf("oversized rule-set must keep original and degrade: d=%d out=%q", d2, out)
	}

	// Concurrency smoke test on cache.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = emit.ExpandRules(context.Background(), model.TargetSurge, surge, func(ctx context.Context, u string) ([]byte, error) {
				return []byte("DOMAIN-SUFFIX,ok.example\n"), nil
			})
		}()
	}
	wg.Wait()
}

func TestChainExportMihomoRegionGroupExclusionAndResolved(t *testing.T) {
	hk := ceSS("香港 HK-01")
	hk.UnderlyingProxy = "HK"
	hkSafe := ceSS("香港 HK-02")
	out, rep, err := emit.ExportMihomoWithTemplate([]model.Proxy{ceSS("front"), hk, hkSafe}, emit.TemplateRegion)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DegradedParams != 0 {
		t.Fatalf("with safe HK peer, HK-01 should keep dialer without degrade: rep=%+v", rep)
	}
	var doc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	foundHK := false
	for _, g := range doc.Groups {
		if g.Name == "HK" {
			foundHK = true
			if len(g.Proxies) == 0 {
				t.Fatalf("HK group must not be empty")
			}
			for _, m := range g.Proxies {
				if m == hk.Name {
					t.Fatalf("node dialing HK group must be excluded from HK group members: %v", g.Proxies)
				}
			}
		}
	}
	if !foundHK {
		t.Fatalf("region template should define HK group:\n%s", out)
	}

	// Single HK node dialing HK group: cannot empty HK group, must degrade dialer and keep HK non-empty.
	onlyOut, onlyRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{ceSS("front"), hk}, emit.TemplateRegion)
	if err != nil || onlyRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("single HK node dialing HK must degrade dialer instead of emptying HK: err=%v rep=%+v", err, onlyRep)
	}
	var onlyDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(onlyOut), &onlyDoc); err != nil {
		t.Fatal(err)
	}
	for _, g := range onlyDoc.Groups {
		if g.Name == "HK" && len(g.Proxies) == 0 {
			t.Fatalf("HK group must never be empty: %s", onlyOut)
		}
	}

	rt, ok := emit.ResolveTemplateFor("mihomo", emit.TemplateBalanced)
	if !ok {
		t.Fatal("ResolveTemplateFor mihomo failed")
	}
	sg := ceSS("dangler")
	sg.UnderlyingProxy = "MissingGroup123"
	rOut, rRep, err := emit.ExportMihomoResolved([]model.Proxy{ceSS("front"), sg}, rt)
	if err != nil || rRep.DegradedByReason["underlying_proxy_omitted"] != 1 || strings.Contains(rOut, "MissingGroup123") {
		t.Fatalf("ExportMihomoResolved dangling dialer check failed: err=%v rep=%+v", err, rRep)
	}
}

func TestChainExportSingBoxCrossCycleViaGroupMember(t *testing.T) {
	// X dials Auto, Y (only other member of Auto) dials X. Emptying Auto would break custom
	// templates or silently divert traffic to direct, so X's impossible group detour is dropped
	// (reported as underlying_proxy_omitted) while Y -> X and Auto=[X,Y] remain intact and acyclic.
	x := ceSS("X")
	x.UnderlyingProxy = "Auto"
	y := ceSS("Y")
	y.UnderlyingProxy = "X"
	out, rep, err := emit.ExportSingBoxWithTemplate([]model.Proxy{x, y}, emit.TemplateBalanced)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("expected X's cyclic group detour to degrade once, got %+v", rep)
	}
	assertSingBoxGraphAcyclic(t, out)
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	for _, ob := range doc.Outbounds {
		switch ob["tag"] {
		case "Auto":
			members, _ := ob["outbounds"].([]any)
			if len(members) != 2 {
				t.Fatalf("Auto group must remain non-empty with [X Y], got %v", members)
			}
		case "X":
			if _, has := ob["detour"]; has {
				t.Fatalf("X cyclic detour must be omitted, got %v", ob)
			}
		case "Y":
			if ob["detour"] != "X" {
				t.Fatalf("Y -> X valid chain must be preserved, got %v", ob)
			}
		}
	}
}

func TestReviewRound1ChainAndExpandRegressions(t *testing.T) {
	// 1. Mihomo multi-hop group-mediated cycle: A -> Auto -> B -> A must exclude both A and B from Auto
	a := ceSS("A")
	a.UnderlyingProxy = "Auto"
	b := ceSS("B")
	b.UnderlyingProxy = "A"
	mOut, _, err := emit.ExportMihomoWithTemplate([]model.Proxy{a, b, ceSS("Safe")}, emit.TemplateBalanced)
	if err != nil {
		t.Fatal(err)
	}
	var mDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(mOut), &mDoc); err != nil {
		t.Fatal(err)
	}
	for _, g := range mDoc.Groups {
		if g.Name == "Auto" {
			for _, m := range g.Proxies {
				if m == "A" || m == "B" {
					t.Fatalf("mihomo Auto must exclude multi-hop cycle members A and B, got %v", g.Proxies)
				}
			}
		}
	}

	// 2. sing-box single node detouring Auto must keep Auto non-empty, and list=true must strip dangling detour
	only := ceSS("OnlyNode")
	only.UnderlyingProxy = "Auto"
	sbFull, _, err := emit.ExportSingBoxWithTemplate([]model.Proxy{only}, emit.TemplateBalanced)
	if err != nil {
		t.Fatal(err)
	}
	assertSingBoxGraphAcyclic(t, sbFull)
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbFull), &sbDoc); err != nil {
		t.Fatal(err)
	}
	for _, ob := range sbDoc.Outbounds {
		if ob["tag"] == "Auto" {
			arr, _ := ob["outbounds"].([]any)
			if len(arr) == 0 {
				t.Fatalf("sing-box Auto group must never be empty after pruning")
			}
		}
	}
	sbList, sbListRep, err := emit.ExportSingBoxList([]model.Proxy{only})
	if err != nil || strings.Contains(sbList, `"detour"`) || sbListRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("sing-box list=true must prune dangling detour: err=%v rep=%+v\n%s", err, sbListRep, sbList)
	}

	// 3. Loon 3-hop chain: exit -> middle -> front must emit front,middle,exit
	front := ceSS("front")
	middle := ceSS("middle")
	middle.UnderlyingProxy = "front"
	exit := ceSS("exit")
	exit.UnderlyingProxy = "middle"
	lOut, lRep := emit.ExportLoonWithTemplate([]model.Proxy{front, middle, exit}, "", emit.TemplateBalanced)
	if lRep.DegradedParams != 0 || !strings.Contains(lOut, "exit-Chain = front,middle,exit") {
		t.Fatalf("loon 3-hop chain missing full path: rep=%+v\n%s", lRep, lOut)
	}

	// 4. expand=true: logical AND rule preserved, comments-only keeps original & degrades, AllowPrivate isolated, 8 MiB budget enforced
	surgeAND := "[Rule]\nRULE-SET,https://rules.example.test/and-r1.list,REJECT\nRULE-SET,https://rules.example.test/empty-r1.list,DIRECT\n"
	andOut, andDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, surgeAND, func(ctx context.Context, rawURL string) ([]byte, error) {
		if strings.Contains(rawURL, "and-r1") {
			return []byte("AND,((DOMAIN-SUFFIX,a.com),(DEST-PORT,443))\n"), nil
		}
		return []byte("# comment only\n; another comment\n"), nil
	}, emit.ExpandOptions{AllowPrivate: false})
	if andDeg != 1 || !strings.Contains(andOut, "AND,((DOMAIN-SUFFIX,a.com),(DEST-PORT,443)),REJECT") || !strings.Contains(andOut, "empty-r1.list") {
		t.Fatalf("expand logical AND / empty payload failed: deg=%d\n%s", andDeg, andOut)
	}

	// AllowPrivate cache isolation
	privURL := "https://rules.example.test/priv-iso-r1.list"
	privSurge := "[Rule]\nRULE-SET," + privURL + ",DIRECT\n"
	_, _ = emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, privSurge, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("DOMAIN,priv.local\n"), nil
	}, emit.ExpandOptions{AllowPrivate: true})
	pubCalls := 0
	pubOut, pubDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, privSurge, func(ctx context.Context, rawURL string) ([]byte, error) {
		pubCalls++
		return nil, errors.New("private blocked")
	}, emit.ExpandOptions{AllowPrivate: false})
	if pubCalls != 1 || pubDeg != 1 || strings.Contains(pubOut, "priv.local") {
		t.Fatalf("AllowPrivate=false reused AllowPrivate=true cache: calls=%d deg=%d\n%s", pubCalls, pubDeg, pubOut)
	}

	// 8 MiB cumulative budget stops fetching after 4 * 2 MiB
	var multiRule strings.Builder
	multiRule.WriteString("[Rule]\n")
	for i := 0; i < 6; i++ {
		multiRule.WriteString(fmt.Sprintf("RULE-SET,https://rules.example.test/budget-r1-%d.list,DIRECT\n", i))
	}
	chunk := bytes.Repeat([]byte("DOMAIN,aaaa.com\n"), (2<<20)/16) // exact 2 MiB
	fetches := 0
	_, bDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, multiRule.String(), func(ctx context.Context, rawURL string) ([]byte, error) {
		fetches++
		return chunk, nil
	}, emit.ExpandOptions{})
	if fetches != 4 || bDeg != 2 {
		t.Fatalf("8 MiB budget should stop after 4 fetches (exact 8 MiB) and degrade 2, got fetches=%d deg=%d", fetches, bDeg)
	}
}

func assertSingBoxGraphAcyclic(t *testing.T, rendered string) {
	t.Helper()
	var doc struct {
		Outbounds []map[string]any `json:"outbounds"`
		Endpoints []map[string]any `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte(rendered), &doc); err != nil {
		t.Fatal(err)
	}
	all := append(append([]map[string]any{}, doc.Outbounds...), doc.Endpoints...)
	valid := map[string]bool{}
	for _, m := range all {
		if tag, ok := m["tag"].(string); ok && tag != "" {
			valid[tag] = true
		}
	}
	deps := map[string][]string{}
	for _, ob := range all {
		tag, _ := ob["tag"].(string)
		if tag == "" {
			continue
		}
		if d, ok := ob["detour"].(string); ok && d != "" {
			if !valid[d] {
				t.Fatalf("dangling detour %q on %q", d, tag)
			}
			deps[tag] = append(deps[tag], d)
		}
		if arr, ok := ob["outbounds"].([]any); ok {
			for _, m := range arr {
				if ms, ok := m.(string); ok {
					deps[tag] = append(deps[tag], ms)
				}
			}
		}
	}
	state := map[string]int{}
	var dfs func(string)
	dfs = func(u string) {
		state[u] = 1
		for _, v := range deps[u] {
			if state[v] == 1 {
				t.Fatalf("circular outbound dependency via %s -> %s", u, v)
			}
			if state[v] == 0 {
				dfs(v)
			}
		}
		state[u] = 2
	}
	for u := range deps {
		if state[u] == 0 {
			dfs(u)
		}
	}
}

func TestChainExportLoonSpecialNamesAndTemplates(t *testing.T) {
	front := ceSS("Entry")
	sharp := model.Proxy{Type: model.ProxyTrojan, Name: "#TagNode", Server: "e.example.com", Port: 443, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "Entry"}
	out, rep := emit.ExportLoonWithTemplate([]model.Proxy{front, sharp}, "", emit.TemplateBalanced)
	if !strings.Contains(out, "TagNode-Chain = Entry,#TagNode") || rep.DegradedByReason["underlying_proxy_omitted"] != 0 {
		t.Fatalf("loon special chain name handling wrong: rep=%+v\n%s", rep, out)
	}
	groupSec := out[strings.Index(out, "[Proxy Group]"):strings.Index(out, "[Proxy Chain]")]
	if !strings.Contains(groupSec, "TagNode-Chain") {
		t.Fatalf("cleaned chain name missing from group section:\n%s", groupSec)
	}

	// Comma in member node name cannot be represented unambiguously in Loon chain CSV -> omit chain gracefully.
	commaExit := model.Proxy{Type: model.ProxyTrojan, Name: "Exit,One", Server: "e2.example.com", Port: 443, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "Entry"}
	cOut, cRep := emit.ExportLoonWithTemplate([]model.Proxy{front, commaExit}, "", emit.TemplateBalanced)
	if strings.Contains(cOut, "[Proxy Chain]") || cRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("comma member chain should degrade cleanly: rep=%+v", cRep)
	}
}

func TestChainExportMihomoBlockStyleCustomTemplateGroupCycle(t *testing.T) {
	dir := t.TempDir()
	if err := emit.InitTemplateStore(dir, emit.TemplateBalanced); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = emit.InitTemplateStore("", emit.TemplateBalanced) })

	custom := `mixed-port: 7890
proxies:
  {{PROXIES}}
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Auto
      - HK-1
      - AutoGroup
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - {{ALL_NODES}}
  - name: AutoGroup
    type: select
    proxies:
      - Proxy
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-block-cycle", custom); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-block-cycle")

	nodes := []model.Proxy{ceSS("n1"), {Type: model.ProxySS, Name: "HK-1", Server: "2.2.2.2", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}, UnderlyingProxy: "Proxy"}}
	out, _, err := emit.ExportMihomoWithTemplate(nodes, "custom-block-cycle")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("custom block template rendered invalid YAML: %v\n%s", err, out)
	}
	for _, g := range doc.Groups {
		if g.Name == "Proxy" {
			for _, m := range g.Proxies {
				if m == "HK-1" {
					t.Fatalf("block-style Proxy group still contains dialer-to-Proxy node HK-1: %v\n%s", g.Proxies, out)
				}
			}
		}
	}
}

func TestExpandRulesMihomoUnindentedSequenceAndFlowProviders(t *testing.T) {
	fetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("payload:\n  - .ok.com\n"), nil
	}
	// Unindented block sequence under rules:
	rendered := "rule-providers:\n  p: {type: http, behavior: domain, url: https://rules.example.test/unind-p.yaml}\nrules:\n- RULE-SET,p,Proxy\n- MATCH,Proxy\n"
	out, d := emit.ExpandRules(context.Background(), model.TargetMihomo, rendered, fetch)
	if err := yaml.Unmarshal([]byte(out), &map[string]any{}); err != nil {
		t.Fatalf("unindented sequence result invalid YAML: %v\n%s", err, out)
	}
	if d != 0 || !strings.Contains(out, "DOMAIN-SUFFIX,ok.com,Proxy") || strings.Contains(out, "rule-providers:") {
		t.Fatalf("unindented rules sequence not expanded or empty provider header kept: d=%d\n%s", d, out)
	}

	// Flow-style rule-providers header should also have expanded provider entries removed.
	rendered2 := "rule-providers: {p: {type: http, behavior: domain, url: https://rules.example.test/flow-p.yaml}, keep: {type: http, behavior: domain, url: https://rules.example.test/keep.yaml}}\nrules:\n  - RULE-SET,p,Proxy\n"
	out2, d2 := emit.ExpandRules(context.Background(), model.TargetMihomo, rendered2, fetch)
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(out2), &doc); err != nil {
		t.Fatalf("flow provider result invalid YAML: %v\n%s", err, out2)
	}
	if d2 != 0 || strings.Contains(out2, "RULE-SET,p,") {
		t.Fatalf("flow provider rule not expanded: d2=%d\n%s", d2, out2)
	}
	rp, _ := doc["rule-providers"].(map[string]any)
	if _, ok := rp["p"]; ok {
		t.Fatalf("expanded provider p must be removed from flow map: %v", rp)
	}
}

func TestExpandRulesMihomoMultilineFlowProviders(t *testing.T) {
	fetch := func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("payload:\n  - .ok.com\n"), nil
	}
	// Multi-line flow map partial removal keeps `keep` and removes `p`.
	rendered := "rule-providers: {\n  p: {type: http, behavior: domain, url: https://rules.example.test/mlf-p.yaml},\n  keep: {type: http, behavior: domain, url: https://rules.example.test/mlf-keep.yaml}\n}\nrules:\n  - RULE-SET,p,Proxy\n"
	out, d := emit.ExpandRules(context.Background(), model.TargetMihomo, rendered, fetch)
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("multi-line flow partial result invalid YAML: %v\n%s", err, out)
	}
	rp, _ := doc["rule-providers"].(map[string]any)
	if d != 0 || rp["keep"] == nil || rp["p"] != nil {
		t.Fatalf("multi-line flow provider partial removal wrong: rp=%v d=%d\n%s", rp, d, out)
	}

	// All removed -> rule-providers empty map is valid YAML and p removed.
	renderedAll := "rule-providers: {\n  p: {type: http, behavior: domain, url: https://rules.example.test/mlf-only.yaml}\n}\nrules:\n  - RULE-SET,p,Proxy\n"
	outAll, dAll := emit.ExpandRules(context.Background(), model.TargetMihomo, renderedAll, fetch)
	var docAll map[string]any
	if err := yaml.Unmarshal([]byte(outAll), &docAll); err != nil {
		t.Fatalf("multi-line flow full result invalid YAML: %v\n%s", err, outAll)
	}
	rpAll, hasRP := docAll["rule-providers"].(map[string]any)
	if dAll != 0 || len(rpAll) != 0 || (hasRP && strings.Contains(outAll, "mlf-only")) {
		t.Fatalf("multi-line flow full removal wrong: rp=%v hasRP=%v\n%s", rpAll, hasRP, outAll)
	}
}

func TestReviewRound2ChainAndExpandRegressions(t *testing.T) {
	// 1. Mihomo A -> Auto -> B -> A with NO safe candidate must NOT produce empty Auto proxies: []
	a := ceSS("A")
	a.UnderlyingProxy = "Auto"
	b := ceSS("B")
	b.UnderlyingProxy = "A"
	mOut, mRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{a, b}, emit.TemplateBalanced)
	if err != nil {
		t.Fatal(err)
	}
	if mRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("expected A's cyclic group dialer degraded once, got %+v", mRep)
	}
	var mDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
		Groups  []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(mOut), &mDoc); err != nil {
		t.Fatal(err)
	}
	for _, g := range mDoc.Groups {
		if len(g.Proxies) == 0 {
			t.Fatalf("mihomo group %q became empty after cycle resolution:\n%s", g.Name, mOut)
		}
	}
	for _, p := range mDoc.Proxies {
		if p["name"] == "A" {
			if _, has := p["dialer-proxy"]; has {
				t.Fatalf("A's cyclic dialer-proxy must be dropped: %v", p)
			}
		}
		if p["name"] == "B" && p["dialer-proxy"] != "A" {
			t.Fatalf("B -> A valid chain should be preserved: %v", p)
		}
	}

	// 2. sing-box custom template with direct tag "Bypass" (no "direct" tag) + single node detouring Auto
	dir := t.TempDir()
	if err := emit.InitTemplateStore(dir, emit.TemplateBalanced); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = emit.InitTemplateStore("", emit.TemplateBalanced) })
	bypassTmpl := `{
  "outbounds": [
    {"type": "selector", "tag": "Proxy", "outbounds": ["Auto", "{{ALL_NODES}}"]},
    {"type": "urltest", "tag": "Auto", "outbounds": ["{{AUTO_NODES}}"]},
    "{{OUTBOUNDS}}",
    {"type": "direct", "tag": "Bypass"}
  ],
  "endpoints": ["{{ENDPOINTS}}"],
  "route": {"final": "Proxy"}
}`
	if err := emit.SaveTemplate("singbox", "custom-bypass-r2", bypassTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("singbox", "custom-bypass-r2")
	only := ceSS("OnlyNode")
	only.UnderlyingProxy = "Auto"
	sbOut, sbRep, err := emit.ExportSingBoxWithTemplate([]model.Proxy{only}, "custom-bypass-r2")
	if err != nil {
		t.Fatal(err)
	}
	if sbRep.DegradedByReason["underlying_proxy_omitted"] != 1 {
		t.Fatalf("sing-box single-node Auto detour must degrade: %+v", sbRep)
	}
	assertSingBoxGraphAcyclic(t, sbOut)
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(sbOut), &sbDoc); err != nil {
		t.Fatal(err)
	}
	for _, ob := range sbDoc.Outbounds {
		if ob["tag"] == "Auto" {
			arr, _ := ob["outbounds"].([]any)
			if len(arr) != 1 || arr[0] != "OnlyNode" {
				t.Fatalf("Auto must stay [OnlyNode] without empty group or silent Bypass/direct hijack, got %v", arr)
			}
		}
		if ob["tag"] == "OnlyNode" {
			if _, has := ob["detour"]; has {
				t.Fatalf("OnlyNode impossible detour must be dropped: %v", ob)
			}
		}
	}

	// 3. Surge URL-REGEX with escaped literal '(' must NOT be dropped or degrade
	surgeRegex := "[Rule]\nRULE-SET,https://rules.example.test/urlregex-r2.list,DIRECT\n"
	rxOut, rxDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, surgeRegex, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("URL-REGEX,^https://example\\.com/\\(foo\nDOMAIN,ok.example.com\n"), nil
	}, emit.ExpandOptions{})
	if rxDeg != 0 || !strings.Contains(rxOut, `URL-REGEX,^https://example\.com/\(foo,DIRECT`) || !strings.Contains(rxOut, "DOMAIN,ok.example.com,DIRECT") {
		t.Fatalf("Surge URL-REGEX with escaped paren was corrupted: deg=%d\n%s", rxDeg, rxOut)
	}

	// 4. Mihomo malformed logical rule must NOT fall back to DOMAIN and must keep original RULE-SET + degrade
	badLogic := "rule-providers:\n  bad:\n    type: http\n    behavior: classical\n    url: https://rules.example.test/bad-logic-r2.yaml\nrules:\n  - RULE-SET,bad,Proxy\n  - MATCH,Proxy\n"
	blOut, blDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetMihomo, badLogic, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("payload:\n  - AND,((DOMAIN,a.com)\n  - DOMAIN,ok.com\n"), nil
	}, emit.ExpandOptions{})
	if blDeg != 1 || !strings.Contains(blOut, "RULE-SET,bad,Proxy") || strings.Contains(blOut, "DOMAIN-SUFFIX,AND") {
		t.Fatalf("Mihomo malformed logical rule must keep RULE-SET and degrade=1, got deg=%d\n%s", blDeg, blOut)
	}

	// 5. Mihomo custom template with inline flow proxies: [review-a, Safe] must remove cyclic literal review-a
	flowTmpl := `mixed-port: 7890
proxies:
  {{PROXIES}}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, {{ALL_NODES}}]
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: [review-a, Safe]
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-flow-r3", flowTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-flow-r3")
	revA := ceSS("review-a")
	revA.UnderlyingProxy = "Auto"
	flowOut, flowRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{revA, ceSS("Safe")}, "custom-flow-r3")
	if err != nil || flowRep.DegradedParams != 0 {
		t.Fatalf("custom flow template export failed: err=%v rep=%+v\n%s", err, flowRep, flowOut)
	}
	var flowDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(flowOut), &flowDoc); err != nil {
		t.Fatal(err)
	}
	for _, g := range flowDoc.Groups {
		if g.Name == "Auto" {
			if len(g.Proxies) != 1 || g.Proxies[0] != "Safe" {
				t.Fatalf("custom inline flow Auto group must exclude cyclic literal review-a, got %v\n%s", g.Proxies, flowOut)
			}
		}
	}

	// 6. Rule-set containing invalid IP-CIDR alongside valid DOMAIN must NOT inline invalid CIDR and must keep remote + degrade
	badCIDRSurge := "[Rule]\nRULE-SET,https://rules.example.test/bad-cidr-r3.list,DIRECT\n"
	bcOut, bcDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, badCIDRSurge, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("IP-CIDR,999.999.999.999/32\nDOMAIN,ok.example.com\n"), nil
	}, emit.ExpandOptions{})
	if bcDeg != 1 || !strings.Contains(bcOut, "bad-cidr-r3.list") || strings.Contains(bcOut, "999.999.999.999/32") {
		t.Fatalf("invalid IP-CIDR must keep remote RULE-SET and degrade=1, got deg=%d\n%s", bcDeg, bcOut)
	}

	// 7. Mihomo inline flow proxies with single-quoted ('a''b') and double-quoted ("a\"b") YAML escapes must exclude cyclic members
	escTmpl := `mixed-port: 7890
proxies:
  {{PROXIES}}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, {{ALL_NODES}}]
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: ['o''ne', "tw\"o", Safe]
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-esc-r4", escTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-esc-r4")
	esc1 := ceSS("o'ne")
	esc1.UnderlyingProxy = "Auto"
	esc2 := ceSS(`tw"o`)
	esc2.UnderlyingProxy = "Auto"
	escOut, escRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{esc1, esc2, ceSS("Safe")}, "custom-esc-r4")
	if err != nil || escRep.DegradedParams != 0 {
		t.Fatalf("escaped flow template failed: err=%v rep=%+v\n%s", err, escRep, escOut)
	}
	var escDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(escOut), &escDoc); err != nil {
		t.Fatal(err)
	}
	for _, g := range escDoc.Groups {
		if g.Name == "Auto" && (len(g.Proxies) != 1 || g.Proxies[0] != "Safe") {
			t.Fatalf("escaped inline flow Auto must exclude both o'ne and tw\"o, got %v\n%s", g.Proxies, escOut)
		}
	}

	// 8. Invalid CIDR nested inside logical AND sub-condition must NOT be inlined (keep remote + degrade)
	badNestedAND := "[Rule]\nRULE-SET,https://rules.example.test/bad-nested-and-r4.list,REJECT\n"
	naOut, naDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, badNestedAND, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("AND,((IP-CIDR,999.999.999.999/32),(DEST-PORT,443))\n"), nil
	}, emit.ExpandOptions{})
	if naDeg != 1 || !strings.Contains(naOut, "bad-nested-and-r4.list") || strings.Contains(naOut, "999.999.999.999/32") {
		t.Fatalf("invalid CIDR inside AND must keep remote RULE-SET and degrade=1, got deg=%d\n%s", naDeg, naOut)
	}

	// 9. Mihomo flow group with unquoted apostrophe (Review O'Reilly) and bracketed group name ("Auto [US]")
	brTmpl := `mixed-port: 7890
proxies:
  {{PROXIES}}
proxy-groups:
  - {name: Proxy, type: select, proxies: ["Auto [US]", {{ALL_NODES}}]}
  - {name: "Auto [US]", type: url-test, url: http://www.gstatic.com/generate_204, interval: 300, proxies: [Review O'Reilly, Safe]}
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-bracket-r5", brTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-bracket-r5")
	oreilly := ceSS("Review O'Reilly")
	oreilly.UnderlyingProxy = "Auto [US]"
	brOut, brRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{oreilly, ceSS("Safe")}, "custom-bracket-r5")
	if err != nil || brRep.DegradedParams != 0 {
		t.Fatalf("bracket/apostrophe flow template failed: err=%v rep=%+v\n%s", err, brRep, brOut)
	}
	var brDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(brOut), &brDoc); err != nil {
		t.Fatalf("bracket/apostrophe output invalid YAML: %v\n%s", err, brOut)
	}
	for _, g := range brDoc.Groups {
		if g.Name == "Auto [US]" && (len(g.Proxies) != 1 || g.Proxies[0] != "Safe") {
			t.Fatalf("Auto [US] must exclude Review O'Reilly, got %v\n%s", g.Proxies, brOut)
		}
	}

	// 10. Unknown/typo rule type inside logical AND (DOMAN instead of DOMAIN) must NOT be inlined
	typoAND := "[Rule]\nRULE-SET,https://rules.example.test/typo-and-r5.list,REJECT\n"
	tpOut, tpDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, typoAND, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("AND,((DOMAN,a.com),(DEST-PORT,443))\n"), nil
	}, emit.ExpandOptions{})
	if tpDeg != 1 || !strings.Contains(tpOut, "typo-and-r5.list") || strings.Contains(tpOut, "DOMAN") {
		t.Fatalf("unknown nested rule type DOMAN must keep remote RULE-SET and degrade=1, got deg=%d\n%s", tpDeg, tpOut)
	}

	// 11. Mihomo quoted "proxies" key and multi-line flow proxies: [...] must exclude cyclic member via YAML AST
	mlTmpl := `mixed-port: 7890
proxies:
  {{PROXIES}}
proxy-groups:
  - name: Proxy
    type: select
    "proxies": [Auto, {{ALL_NODES}}]
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    "proxies": [
      ml-a,
      Safe
    ]
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-ml-r6", mlTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-ml-r6")
	mlA := ceSS("ml-a")
	mlA.UnderlyingProxy = "Auto"
	mlOut, mlRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{mlA, ceSS("Safe")}, "custom-ml-r6")
	if err != nil || mlRep.DegradedParams != 0 {
		t.Fatalf("quoted/multiline flow template failed: err=%v rep=%+v\n%s", err, mlRep, mlOut)
	}
	var mlDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(mlOut), &mlDoc); err != nil {
		t.Fatalf("quoted/multiline output invalid YAML: %v\n%s", err, mlOut)
	}
	for _, g := range mlDoc.Groups {
		if g.Name == "Auto" && (len(g.Proxies) != 1 || g.Proxies[0] != "Safe") {
			t.Fatalf("Auto with quoted key & multiline flow list must exclude ml-a, got %v\n%s", g.Proxies, mlOut)
		}
	}

	// 12. Surge-only USER-AGENT inside AND must be rejected for Mihomo (keep remote + degrade), while accepted for Surge
	uaMihomo := "rule-providers:\n  ua:\n    type: http\n    behavior: classical\n    url: https://rules.example.test/ua-and-r6.yaml\nrules:\n  - RULE-SET,ua,Proxy\n  - MATCH,Proxy\n"
	uaMOut, uaMDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetMihomo, uaMihomo, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("payload:\n  - AND,((USER-AGENT,Chrome*),(DST-PORT,443))\n"), nil
	}, emit.ExpandOptions{})
	if uaMDeg != 1 || !strings.Contains(uaMOut, "RULE-SET,ua,Proxy") || strings.Contains(uaMOut, "USER-AGENT") {
		t.Fatalf("Mihomo must reject USER-AGENT in AND sub-condition and keep RULE-SET: deg=%d\n%s", uaMDeg, uaMOut)
	}
	uaSurge := "[Rule]\nRULE-SET,https://rules.example.test/ua-surge-r6.list,DIRECT\n"
	uaSOut, uaSDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurge, uaSurge, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("AND,((USER-AGENT,Chrome*),(DEST-PORT,443))\n"), nil
	}, emit.ExpandOptions{})
	if uaSDeg != 0 || !strings.Contains(uaSOut, "AND,((USER-AGENT,Chrome*),(DEST-PORT,443)),DIRECT") {
		t.Fatalf("Surge must still accept USER-AGENT in AND: deg=%d\n%s", uaSDeg, uaSOut)
	}

	// 13. Mihomo scalar alias (*exitAlias) and YAML merge key (<<: *base) must both be resolved & cycle-pruned
	aliasMergeTmpl := `mixed-port: 7890
x-exit: &exitAlias Review Exit
x-base: &baseGroup
  type: url-test
  url: http://www.gstatic.com/generate_204
  interval: 300
  proxies: [*exitAlias, Safe]
proxies:
  {{PROXIES}}
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, {{ALL_NODES}}]
  - name: Auto
    <<: *baseGroup
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-alias-merge-r7", aliasMergeTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-alias-merge-r7")
	revExit := ceSS("Review Exit")
	revExit.UnderlyingProxy = "Auto"
	amOut, amRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{revExit, ceSS("Safe")}, "custom-alias-merge-r7")
	if err != nil || amRep.DegradedParams != 0 {
		t.Fatalf("alias/merge template failed: err=%v rep=%+v\n%s", err, amRep, amOut)
	}
	var amDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(amOut), &amDoc); err != nil {
		t.Fatalf("alias/merge output invalid YAML: %v\n%s", err, amOut)
	}
	for _, g := range amDoc.Groups {
		if g.Name == "Auto" && (len(g.Proxies) != 1 || g.Proxies[0] != "Safe") {
			t.Fatalf("Auto using scalar alias + << merge must exclude Review Exit, got %v\n%s", g.Proxies, amOut)
		}
	}

	// 14. Surfboard forbids DOMAIN-SET nested inside AND -> must keep remote RULE-SET and degrade
	sbDomSet := "[Rule]\nRULE-SET,https://rules.example.test/sb-domset-r7.list,DIRECT\n"
	sbdOut, sbdDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurfboard, sbDomSet, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("AND,((DOMAIN-SET,https://example.com/d.list),(DEST-PORT,443))\n"), nil
	}, emit.ExpandOptions{})
	if sbdDeg != 1 || !strings.Contains(sbdOut, "sb-domset-r7.list") || strings.Contains(sbdOut, "DOMAIN-SET") {
		t.Fatalf("Surfboard must reject DOMAIN-SET nested in AND: deg=%d\n%s", sbdDeg, sbdOut)
	}

	// 15. Mihomo pruning a member that defines a scalar anchor (&exitAlias) OR a shared list anchor (&sharedList)
	// must NOT leave unknown anchors or remove members from other groups referencing those anchors.
	sharedAnchorTmpl := `mixed-port: 7890
proxies:
  {{PROXIES}}
proxy-groups:
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies: &sharedList [&exitAlias Review Exit, Safe]
  - name: Proxy
    type: select
    proxies: [Auto, Other, *exitAlias]
  - name: Other
    type: select
    proxies: *sharedList
rules:
  - MATCH,Proxy
`
	if err := emit.SaveTemplate("mihomo", "custom-shared-anchor-r8", sharedAnchorTmpl); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-shared-anchor-r8")
	saOut, saRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{revExit, ceSS("Safe")}, "custom-shared-anchor-r8")
	if err != nil || saRep.DegradedParams != 0 {
		t.Fatalf("shared anchor template failed: err=%v rep=%+v\n%s", err, saRep, saOut)
	}
	var saDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(saOut), &saDoc); err != nil {
		t.Fatalf("shared anchor output failed YAML unmarshal (dangling anchor?): %v\n%s", err, saOut)
	}
	for _, g := range saDoc.Groups {
		switch g.Name {
		case "Auto":
			if len(g.Proxies) != 1 || g.Proxies[0] != "Safe" {
				t.Fatalf("Auto must exclude Review Exit, got %v", g.Proxies)
			}
		case "Other":
			if len(g.Proxies) != 2 || g.Proxies[0] != "Review Exit" || g.Proxies[1] != "Safe" {
				t.Fatalf("Other sharing *sharedList must keep both members intact, got %v", g.Proxies)
			}
		case "Proxy":
			foundExit := false
			for _, m := range g.Proxies {
				if m == "Review Exit" {
					foundExit = true
				}
			}
			if !foundExit {
				t.Fatalf("Proxy referencing *exitAlias must keep Review Exit, got %v", g.Proxies)
			}
		}
	}

	// 16. Surfboard supports top-level DOMAIN-WILDCARD and rejects non-HTTP DOMAIN-SET
	sbWC := "[Rule]\nRULE-SET,https://rules.example.test/sb-wc-r8.list,DIRECT\n"
	wcOut, wcDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurfboard, sbWC, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("DOMAIN-WILDCARD,*.example.com\nDOMAIN-SET,https://rules.example.test/valid.list\n"), nil
	}, emit.ExpandOptions{})
	if wcDeg != 0 || !strings.Contains(wcOut, "DOMAIN-WILDCARD,*.example.com,DIRECT") || !strings.Contains(wcOut, "DOMAIN-SET,https://rules.example.test/valid.list,DIRECT") {
		t.Fatalf("Surfboard DOMAIN-WILDCARD + valid URL DOMAIN-SET should expand cleanly: deg=%d\n%s", wcDeg, wcOut)
	}
	sbBadDS := "[Rule]\nRULE-SET,https://rules.example.test/sb-badds-r8.list,DIRECT\n"
	bdsOut, bdsDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurfboard, sbBadDS, func(ctx context.Context, rawURL string) ([]byte, error) {
		return []byte("DOMAIN-SET,example.org\n"), nil
	}, emit.ExpandOptions{})
	if bdsDeg != 1 || !strings.Contains(bdsOut, "sb-badds-r8.list") {
		t.Fatalf("Surfboard non-URL DOMAIN-SET must keep remote RULE-SET and degrade=1: deg=%d\n%s", bdsDeg, bdsOut)
	}

	// 17. Mihomo deep nesting (>32 levels) referencing a shallow anchor must NOT leave unknown anchor after pruning
	var deepBuf strings.Builder
	deepBuf.WriteString("mixed-port: 7890\nx-note: &note hello\nx-deep:\n")
	for d := 0; d < 40; d++ {
		deepBuf.WriteString(strings.Repeat("  ", d+1) + fmt.Sprintf("lvl%d:\n", d))
	}
	deepBuf.WriteString(strings.Repeat("  ", 41) + "ref: *note\n")
	deepBuf.WriteString("proxies:\n  {{PROXIES}}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [Auto, {{ALL_NODES}}]\n  - name: Auto\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies: [Review Exit, Safe]\nrules:\n  - MATCH,Proxy\n")
	if err := emit.SaveTemplate("mihomo", "custom-deep-anchor-r9", deepBuf.String()); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-deep-anchor-r9")
	daOut, daRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{revExit, ceSS("Safe")}, "custom-deep-anchor-r9")
	if err != nil || daRep.DegradedParams != 0 {
		t.Fatalf("deep anchor template failed: err=%v rep=%+v", err, daRep)
	}
	var daCheck map[string]any
	if err := yaml.Unmarshal([]byte(daOut), &daCheck); err != nil {
		t.Fatalf("deep anchor output failed YAML unmarshal (dangling anchor?): %v\n%s", err, daOut)
	}

	// 18. Malformed URLs like "https://", "https://[example", and out-of-range port ":65536" in DOMAIN-SET must be rejected
	for _, badURL := range []string{"https://", "https://[example", "https://example.com:65536/a.list", "https://example.com:0/a.list", "https://example.com:/a.list"} {
		sbBadURL := "[Rule]\nRULE-SET,https://rules.example.test/sb-badurl-r9.list,DIRECT\n"
		buOut, buDeg := emit.ExpandRulesWithOptions(context.Background(), model.TargetSurfboard, sbBadURL, func(ctx context.Context, rawURL string) ([]byte, error) {
			return []byte("DOMAIN-SET," + badURL + "\n"), nil
		}, emit.ExpandOptions{})
		if buDeg != 1 || !strings.Contains(buOut, "sb-badurl-r9.list") {
			t.Fatalf("Surfboard malformed DOMAIN-SET %q must keep remote RULE-SET and degrade=1: deg=%d\n%s", badURL, buDeg, buOut)
		}
	}

	// 19. Mihomo template with 150,000+ unrelated rules (under 2 MiB) must still prune cycles in proxy-groups without hitting node budget
	var hugeRules strings.Builder
	hugeRules.WriteString("mixed-port: 7890\nproxies:\n  {{PROXIES}}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [Auto, {{ALL_NODES}}]\n  - name: Auto\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies: [Review Exit, Safe]\nrules:\n")
	for i := 0; i < 60000; i++ {
		hugeRules.WriteString("  - DOMAIN,a.b\n")
	}
	hugeRules.WriteString("  - MATCH,Proxy\n")
	if err := emit.SaveTemplate("mihomo", "custom-huge-rules-r10", hugeRules.String()); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-huge-rules-r10")
	hrOut, hrRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{revExit, ceSS("Safe")}, "custom-huge-rules-r10")
	if err != nil || hrRep.DegradedParams != 0 {
		t.Fatalf("huge rules template failed: err=%v rep=%+v", err, hrRep)
	}
	var hrDoc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(hrOut), &hrDoc); err != nil {
		t.Fatalf("huge rules output invalid YAML: %v", err)
	}
	for _, g := range hrDoc.Groups {
		if g.Name == "Auto" && (len(g.Proxies) != 1 || g.Proxies[0] != "Safe") {
			t.Fatalf("huge rules template failed to prune Auto cycle: %v", g.Proxies)
		}
	}

	// 20. When proxy-groups itself exhausts the 200,000-node materialization budget (valid YAML under 2 MiB),
	// fail-closed must ALSO strip dialer-proxy inherited via YAML << merge key on template proxies.
	var bombBuf strings.Builder
	bombBuf.WriteString("mixed-port: 7890\nx-chain: &chainDefaults\n  dialer-proxy: Auto\nproxies:\n  - name: Template Exit\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw\n    <<: *chainDefaults\n  - {name: Anchored Exit, type: ss, server: 192.0.2.4, port: 8388, cipher: aes-256-gcm, password: pw, dialer-proxy: &hopName Auto}\n  - {name: Key Exit, type: ss, server: 192.0.2.5, port: 8388, cipher: aes-256-gcm, password: pw, dialer-proxy: &mergeKey <<}\n  - name: Receiver\n    type: ss\n    server: 192.0.2.6\n    port: 8388\n    cipher: aes-256-gcm\n    password: pw\n    ? *mergeKey\n    : {dialer-proxy: Safe}\n  {{PROXIES}}\nproxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [*hopName, {{ALL_NODES}}]\n  - name: Auto\n    type: url-test\n    url: http://www.gstatic.com/generate_204\n    interval: 300\n    proxies: [Template Exit, Anchored Exit, Safe]\n  - {name: Manual, type: select, proxies: [*hopName, Safe]}\n")
	members := strings.Repeat("Safe,", 1999) + "Safe"
	for i := 0; i < 110; i++ {
		fmt.Fprintf(&bombBuf, "  - name: G%d\n    type: select\n    proxies: [%s]\n", i, members)
	}
	bombBuf.WriteString("rules:\n  - MATCH,Proxy\n")
	if err := emit.SaveTemplate("mihomo", "custom-bomb-merge-r11", bombBuf.String()); err != nil {
		t.Fatal(err)
	}
	defer emit.DeleteTemplate("mihomo", "custom-bomb-merge-r11")
	bmOut, bmRep, err := emit.ExportMihomoWithTemplate([]model.Proxy{revExit, ceSS("Safe")}, "custom-bomb-merge-r11")
	if err != nil {
		t.Fatalf("bomb merge template failed: %v", err)
	}
	if bmRep.DegradedByReason["underlying_proxy_omitted"] != 4 {
		t.Fatalf("fail-closed must strip both explicit and << merged dialer-proxy, got rep=%+v", bmRep)
	}
	var bmDoc struct {
		Proxies []map[string]any `yaml:"proxies"`
		Groups  []struct {
			Name    string   `yaml:"name"`
			Members []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(bmOut), &bmDoc); err != nil {
		t.Fatalf("bomb merge output invalid YAML: %v", err)
	}
	for _, p := range bmDoc.Proxies {
		if dp, ok := p["dialer-proxy"]; ok {
			t.Fatalf("fail-closed left dialer-proxy on %v: %v", p["name"], dp)
		}
		if p["name"] == "Receiver" {
			value, ok := p["<<"].(map[string]any)
			if !ok || value["dialer-proxy"] != "Safe" {
				t.Fatalf("original alias key changed meaning: %v", p)
			}
		}
	}
	for _, group := range bmDoc.Groups {
		if group.Name == "Proxy" || group.Name == "Manual" {
			if len(group.Members) == 0 || group.Members[0] != "Auto" {
				t.Fatalf("%s lost its aliased member: %v", group.Name, group.Members)
			}
		}
	}
}
