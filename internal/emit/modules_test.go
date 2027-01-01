package emit_test

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
)

func TestExtractTemplateModulesAllClients(t *testing.T) {
	cases := []struct {
		target, tmpl string
		wantGroup    string
		wantDNS      bool
	}{
		{"mihomo", "balanced", "Proxy", true},
		{"mihomo", "region", "HK", true},
		{"singbox", "balanced", "Auto", true},
		{"surge", "balanced", "Proxy", true},
		{"surfboard", "balanced", "Auto", true},
		{"loon", "balanced", "Proxy", true},
		{"quanx", "balanced", "Proxy", false},
	}
	for _, tc := range cases {
		mods, err := emit.ExtractTemplateModules(tc.target, tc.tmpl)
		if err != nil {
			t.Fatalf("ExtractTemplateModules(%s, %s) err: %v", tc.target, tc.tmpl, err)
		}
		if tc.wantDNS && strings.TrimSpace(mods.DNS) == "" {
			t.Fatalf("%s/%s expected non-empty DNS", tc.target, tc.tmpl)
		}
		if len(mods.Groups) == 0 || len(mods.Rules) == 0 {
			t.Fatalf("%s/%s expected non-empty groups (%d) and rules (%d)", tc.target, tc.tmpl, len(mods.Groups), len(mods.Rules))
		}
		foundGroup := false
		for _, g := range mods.Groups {
			if g.Name == tc.wantGroup {
				foundGroup = true
				break
			}
		}
		if !foundGroup {
			t.Fatalf("%s/%s missing expected group %q in %+v", tc.target, tc.tmpl, tc.wantGroup, mods.Groups)
		}
	}
}

func TestExportMihomoWithModulesCustomGroupChainAndFallback(t *testing.T) {
	front := ceSS("HK-Front")
	landing := ceSS("US-Direct")
	chained := ceSS("US-Chained")
	chained.UnderlyingProxy = "MyRelay" // references a custom group defined ONLY in mods.Groups!

	rt, ok := emit.ResolveTemplateFor("mihomo", emit.TemplateBalanced)
	if !ok {
		t.Fatal("resolve mihomo balanced failed")
	}
	mods := emit.TemplateModules{
		DNS: "enable: true\nnameserver:\n  - 1.1.1.1\n",
		Groups: []emit.ModuleGroup{
			{Name: "MyRelay", Type: "select", Members: []string{"HK-Front"}},
			{Name: "MainSelect", Type: "select", Members: []string{"MyRelay", "US-Chained", "{{ALL_NODES}}", "DIRECT"}},
		},
		Rules: []emit.ModuleRule{
			{Type: "DOMAIN-SUFFIX", Value: "openai.com", Policy: "MainSelect"},
			{Type: "IP-CIDR", Value: "10.0.0.0/8", Policy: "DIRECT", NoResolve: true},
			{Type: "MATCH", Policy: "MainSelect"},
		},
	}

	out, rep, err := emit.ExportMihomoWithModules([]model.Proxy{front, landing, chained}, rt, mods)
	if err != nil {
		t.Fatalf("ExportMihomoWithModules err: %v", err)
	}
	if rep.DegradedParams != 0 {
		t.Fatalf("expected 0 degraded params when custom group MyRelay exists, got %+v\n%s", rep, out)
	}

	var doc struct {
		DNS     map[string]any   `yaml:"dns"`
		Proxies []map[string]any `yaml:"proxies"`
		Groups  []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
		} `yaml:"proxy-groups"`
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid mihomo YAML: %v\n%s", err, out)
	}
	if len(doc.Proxies) != 3 {
		t.Fatalf("expected all 3 nodes (original + chained), got %d", len(doc.Proxies))
	}
	foundChain := false
	for _, p := range doc.Proxies {
		if p["name"] == "US-Chained" && p["dialer-proxy"] == "MyRelay" {
			foundChain = true
		}
		if p["name"] == "US-Direct" {
			if _, has := p["dialer-proxy"]; has {
				t.Fatalf("original landing node must remain untouched without dialer-proxy")
			}
		}
	}
	if !foundChain {
		t.Fatalf("US-Chained missing dialer-proxy MyRelay:\n%s", out)
	}
	if len(doc.Groups) != 2 || doc.Groups[1].Name != "MainSelect" {
		t.Fatalf("custom groups mismatch: %+v", doc.Groups)
	}
	// MainSelect must contain MyRelay (group) + US-Chained (new chain node) + HK-Front + US-Direct + DIRECT
	memberSet := map[string]bool{}
	for _, m := range doc.Groups[1].Proxies {
		memberSet[m] = true
	}
	for _, want := range []string{"MyRelay", "US-Chained", "HK-Front", "US-Direct", "DIRECT"} {
		if !memberSet[want] {
			t.Fatalf("MainSelect missing member %q: %v", want, doc.Groups[1].Proxies)
		}
	}
	if len(doc.Rules) != 3 || doc.Rules[0] != "DOMAIN-SUFFIX,openai.com,MainSelect" || doc.Rules[1] != "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve" || doc.Rules[2] != "MATCH,MainSelect" {
		t.Fatalf("custom rules mismatch: %v", doc.Rules)
	}

	// Partial module override: only Rules set -> default template DNS & Groups remain intact.
	partialOut, _, err := emit.ExportMihomoWithModules([]model.Proxy{front}, rt, emit.TemplateModules{
		Rules: []emit.ModuleRule{{Type: "MATCH", Policy: "Proxy"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(partialOut, "dns.alidns.com") || !strings.Contains(partialOut, "name: Proxy") || !strings.Contains(partialOut, "MATCH,Proxy") {
		t.Fatalf("partial module override lost default template DNS/Groups:\n%s", partialOut)
	}
}

func TestExportSingBoxAndSurgeWithModules(t *testing.T) {
	front := ceSS("HK-Front")
	chained := ceSS("US-Chained")
	chained.UnderlyingProxy = "MyRelay"

	sbRT, ok := emit.ResolveTemplateFor("singbox", emit.TemplateBalanced)
	if !ok {
		t.Fatal("resolve singbox balanced failed")
	}
	mods := emit.TemplateModules{
		DNS: `{"servers":[{"tag":"local","type":"udp","server":"223.5.5.5"}],"final":"local"}`,
		Groups: []emit.ModuleGroup{
			{Name: "MyRelay", Type: "select", Members: []string{"HK-Front"}},
			{Name: "Main", Type: "select", Members: []string{"MyRelay", "US-Chained", "direct"}},
		},
		Rules: []emit.ModuleRule{
			{Type: "DOMAIN-SUFFIX", Value: "example.org", Policy: "Main"},
			{Type: "MATCH", Policy: "Main"},
		},
	}
	sbOut, sbRep, err := emit.ExportSingBoxWithModules([]model.Proxy{front, chained}, sbRT, mods)
	if err != nil || sbRep.DegradedParams != 0 {
		t.Fatalf("ExportSingBoxWithModules failed: err=%v rep=%+v\n%s", err, sbRep, sbOut)
	}
	var sbDoc map[string]any
	if err := json.Unmarshal([]byte(sbOut), &sbDoc); err != nil {
		t.Fatalf("invalid singbox JSON: %v", err)
	}
	if route, _ := sbDoc["route"].(map[string]any); route["final"] != "Main" {
		t.Fatalf("singbox route.final expected Main, got %v", route["final"])
	}
	assertSingBoxGraphAcyclic(t, sbOut)

	surgeRT, ok := emit.ResolveTemplateFor("surge", emit.TemplateBalanced)
	if !ok {
		t.Fatal("resolve surge balanced failed")
	}
	surgeBase, _ := emit.ExportSurgeResolved([]model.Proxy{front, chained}, model.SurgeVer6, "", surgeRT)
	surgeOut := emit.ApplyTemplateModules(model.TargetSurge, surgeBase, emit.TemplateModules{
		DNS:    "dns-server = 1.1.1.1",
		Groups: []emit.ModuleGroup{{Name: "Custom", Type: "select", Members: []string{"US-Chained", "HK-Front", "DIRECT"}}},
		Rules:  []emit.ModuleRule{{Type: "DOMAIN-SUFFIX", Value: "example.org", Policy: "Custom"}, {Type: "FINAL", Policy: "Custom"}},
	}, []string{"HK-Front", "US-Chained"}, nil)
	if !strings.Contains(surgeOut, "dns-server = 1.1.1.1") || !strings.Contains(surgeOut, "Custom = select, US-Chained, HK-Front, DIRECT") || !strings.Contains(surgeOut, "DOMAIN-SUFFIX,example.org,Custom") {
		t.Fatalf("surge ApplyTemplateModules mismatch:\n%s", surgeOut)
	}

	// P1-1 regression: Surge & Surfboard post-module cycle pruning and dangling group dialer stripping.
	cycleNode := ceSS("US-Cycle")
	cycleNode.UnderlyingProxy = "Relay"
	danglingNode := ceSS("US-Dangling")
	danglingNode.UnderlyingProxy = "DeletedGroup"
	soloCycle := ceSS("US-Solo")
	soloCycle.UnderlyingProxy = "SoloGroup"

	surgeBase2, surgeRep2 := emit.ExportSurgeResolved([]model.Proxy{front, cycleNode, danglingNode, soloCycle}, model.SurgeVer6, "", surgeRT)
	surgeOut2 := emit.ApplyTemplateModules(model.TargetSurge, surgeBase2, emit.TemplateModules{
		DNS: "dns-server = 1.1.1.1\n[Script]\nevil = type=generic\n",
		Groups: []emit.ModuleGroup{
			{Name: "Relay", Type: "select", Members: []string{"HK-Front", "US-Cycle"}},
			{Name: "SoloGroup", Type: "select", Members: []string{"US-Solo"}},
		},
	}, []string{"HK-Front", "US-Cycle", "US-Dangling", "US-Solo"}, &surgeRep2)
	if strings.Contains(surgeOut2, "[Script]") {
		t.Fatalf("INI DNS section injection must be stripped:\n%s", surgeOut2)
	}
	if !strings.Contains(surgeOut2, "Relay = select, HK-Front\n") {
		t.Fatalf("Surge post-module cycle pruning failed to remove US-Cycle from Relay:\n%s", surgeOut2)
	}
	if !strings.Contains(surgeOut2, "US-Cycle = ") || !strings.Contains(surgeOut2, "underlying-proxy=Relay") {
		t.Fatalf("US-Cycle should retain valid underlying-proxy=Relay after pruning:\n%s", surgeOut2)
	}
	for _, ln := range strings.Split(surgeOut2, "\n") {
		if strings.HasPrefix(ln, "US-Dangling = ") && strings.Contains(ln, "underlying-proxy=") {
			t.Fatalf("dangling underlying-proxy=DeletedGroup must be stripped: %s", ln)
		}
		if strings.HasPrefix(ln, "US-Solo = ") && strings.Contains(ln, "underlying-proxy=") {
			t.Fatalf("empty-group cycle underlying-proxy=SoloGroup must be stripped: %s", ln)
		}
	}
	if surgeRep2.DegradedByReason["underlying_proxy_omitted"] < 2 {
		t.Fatalf("expected >=2 underlying_proxy_omitted degrades (dangling + solo cycle), got %+v", surgeRep2)
	}

	// Surfboard + QuanX ApplyTemplateModules coverage including DNS injection guard and QuanX comma sanitization.
	surfRT, ok := emit.ResolveTemplateFor("surfboard", emit.TemplateBalanced)
	if !ok {
		t.Fatal("resolve surfboard balanced failed")
	}
	surfBase, surfRep := emit.ExportSurfboardResolved([]model.Proxy{front, cycleNode}, "", surfRT)
	surfOut := emit.ApplyTemplateModules(model.TargetSurfboard, surfBase, emit.TemplateModules{
		Groups: []emit.ModuleGroup{{Name: "Relay", Type: "select", Members: []string{"HK-Front", "US-Cycle"}}},
		Rules:  []emit.ModuleRule{{Type: "DOMAIN-SUFFIX", Value: "example.com", Policy: "Relay"}, {Type: "FINAL", Policy: "Relay"}},
	}, []string{"HK-Front", "US-Cycle"}, &surfRep)
	if !strings.Contains(surfOut, "Relay = select, HK-Front\n") || !strings.Contains(surfOut, "DOMAIN-SUFFIX,example.com,Relay") {
		t.Fatalf("surfboard ApplyTemplateModules mismatch:\n%s", surfOut)
	}

	qxRT, ok := emit.ResolveTemplateFor("quanx", emit.TemplateBalanced)
	if !ok {
		t.Fatal("resolve quanx balanced failed")
	}
	qxBase, qxRep := emit.ExportQuanXResolved([]model.Proxy{front}, "", qxRT)
	qxOut := emit.ApplyTemplateModules(model.TargetQuanX, qxBase, emit.TemplateModules{
		DNS:    "server=1.1.1.1\n[rewrite_local]\nfoo\n",
		Groups: []emit.ModuleGroup{{Name: "Main,Grp", Type: "select", Members: []string{"HK-Front", "DIRECT"}}},
		Rules:  []emit.ModuleRule{{Type: "DOMAIN-SUFFIX", Value: "example.com", Policy: "Main Grp"}, {Type: "FINAL", Policy: "Main Grp"}},
	}, []string{"HK-Front"}, &qxRep)
	if strings.Contains(qxOut, "[rewrite_local]") || !strings.Contains(qxOut, "static = Main Grp, HK-Front, direct") || !strings.Contains(qxOut, "host-suffix, example.com, Main Grp") {
		t.Fatalf("quanx ApplyTemplateModules mismatch:\n%s", qxOut)
	}
}
