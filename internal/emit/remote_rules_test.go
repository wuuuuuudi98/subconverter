package emit

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func remoteTestNodes() []model.Proxy {
	return []model.Proxy{{Name: "n1", Type: model.ProxyTrojan, Server: "a.example", Port: 443, Trojan: &model.TrojanConfig{Password: "p"}}}
}

func TestRemoteRuleSetMihomoDeclaresProvider(t *testing.T) {
	// minimal 没有 rule-providers 段，balanced 已有；两种情况都必须得到可引用的声明。
	for _, tmpl := range []string{"minimal", "balanced"} {
		rt, ok := ResolveTemplateFor("mihomo", tmpl)
		if !ok {
			t.Fatal("template missing")
		}
		cases := []struct{ url, behavior, format, wantB, wantF string }{
			{"https://r.example/a.list", "", "", "classical", "text"},
			{"https://r.example/b.yaml?x=1", "", "", "classical", "yaml"},
			{"https://r.example/c.txt", "domain", "yaml", "domain", "yaml"},
			{"https://r.example/geo/geosite/cn.mrs", "classical", "", "domain", "mrs"},
			{"https://r.example/geo/geoip/cn.mrs", "", "", "ipcidr", "mrs"},
		}
		mods := TemplateModules{}
		for _, c := range cases {
			mods.Rules = append(mods.Rules, ModuleRule{Type: "RULE-SET", Value: c.url, Policy: "DIRECT", Behavior: c.behavior, Format: c.format, NoResolve: true})
		}
		mods.Rules = append(mods.Rules, mods.Rules[0], ModuleRule{Type: "MATCH", Policy: "DIRECT"})
		out, _, err := ExportMihomoWithModules(remoteTestNodes(), rt, mods)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Providers map[string]map[string]any `yaml:"rule-providers"`
			Rules     []string                  `yaml:"rules"`
		}
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Rules) != len(cases)+2 || doc.Rules[0] != doc.Rules[len(cases)] {
			t.Fatalf("unexpected rules: %v", doc.Rules)
		}
		for i, c := range cases {
			parts := strings.Split(doc.Rules[i], ",")
			p := doc.Providers[parts[1]]
			if p == nil || p["url"] != c.url || p["behavior"] != c.wantB || p["format"] != c.wantF {
				t.Fatalf("%s rule %q provider=%v want %s/%s", tmpl, doc.Rules[i], p, c.wantB, c.wantF)
			}
			if parts[len(parts)-1] != "no-resolve" {
				t.Fatalf("no-resolve lost: %q", doc.Rules[i])
			}
		}
	}
}

func TestRemoteRuleSetSingBoxDeclaresRuleSet(t *testing.T) {
	rt, _ := ResolveTemplateFor("singbox", "balanced")
	srs := ModuleRule{Type: "RULE-SET", Value: "https://r.example/a.srs", Policy: "DIRECT"}
	out, rep, err := ExportSingBoxWithModules(remoteTestNodes(), rt, TemplateModules{Rules: []ModuleRule{
		srs, srs,
		{Type: "RULE-SET", Value: "https://r.example/b", Format: "source", Policy: "REJECT"},
		{Type: "RULE-SET", Value: "https://r.example/c.list", Policy: "DIRECT"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Route struct {
			Rules   []map[string]any `json:"rules"`
			RuleSet []map[string]any `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	formats := map[string]int{}
	tags := map[any]bool{}
	for _, s := range doc.Route.RuleSet {
		tags[s["tag"]] = true
		if strings.HasPrefix(s["url"].(string), "https://r.example/") {
			formats[s["format"].(string)]++
		}
	}
	if formats["binary"] != 1 || formats["source"] != 1 || len(formats) != 2 {
		t.Fatalf("unexpected declared sets: %v", formats)
	}
	for _, r := range doc.Route.Rules {
		if v, ok := r["rule_set"]; ok && !tags[v] {
			t.Fatalf("rule references undeclared rule_set %v", v)
		}
	}
	if strings.Contains(out, "c.list") || rep.DegradedByReason["rule_set_unsupported"] != 1 {
		t.Fatalf("unsupported list must be dropped and reported: %v", rep.DegradedByReason)
	}
}

func TestRemoteRuleSetINITargets(t *testing.T) {
	rules := []ModuleRule{
		{Type: "RULE-SET", Value: "https://r.example/a.list", Policy: "DIRECT", NoResolve: true},
		{Type: "RULE-SET", Value: "https://r.example/d.txt", Policy: "DIRECT", Behavior: "domain"},
		// 旧版界面把 DOMAIN-SET 误存成的形式。
		{Type: "DOMAIN-SUFFIX", Value: "https://r.example/old.conf", Policy: "REJECT"},
		{Type: "FINAL", Policy: "DIRECT"},
	}
	rep := report.New()
	surge := ApplyTemplateModules(model.TargetSurge, "[Rule]\nFINAL,DIRECT\n", TemplateModules{Rules: rules}, nil, &rep)
	for _, want := range []string{"RULE-SET,https://r.example/a.list,DIRECT,no-resolve\n", "DOMAIN-SET,https://r.example/d.txt,DIRECT\n", "DOMAIN-SET,https://r.example/old.conf,REJECT\n"} {
		if !strings.Contains(surge, want) {
			t.Fatalf("missing %q in\n%s", want, surge)
		}
	}
	loon := ApplyTemplateModules(model.TargetLoon, "[Rule]\n", TemplateModules{Rules: rules}, nil, &rep)
	if !strings.Contains(loon, "https://r.example/a.list,policy=DIRECT,enabled=true") || strings.Contains(loon, "DOMAIN-SET") {
		t.Fatalf("loon remote rule:\n%s", loon)
	}
	// 删除全部远程规则后，模板自带的远程规则不得残留。
	qx := ApplyTemplateModules(model.TargetQuanX, "[filter_remote]\nhttps://r.example/tmpl.list, force-policy=x\n[filter_local]\nfinal, direct\n", TemplateModules{Rules: rules[3:]}, nil, &rep)
	if strings.Contains(qx, "tmpl.list") {
		t.Fatalf("removed remote rule remained:\n%s", qx)
	}
}

func TestSurgeDomainSetSurvivesModuleRoundTrip(t *testing.T) {
	mods, err := ExtractTemplateModules("surge", "balanced")
	if err != nil {
		t.Fatal(err)
	}
	out := ApplyTemplateModules(model.TargetSurge, "[Rule]\n", mods, nil, nil)
	if !strings.Contains(out, "DOMAIN-SET,https://ruleset.skk.moe/List/domainset/reject.conf,REJECT") {
		t.Fatalf("DOMAIN-SET lost:\n%s", out)
	}
}

func TestMihomoDNSIsMultiline(t *testing.T) {
	for _, name := range []string{"balanced", "region", "whitelist", "minimal"} {
		mods, err := ExtractTemplateModules("mihomo", name)
		if err != nil || !strings.Contains(mods.DNS, "\nnameserver:\n") || strings.ContainsAny(mods.DNS, "{[") {
			t.Fatalf("%s DNS not multi-line (err=%v):\n%s", name, err, mods.DNS)
		}
	}
	inline := "{enable: true, nameserver: ['https://1.1.1.1/dns-query', 8.8.8.8]}"
	want := "enable: true\nnameserver:\n  - 'https://1.1.1.1/dns-query'\n  - 8.8.8.8"
	if got := FormatInlineYAML(inline); got != want {
		t.Fatalf("got:\n%s", got)
	}
	for _, keep := range []string{"", "# note\nenable: true", "{broken", "&a {x: *a}"} {
		if got := FormatInlineYAML(keep); got != keep {
			t.Fatalf("%q changed to %q", keep, got)
		}
	}
	rt, _ := ResolveTemplateFor("mihomo", "balanced")
	out, _, err := ExportMihomoWithModules(remoteTestNodes(), rt, TemplateModules{DNS: inline})
	if err != nil || !strings.Contains(out, "dns:\n  enable: true\n  nameserver:\n") {
		t.Fatalf("exported DNS still inline (err=%v):\n%s", err, out)
	}
}

func TestExtractedFinalRuleIsLast(t *testing.T) {
	for _, target := range []string{"mihomo", "singbox", "surge", "surfboard", "loon", "quanx"} {
		mods, err := ExtractTemplateModules(target, "balanced")
		if err != nil || len(mods.Rules) == 0 {
			t.Fatalf("%s: err=%v rules=%d", target, err, len(mods.Rules))
		}
		for i, r := range mods.Rules {
			if (r.Type == "MATCH" || r.Type == "FINAL") != (i == len(mods.Rules)-1) {
				t.Fatalf("%s: final rule not last: %+v", target, mods.Rules)
			}
		}
	}
}
