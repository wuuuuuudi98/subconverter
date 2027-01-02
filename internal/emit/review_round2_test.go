package emit

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func anchorChainYAML(n int) string {
	var b strings.Builder
	b.WriteString("a0: &a0 [leaf]\n")
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "a%d: &a%d [*a%d]\n", i, i, i-1)
	}
	return b.String()
}

func pureNodeHeight(n *yaml.Node) int {
	if n == nil {
		return 0
	}
	maxH := 0
	for _, ch := range n.Content {
		if h := pureNodeHeight(ch); h > maxH {
			maxH = h
		}
	}
	return 1 + maxH
}

func materializedHeight(t *testing.T, text string) int {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil || len(doc.Content) == 0 {
		t.Fatalf("parse height fixture: %v", err)
	}
	budget := materializeBudgetAfterPrecheck
	mat, ok := yamlMaterializeNode(doc.Content[0], map[*yaml.Node]bool{}, &budget)
	if !ok {
		t.Fatal("materialize fixture failed")
	}
	return pureNodeHeight(yamlDeref(mat))
}

func TestCheckModuleDNSContractAndBuiltinTemplates(t *testing.T) {
	for _, target := range []string{"mihomo", "singbox", "surge", "surfboard", "loon", "quanx"} {
		if err := CheckModuleDNS(target, ""); err != nil {
			t.Errorf("%s empty DNS: %v", target, err)
		}
	}
	if err := CheckModuleDNS("mihomo", "nameserver:\n  - 1.1.1.1\n"); err != nil {
		t.Errorf("valid mihomo DNS rejected: %v", err)
	}
	if err := CheckModuleDNS("singbox", `{"servers":[{"type":"local","tag":"local"}]}`); err != nil {
		t.Errorf("valid singbox DNS rejected: %v", err)
	}
	if err := CheckModuleDNS("quanx", "server=1.1.1.1\nno-system\nprefer-doh3\n"); err != nil {
		t.Errorf("valid quanx DNS rejected: %v", err)
	}
	for _, c := range []struct{ target, dns string }{
		{"mihomo", "- a\n- b"}, {"mihomo", "nameserver: ["}, {"mihomo", "s: &s [*s]\n"},
		{"singbox", `[{"tag":"x"}]`}, {"singbox", "null"}, {"singbox", "{\"servers\":\n}"},
		{"surge", "dns-server=1.1.1.1\n[Rule]\nFINAL,DIRECT"}, {"loon", "dns-server=1.1.1.1\u2028"},
	} {
		err := CheckModuleDNS(c.target, c.dns)
		if err == nil {
			t.Errorf("CheckModuleDNS(%s, %q) accepted invalid DNS", c.target, c.dns)
			continue
		}
		if !strings.Contains(err.Error(), "第 ") || !strings.Contains(err.Error(), " 行") || strings.Contains(err.Error(), "yaml:") {
			t.Errorf("DNS error must be fixed Chinese with line number, got: %v", err)
		}
	}

	// 内置模板 DNS 提取文本全部能通过 CheckModuleDNS。
	for _, target := range []string{"mihomo", "singbox", "surge", "surfboard", "loon", "quanx"} {
		for _, ti := range ListTemplates(target) {
			if ti.Source != templateSourceBuiltin {
				continue
			}
			mods, err := ExtractTemplateModules(target, ti.Name)
			if err != nil {
				t.Fatalf("ExtractTemplateModules(%s, %s): %v", target, ti.Name, err)
			}
			if strings.TrimSpace(mods.DNS) == "" {
				continue
			}
			if err := CheckModuleDNS(mods.Target, mods.DNS); err != nil {
				t.Errorf("builtin template DNS failed CheckModuleDNS (%s/%s): %v\n%s", target, ti.Name, err, mods.DNS)
			}
		}
	}
}

func TestYAMLPrecheckExpandedDepthBoundaryAndSecondPass(t *testing.T) {
	// 计算边界链级数：根映射高度 n+3。
	nPass, nFail := -1, -1
	for n := 50; n <= 70; n++ {
		h := materializedHeight(t, anchorChainYAML(n))
		if h == maxYAMLPrecheckDepth {
			nPass = n
		} else if h == maxYAMLPrecheckDepth+1 {
			nFail = n
		}
	}
	if nPass < 0 || nFail != nPass+1 {
		t.Fatalf("could not locate 64/65 height boundary: nPass=%d nFail=%d", nPass, nFail)
	}

	passYAML := anchorChainYAML(nPass)
	failYAML := anchorChainYAML(nFail)

	// 三条路径：其他设置、组 Extra、DNS；清洗通过则对输出再校验也必须通过。
	for pass := 0; pass < 2; pass++ {
		text := passYAML
		wantErr := false
		if pass == 1 {
			text = failYAML
			wantErr = true
		}
		label := fmt.Sprintf("expanded-%d", 64+pass)
		t.Run(label, func(t *testing.T) {
			sOut, sErr := CleanImportedSettings("mihomo", text)
			eOut, eErr := CleanGroupExtra("mihomo", text)
			dErr := CheckModuleDNS("mihomo", text)
			if wantErr {
				for name, err := range map[string]error{"settings": sErr, "extra": eErr, "dns": dErr} {
					if err == nil {
						t.Errorf("%s accepted expanded height 65", name)
					} else if strings.Contains(err.Error(), "yaml:") || strings.Contains(err.Error(), "leaf") {
						t.Errorf("%s error leaked content: %v", name, err)
					}
				}
			} else {
				if sErr != nil || eErr != nil || dErr != nil {
					t.Fatalf("expanded height 64 must pass: s=%v e=%v d=%v", sErr, eErr, dErr)
				}
				if sOut2, err := CleanImportedSettings("mihomo", sOut); err != nil || sOut2 != sOut {
					t.Errorf("settings output failed second CleanImportedSettings: %v", err)
				}
				if eOut2, err := CleanGroupExtra("mihomo", eOut); err != nil || eOut2 != eOut {
					t.Errorf("Extra output failed second CleanGroupExtra: %v", err)
				}
			}
		})
	}

	// 完整导入 → 渲染链路：边界内导入输出的配置必须仍含组与规则，且不静默丢模块。
	raw := "proxy-groups:\n  - {name: P, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,P\n" + passYAML
	imp, err := ImportFullConfig(raw, "mihomo", nil)
	if err != nil {
		t.Fatalf("boundary chain full config import failed: %v", err)
	}
	if _, err := CleanImportedSettings("mihomo", imp.Settings); err != nil {
		t.Fatalf("imported settings failed CleanImportedSettings: %v", err)
	}
	imp.Modules.PruneRefs = true
	merged := model.Proxy{Name: "N", Type: model.ProxySS, Server: "192.0.2.10", Port: 443, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "synthetic"}}
	out, rep, err := ExportMihomoWithModules([]model.Proxy{merged}, ResolveImportedTemplate("mihomo", imp.Settings), imp.Modules)
	if err != nil {
		t.Fatalf("ExportMihomoWithModules failed: %v", err)
	}
	if rep.DegradedByReason["modules_apply_failed"] != 0 {
		t.Fatalf("unexpected modules_apply_failed degrade: %v", rep.DegradedByReason)
	}
	var doc struct {
		Groups []map[string]any `yaml:"proxy-groups"`
		Rules  []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil || len(doc.Groups) != 1 || len(doc.Rules) != 1 || !strings.HasPrefix(doc.Rules[0], "MATCH") {
		t.Fatalf("exported config lost groups or rules: %v\ngroups=%v rules=%v", err, doc.Groups, doc.Rules)
	}

	// 复现给出的 65 级共享锚点链必须导入即拒绝。
	impBad, errBad := ImportFullConfig("proxy-groups:\n  - {name: P, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,P\n"+anchorChainYAML(65), "mihomo", nil)
	if errBad == nil || impBad != nil {
		t.Fatalf("65-level shared anchor chain accepted: err=%v", errBad)
	}
}

func TestMihomoModulesApplyFailureAndDNSInvalidDegrade(t *testing.T) {
	mods := TemplateModules{
		Groups: []ModuleGroup{{Name: "Edited", Type: "select", Members: []string{"DIRECT"}}},
		Rules:  []ModuleRule{{Type: "MATCH", Policy: "Edited"}},
	}
	// ApplyTemplateModules 无法写模块时必须计降级。
	for _, badBase := range []string{"bad: [unclosed\n", "just-a-plain-scalar\n", "proxy-groups: &p [*p]\n"} {
		var rep report.Report
		_ = ApplyTemplateModules(model.TargetMihomo, badBase, mods, nil, &rep)
		if rep.DegradedByReason["modules_apply_failed"] != 1 {
			t.Errorf("ApplyTemplateModules(%q) did not record modules_apply_failed: %v", badBase, rep.DegradedByReason)
		}
	}

	// 导出路径返回明确错误。
	rawBad := "plain-scalar-string\n"
	rtBad := ResolvedTemplate{target: "mihomo", name: "bad-scalar", entry: &templateEntry{raw: rawBad, compiled: compileForKind("mihomo", rawBad)}}
	_, repExp, err := ExportMihomoWithModules(nil, rtBad, mods)
	if err == nil || repExp.DegradedByReason["modules_apply_failed"] != 1 {
		t.Fatalf("ExportMihomoWithModules should return explicit error + degrade, got err=%v rep=%v", err, repExp.DegradedByReason)
	}
	if strings.Contains(err.Error(), "yaml:") {
		t.Errorf("export error leaked yaml library text: %v", err)
	}

	// DNS 无效（语法错/非映射/炸弹）计 dns_invalid，且组与规则仍写入。
	for _, badDNS := range []string{"nameserver: [unclosed", "- not-a-mapping\n", "s: &s [*s]\n"} {
		var repM report.Report
		out := applyMihomoModules("proxies: []\n", TemplateModules{
			DNS:    badDNS,
			Groups: mods.Groups,
			Rules:  mods.Rules,
		}, nil, &repM)
		if repM.DegradedByReason["dns_invalid"] != 1 || repM.DegradedByReason["modules_apply_failed"] != 0 {
			t.Errorf("mihomo DNS degrade wrong for %q: %v", badDNS, repM.DegradedByReason)
		}
		if !strings.Contains(out, "name: Edited") || !strings.Contains(out, "MATCH,Edited") {
			t.Errorf("mihomo groups/rules lost when DNS invalid:\n%s", out)
		}
	}

	sbBase := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	repSB := report.Report{}
	_ = applySingBoxModules(sbBase, TemplateModules{DNS: `{broken`}, nil, &repSB)
	if repSB.DegradedByReason["dns_invalid"] != 1 {
		t.Errorf("singbox non-imported dns_invalid missing: %v", repSB.DegradedByReason)
	}
	repSBPrune := report.Report{}
	_ = applySingBoxModules(sbBase, TemplateModules{PruneRefs: true, DNS: `[{"not":"object"}]`}, nil, &repSBPrune)
	if repSBPrune.DegradedByReason["dns_invalid"] != 1 {
		t.Errorf("singbox imported dns_invalid missing: %v", repSBPrune.DegradedByReason)
	}
}

func sbRuleByDomain(out map[string]any, domain string) map[string]any {
	route, _ := out["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	for _, item := range rules {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, key := range []string{"domain", "domain_suffix"} {
			switch v := m[key].(type) {
			case []any:
				for _, x := range v {
					if s, ok := x.(string); ok && s == domain {
						return m
					}
				}
			case string:
				if v == domain {
					return m
				}
			}
		}
	}
	return nil
}

func TestSingBoxRejectCollisionAndBypassCoreValidated(t *testing.T) {
	checkCore := func(t *testing.T, out string) {
		t.Helper()
		t.Run("sing-box check", func(t *testing.T) {
			bin := singBoxCoreBin(t)
			f := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
				t.Fatal(err)
			}
			absF, err := filepath.Abs(f)
			if err != nil {
				t.Fatal(err)
			}
			_ = f
			cmd := exec.Command(bin, "check", "-D", filepath.Dir(absF), "-c", absF)
			cmd.Dir = filepath.Dir(absF)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sing-box check failed: %v\n%s\nconfig:\n%s", err, b, out)
			}
		})
	}

	// 4a：存在 tag 为 REJECT 的 selector，原 reject 规则不能被变成 route 到该组。
	rawA := `{"outbounds":[{"type":"selector","tag":"REJECT","outbounds":["d"]},{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"example.invalid","action":"reject"}],"final":"REJECT"}}`
	impA, err := ImportFullConfig(rawA, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	impA.Modules.PruneRefs = true
	outA, _, err := ExportSingBoxWithModules([]model.Proxy{ssNode("merged")}, ResolveImportedTemplate("singbox", impA.Settings), impA.Modules)
	if err != nil {
		t.Fatal(err)
	}
	var docA map[string]any
	if err := json.Unmarshal([]byte(outA), &docA); err != nil {
		t.Fatal(err)
	}
	rA := sbRuleByDomain(docA, "example.invalid")
	if rA == nil || rA["action"] != "reject" {
		t.Fatalf("reject rule became route or lost: %+v\n%s", rA, outA)
	}
	if rA["outbound"] != nil {
		t.Fatalf("reject rule unexpectedly got outbound: %+v", rA)
	}
	if fin, _ := docA["route"].(map[string]any)["final"].(string); fin != "REJECT" {
		t.Errorf("final should still point to selector tag REJECT, got %v", fin)
	}
	checkCore(t, outA)

	// 4b 反向：tag 为 REJECT 的 direct 出站被 route 规则引用时，不能变成 action=reject。
	rawB := `{"outbounds":[{"type":"direct","tag":"REJECT"},{"type":"selector","tag":"P","outbounds":["REJECT"]}],"route":{"rules":[{"domain":"example.invalid","outbound":"REJECT"}],"final":"P"}}`
	impB, err := ImportFullConfig(rawB, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	impB.Modules.PruneRefs = true
	outB, _, err := ExportSingBoxWithModules([]model.Proxy{ssNode("merged")}, ResolveImportedTemplate("singbox", impB.Settings), impB.Modules)
	if err != nil {
		t.Fatal(err)
	}
	var docB map[string]any
	if err := json.Unmarshal([]byte(outB), &docB); err != nil {
		t.Fatal(err)
	}
	rB := sbRuleByDomain(docB, "example.invalid")
	if rB == nil || rB["action"] == "reject" || rB["outbound"] != "REJECT" {
		t.Fatalf("route to tag REJECT became reject or wrong outbound: %+v\n%s", rB, outB)
	}
	if act, ok := rB["action"]; ok && act != "route" {
		t.Fatalf("unexpected action on reverse rule: %+v", rB)
	}
	checkCore(t, outB)

	// 5：bypass 无 outbound 原样保留；sniff、hijack-dns、resolve Policy "-" 保留且顺序不乱。
	rawC := `{
  "outbounds": [{"type": "direct", "tag": "d"}],
  "route": {
    "rules": [
      {"action": "sniff"},
      {"protocol": ["dns"], "action": "hijack-dns"},
      {"action": "resolve"},
      {"ip_cidr": ["192.0.2.0/24"], "action": "bypass"}
    ],
    "final": "d"
  }
}`
	impC, err := ImportFullConfig(rawC, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"sniff", "hijack-dns", "resolve", "bypass"}
	// importSingBox 会把 route.final 转成末尾的 MATCH 规则。
	if len(impC.Modules.Rules) != len(wantOrder)+1 || impC.Modules.Rules[len(wantOrder)].Type != "MATCH" {
		t.Fatalf("expected 4 raw JSON rules plus final MATCH, got %+v", impC.Modules.Rules)
	}
	for i := 0; i < len(wantOrder); i++ {
		r := impC.Modules.Rules[i]
		if r.Type != singBoxRawRuleType || r.Policy != singBoxNoPolicy {
			t.Errorf("rule %d not JSON with Policy '-': %+v", i, r)
		}
	}
	impC.Modules.PruneRefs = true
	outC, repC, err := ExportSingBoxWithModules([]model.Proxy{ssNode("merged")}, ResolveImportedTemplate("singbox", impC.Settings), impC.Modules)
	if err != nil {
		t.Fatal(err)
	}
	if repC.DegradedByReason["rule_policy_missing"] != 0 {
		t.Fatalf("bypass without outbound produced rule_policy_missing: %v", repC.DegradedByReason)
	}
	var docC map[string]any
	if err := json.Unmarshal([]byte(outC), &docC); err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, item := range docC["route"].(map[string]any)["rules"].([]any) {
		m := item.(map[string]any)
		if a, ok := m["action"].(string); ok {
			actions = append(actions, a)
		}
	}
	if len(actions) != 4 || actions[0] != "sniff" || actions[1] != "hijack-dns" || actions[2] != "resolve" || actions[3] != "bypass" {
		t.Fatalf("non-terminal / bypass rule order or presence wrong: %v\n%s", actions, outC)
	}
	for _, item := range docC["route"].(map[string]any)["rules"].([]any) {
		m := item.(map[string]any)
		if m["action"] == "bypass" {
			if _, hasOut := m["outbound"]; hasOut {
				t.Errorf("bypass without original outbound gained outbound: %+v", m)
			}
		}
	}
	checkCore(t, outC)

	// 有 outbound 但目标不存在时仍按现有方式处理（降级 rule_policy_missing 并回退出站）。
	repMiss := report.Report{}
	modsMiss := TemplateModules{
		PruneRefs: true,
		Rules:     []ModuleRule{{Type: singBoxRawRuleType, Value: `{"action":"bypass","outbound":"Gone","ip_cidr":["192.0.2.0/24"]}`, Policy: "Gone"}},
	}
	outMiss := applySingBoxModules(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[]}}`, modsMiss, nil, &repMiss)
	if repMiss.DegradedByReason["rule_policy_missing"] != 1 {
		t.Errorf("missing bypass outbound target should record rule_policy_missing, got %v", repMiss.DegradedByReason)
	}
	if !strings.Contains(outMiss, `"action": "bypass"`) {
		t.Errorf("bypass rule with missing target dropped instead of remapped:\n%s", outMiss)
	}
}

func TestQuanXAsPolicyTagPreservedAsKnownPolicy(t *testing.T) {
	baseSR := "[server_remote]\nhttps://example.invalid/nodes,tag=Remote,enabled=true,as-policy=static\n[policy]\nstatic=P,Remote,direct\n[filter_local]\nhost,example.invalid,Remote\nfinal,P\n"
	imp, err := ImportFullConfig(baseSR, "quanx", nil)
	if err != nil {
		t.Fatal(err)
	}
	g := groupMap(imp.Modules)["P"]
	foundMember := false
	for _, m := range g.Members {
		if m == "Remote" {
			foundMember = true
		}
	}
	if !foundMember {
		t.Fatalf("group P lost Remote member on import: %+v", g.Members)
	}

	mods := imp.Modules
	mods.PruneRefs = true
	rt := ResolveImportedTemplate("quanx", imp.Settings)
	out, _, names := ExportQuanXResolvedWithNames(nil, "", rt)
	var rep report.Report
	out = ApplyTemplateModules(model.TargetQuanX, out, mods, names, &rep)
	if rep.DegradedByReason["rule_policy_missing"] != 0 {
		t.Errorf("rule policy Remote replaced with degrade: %v\n%s", rep.DegradedByReason, out)
	}
	foundGroupLine := false
	foundRuleLine := false
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "static = P,") && strings.Contains(ln, "Remote") {
			foundGroupLine = true
		}
		if strings.HasPrefix(strings.ToLower(ln), "host, example.invalid,") && strings.TrimSpace(ln[strings.LastIndex(ln, ",")+1:]) == "Remote" {
			foundRuleLine = true
		}
	}
	if !foundGroupLine || !foundRuleLine {
		t.Fatalf("QuanX output lost Remote policy reference (group=%v rule=%v):\n%s", foundGroupLine, foundRuleLine, out)
	}

	// enabled=false 或不带 as-policy 的 tag 不应算作已知策略。
	for _, badSR := range []string{
		"https://example.invalid/nodes,tag=Remote,enabled=false,as-policy=static",
		"https://example.invalid/nodes,tag=Remote,enabled=true",
	} {
		raw2 := "[server_remote]\n" + badSR + "\n[policy]\nstatic=P,Remote,direct\n[server_local]\n[filter_local]\nhost,example.invalid,Remote\nfinal,P\n"
		imp2, err := ImportFullConfig(raw2, "quanx", nil)
		if err != nil {
			t.Fatal(err)
		}
		if imp2.Target != "quanx" {
			t.Fatalf("unexpected target %s", imp2.Target)
		}
		// 无 as-policy 的普通行只进 ProviderURLs 不进 Settings；enabled=false 带 as-policy 进 Settings 但不算已知策略。
		if strings.Contains(badSR, "enabled=false") {
			m2 := imp2.Modules
			m2.PruneRefs = true
			rep2 := report.Report{}
			out2 := ApplyTemplateModules(model.TargetQuanX, imp2.Settings, m2, nil, &rep2)
			if strings.Contains(out2, "host, example.invalid, Remote") || rep2.DegradedByReason["rule_policy_missing"] == 0 {
				t.Errorf("disabled as-policy tag treated as known policy:\n%s\nrep=%v", out2, rep2.DegradedByReason)
			}
		}
	}
}

func TestQuotedDoubleBracketMergeKeyPreserved(t *testing.T) {
	out, err := CleanImportedSettings("mihomo", "example: {'<<': keep, a: 1}")
	if err != nil {
		t.Fatalf("quoted '<<' settings rejected: %v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	exMap := yamlMapGet(root, "example")
	if exMap == nil || yamlMapGet(exMap, "<<") == nil || nodeScalarStr(yamlMapGet(exMap, "<<")) != "keep" || yamlMapGet(exMap, "a") == nil {
		t.Fatalf("quoted '<<' key lost: %s\noutput=%q", fmtNodeKeys(exMap), out)
	}

	// 未加引号的 << 合并仍然展开且不含残留 << 键。
	mOut, err := CleanGroupExtra("mihomo", "base: &b {icon: 'i.png', hidden: false}\nmerge_owner:\n  <<: *b\n  hidden: true")
	if err != nil {
		t.Fatalf("merge extra failed: %v", err)
	}
	var md yaml.Node
	if err := yaml.Unmarshal([]byte(mOut), &md); err != nil {
		t.Fatal(err)
	}
	mo := yamlMapGet(md.Content[0], "merge_owner")
	if mo == nil || yamlMapGet(mo, "icon") == nil || nodeScalarStr(yamlMapGet(mo, "hidden")) != "true" {
		t.Errorf("unquoted merge did not expand: %q", mOut)
	}
	for i := 0; i+1 < len(mo.Content); i += 2 {
		if isYAMLMergeKey(mo.Content[i]) || mo.Content[i].Value == "<<" {
			t.Errorf("unquoted << left unexpanded: %q", mOut)
		}
	}

	// 组 Extra 里带引号的 '<<' 键也要往返不丢且二次校验通过。
	gExtra, err := CleanGroupExtra("mihomo", "'<<': literal-key\nicon: ok")
	if err != nil || !strings.Contains(gExtra, "'<<':") && !strings.Contains(gExtra, `"<<"`+"`: ") && !strings.Contains(gExtra, "<<") {
		t.Fatalf("quoted '<<' in group extra lost: %q %v", gExtra, err)
	}
	if _, err := CleanGroupExtra("mihomo", gExtra); err != nil {
		t.Fatalf("quoted '<<' Extra second pass failed: %v", err)
	}
}

func fmtNodeKeys(m *yaml.Node) string {
	if m == nil {
		return "<nil>"
	}
	var ks []string
	for i := 0; i+1 < len(m.Content); i += 2 {
		ks = append(ks, m.Content[i].Value)
	}
	return strings.Join(ks, ",")
}

func TestSingBoxCheckModuleDNSMatchesRenderParsing(t *testing.T) {
	commented := "// 顶层注释\n/* 块注释 */\n{\n  // 内部注释\n  \"servers\": [{\"type\": \"local\", \"tag\": \"local\"}]\n}"
	embedded := "{\n  // 外层注释\n  \"dns\": {\n    \"servers\": [{\"type\": \"udp\", \"tag\": \"udp-dns\", \"server\": \"1.1.1.1\"}]\n  }\n}"

	sbBase := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	for _, tc := range []struct{ name, text, wantTag string }{
		{"commented", commented, "local"},
		{"embedded_dns", embedded, "udp-dns"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckModuleDNS("singbox", tc.text); err != nil {
				t.Fatalf("CheckModuleDNS rejected renderable JSONC DNS: %v", err)
			}
			// 非导入渲染路径必须同样接受并应用。
			rep1 := report.Report{}
			out1 := applySingBoxModules(sbBase, TemplateModules{DNS: tc.text}, nil, &rep1)
			var m1 map[string]any
			if err := json.Unmarshal([]byte(out1), &m1); err != nil {
				t.Fatal(err)
			}
			d1, ok := m1["dns"].(map[string]any)
			if !ok || rep1.DegradedByReason["dns_invalid"] != 0 {
				t.Fatalf("non-imported render did not apply DNS: rep=%v out=%s", rep1.DegradedByReason, out1)
			}
			// 内嵌写法解包后顶层应为 servers，不带外层 dns 包装。
			if _, hasOuterDNS := d1["dns"]; hasOuterDNS {
				t.Errorf("embedded dns wrapper not unwrapped: %+v", d1)
			}
			servers, _ := d1["servers"].([]any)
			if len(servers) != 1 || servers[0].(map[string]any)["tag"] != tc.wantTag {
				t.Errorf("applied DNS servers mismatch: %+v", d1)
			}

			// 导入渲染路径同样接受。
			rep2 := report.Report{}
			out2 := applySingBoxModules(sbBase, TemplateModules{PruneRefs: true, DNS: tc.text}, nil, &rep2)
			var m2 map[string]any
			if err := json.Unmarshal([]byte(out2), &m2); err != nil {
				t.Fatal(err)
			}
			if _, ok := m2["dns"].(map[string]any); !ok || rep2.DegradedByReason["dns_invalid"] != 0 {
				t.Errorf("imported render did not apply DNS: rep=%v", rep2.DegradedByReason)
			}
		})
	}

	// 校验拒绝的非法类型，两条渲染路径也必须同样拒绝并计 dns_invalid。
	for _, bad := range []string{`[1,2,3]`, `"just-string"`, `{"dns": "not-object"}`} {
		if err := CheckModuleDNS("singbox", bad); err == nil {
			t.Errorf("CheckModuleDNS accepted non-object DNS: %s", bad)
		}
		rep1 := report.Report{}
		_ = applySingBoxModules(sbBase, TemplateModules{DNS: bad}, nil, &rep1)
		rep2 := report.Report{}
		_ = applySingBoxModules(sbBase, TemplateModules{PruneRefs: true, DNS: bad}, nil, &rep2)
		if rep1.DegradedByReason["dns_invalid"] != 1 || rep2.DegradedByReason["dns_invalid"] != 1 {
			t.Errorf("render/check disagree on %s: rep1=%v rep2=%v", bad, rep1.DegradedByReason, rep2.DegradedByReason)
		}
	}
}
