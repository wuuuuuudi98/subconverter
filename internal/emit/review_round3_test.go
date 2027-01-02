package emit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"os"
	"os/exec"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/parser"
	"subconverter/internal/report"
)

func sbCheckBin(t *testing.T, out string) {
	t.Helper()
	t.Run("sing-box check", func(t *testing.T) {
		bin := singBoxCoreBin(t)
		dir := t.TempDir()
		f := filepath.Join(dir, "check.json")
		if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "check", "-D", dir, "-c", f)
		cmd.Dir = dir
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("sing-box check failed: %v\n%s\nconfig:\n%s", err, b, out)
		}
	})
}

func TestR3SingBoxRejectTagFromMergedNodesAndMatch(t *testing.T) {
	raw := `{
  "outbounds": [
    {"type": "shadowsocks", "tag": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw"},
    {"type": "selector", "tag": "P", "outbounds": ["n1"]}
  ],
  "route": {"rules": [{"domain": "example.invalid", "action": "reject"}], "final": "P"}
}`
	imp, err := ImportFullConfig(raw, "singbox", []string{"n1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Modules.Rules) < 2 || imp.Modules.Rules[0].Type == singBoxRawRuleType || imp.Modules.Rules[0].Policy != "REJECT" {
		t.Fatalf("expected visual reject rule with Policy REJECT: %+v", imp.Modules.Rules)
	}
	// 用户再加一条 MATCH,REJECT（无同名 REJECT 组）。
	imp.Modules.Rules = append(imp.Modules.Rules, ModuleRule{Type: "MATCH", Policy: "REJECT"})
	mods := imp.Modules
	mods.PruneRefs = true

	// 合并订阅里带名为 REJECT 的节点 tag。
	merged := []model.Proxy{ssNode("n1"), ssNode("REJECT"), ssNode("reject-node2")}
	rt := ResolveImportedTemplate("singbox", imp.Settings)
	outPreview, repPrev, err := ExportSingBoxWithModules(merged, rt, mods)
	if err != nil {
		t.Fatal(err)
	}
	outFinal, _, err := ExportSingBoxWithModules(merged, rt, mods)
	if err != nil {
		t.Fatal(err)
	}
	if outPreview != outFinal {
		t.Errorf("preview and final sing-box outputs differ")
	}
	if repPrev.DegradedByReason["rule_policy_missing"] != 0 {
		t.Errorf("unexpected rule_policy_missing: %v", repPrev.DegradedByReason)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(outFinal), &doc); err != nil {
		t.Fatal(err)
	}
	if sbFindOutbound(doc, "REJECT") == nil {
		t.Fatal("expected merged node REJECT present in outbounds")
	}
	r := sbRuleByDomain(doc, "example.invalid")
	if r == nil || r["action"] != "reject" || r["outbound"] != nil {
		t.Fatalf("visual REJECT rule must be action=reject without outbound despite node REJECT: %+v\n%s", r, outFinal)
	}
	// MATCH,REJECT 在无同名组时追加终结 reject 规则且 final 不指向同名订阅节点。
	routeObj := doc["route"].(map[string]any)
	rulesArr := routeObj["rules"].([]any)
	lastRule, _ := rulesArr[len(rulesArr)-1].(map[string]any)
	if lastRule["action"] != "reject" || routeObj["final"] == "REJECT" {
		t.Fatalf("MATCH REJECT must become terminal reject rule rather than route to node REJECT: last=%+v final=%v", lastRule, routeObj["final"])
	}
	sbCheckBin(t, outFinal)

	// 原配置 final 本就指向自己的 REJECT 组：保持指向该组。
	rawOwn := `{"outbounds":[{"type":"direct","tag":"d"},{"type":"selector","tag":"REJECT","outbounds":["d"]}],"route":{"final":"REJECT"}}`
	impOwn, err := ImportFullConfig(rawOwn, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	mOwn := impOwn.Modules
	mOwn.PruneRefs = true
	outOwn, _, err := ExportSingBoxWithModules(nil, ResolveImportedTemplate("singbox", impOwn.Settings), mOwn)
	if err != nil {
		t.Fatal(err)
	}
	var docOwn map[string]any
	if err := json.Unmarshal([]byte(outOwn), &docOwn); err != nil {
		t.Fatal(err)
	}
	gREJECT := sbFindOutbound(docOwn, "REJECT")
	if gREJECT == nil || gREJECT["type"] != "selector" || docOwn["route"].(map[string]any)["final"] != "REJECT" {
		t.Fatalf("original own REJECT group final changed meaning:\n%s", outOwn)
	}
	sbCheckBin(t, outOwn)

	// 其他大小写写法若是已有 tag 则走 route（可视规则 Policy 为小写 reject 且存在 tag 为 reject 的组）。
	modsOtherCase := TemplateModules{
		PruneRefs: true,
		Groups:    []ModuleGroup{{Name: "reject", Type: "select", Members: []string{"n1"}}},
		Rules:     []ModuleRule{{Type: "DOMAIN", Value: "other.example", Policy: "reject"}},
	}
	outOC := applySingBoxModules(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`, modsOtherCase, []string{"n1"}, &report.Report{})
	_ = outOC
	// applySingBoxModules 非导入路径也走精确大写 REJECT。
	repOC := report.Report{}
	outOC = applySingBoxModules(`{"outbounds":[{"type":"selector","tag":"reject","outbounds":["n1"]},{"type":"shadowsocks","tag":"n1","server":"1.1.1.1","server_port":8388,"method":"aes-128-gcm","password":"x"}],"route":{"final":"n1"}}`,
		TemplateModules{Rules: []ModuleRule{{Type: "DOMAIN", Value: "other.example", Policy: "reject"}, {Type: "DOMAIN", Value: "upper.example", Policy: "REJECT"}}}, nil, &repOC)
	var docOC map[string]any
	if err := json.Unmarshal([]byte(outOC), &docOC); err != nil {
		t.Fatal(err)
	}
	if rLow := sbRuleByDomain(docOC, "other.example"); rLow == nil || rLow["action"] != "route" || rLow["outbound"] != "reject" {
		t.Errorf("lowercase reject tag rule should route to tag reject: %+v", rLow)
	}
	if rUp := sbRuleByDomain(docOC, "upper.example"); rUp == nil || rUp["action"] != "reject" {
		t.Errorf("exact REJECT in non-imported applySingBoxModules must be action reject: %+v", rUp)
	}
	// 导入路径同样验证小写 tag 存在时走 route。
	modsImpOC := TemplateModules{
		PruneRefs: true,
		Groups:    []ModuleGroup{{Name: "reject", Type: "select", Members: []string{"n1"}}},
		Rules:     []ModuleRule{{Type: "DOMAIN", Value: "other.example", Policy: "reject"}},
	}
	outImpOC := applySingBoxModules(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`, modsImpOC, []string{"n1"}, &report.Report{})
	var docImpOC map[string]any
	if err := json.Unmarshal([]byte(outImpOC), &docImpOC); err != nil {
		t.Fatal(err)
	}
	if r := sbRuleByDomain(docImpOC, "other.example"); r == nil || r["action"] != "route" || r["outbound"] != "reject" {
		t.Errorf("imported path lowercase reject existing tag should route: %+v", r)
	}
}

func TestR3DetourToGroupAndDirectFullPipeline(t *testing.T) {
	src := `{
  "outbounds": [
    {"type": "shadowsocks", "tag": "Node1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "pw1", "detour": "Dialer"},
    {"type": "shadowsocks", "tag": "Node2", "server": "1.1.1.2", "server_port": 8388, "method": "aes-128-gcm", "password": "pw2"},
    {"type": "selector", "tag": "Dialer", "outbounds": ["Node2"]},
    {"type": "direct", "tag": "direct-out"}
  ],
  "route": {"rules": [{"domain": "example.com", "action": "route", "outbound": "Node1"}], "final": "Dialer"}
}`
	pr := parser.ParseSubscription(src)
	if len(pr.Nodes) != 2 || pr.BadLines != 0 {
		t.Fatalf("parseSingBox dropped detour-to-group node: nodes=%d bad=%d", len(pr.Nodes), pr.BadLines)
	}
	names := make([]string, 0, len(pr.Nodes))
	for _, n := range pr.Nodes {
		if n.Name == "Node1" && n.UnderlyingProxy != "Dialer" {
			t.Fatalf("Node1 lost UnderlyingProxy: %+v", n)
		}
		names = append(names, n.Name)
	}

	// 节点经 ExportMihomoList 文本往返。
	listText, _, err := ExportMihomoList(pr.Nodes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(listText, "dialer-proxy") {
		t.Fatalf("ExportMihomoList lost dialer-proxy:\n%s", listText)
	}
	pr2 := parser.ParseSubscription(listText)
	if len(pr2.Nodes) != 2 {
		t.Fatalf("mihomo list round-trip lost nodes: %+v bad=%d text=\n%s", len(pr2.Nodes), pr2.BadLines, listText)
	}
	keptDialer := false
	for _, n := range pr2.Nodes {
		if n.Name == "Node1" && n.UnderlyingProxy == "Dialer" {
			keptDialer = true
		}
	}
	if !keptDialer {
		t.Fatalf("mihomo list round-trip lost group UnderlyingProxy on Node1: %+v", pr2.Nodes)
	}

	imp, err := ImportFullConfig(src, "singbox", names)
	if err != nil {
		t.Fatal(err)
	}
	imp.Modules.PruneRefs = true
	merged := append(append([]model.Proxy(nil), pr2.Nodes...), ssNode("ExtraMergedNode"))
	out, rep, err := ExportSingBoxWithModules(merged, ResolveImportedTemplate("singbox", imp.Settings), imp.Modules)
	if err != nil {
		t.Fatal(err)
	}
	if rep.DegradedByReason["underlying_proxy_omitted"] != 0 {
		t.Errorf("unexpected underlying_proxy_omitted: %v", rep.DegradedByReason)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	n1Out := sbFindOutbound(doc, "Node1")
	dialerOut := sbFindOutbound(doc, "Dialer")
	if n1Out == nil || n1Out["detour"] != "Dialer" || dialerOut == nil || dialerOut["type"] != "selector" {
		t.Fatalf("Node1 detour did not stay pointing to Dialer group:\n%s", out)
	}
	if fin := doc["route"].(map[string]any)["final"]; fin != "Dialer" {
		t.Errorf("route.final changed: %v", fin)
	}
	sbCheckBin(t, out)

	// detour 指向 direct 特殊出站：按 sing-box 语义保留且通过 check。
	srcDirect := strings.Replace(src, `"detour": "Dialer"`, `"detour": "direct-out"`, 1)
	prD := parser.ParseSubscription(srcDirect)
	foundD := false
	for _, n := range prD.Nodes {
		if n.Name == "Node1" && n.UnderlyingProxy == "direct-out" {
			foundD = true
		}
	}
	if !foundD {
		t.Fatalf("parser dropped detour to direct tag: %+v", prD.Nodes)
	}
	impD, err := ImportFullConfig(srcDirect, "singbox", names)
	if err != nil {
		t.Fatal(err)
	}
	mD := impD.Modules
	mD.PruneRefs = true
	outD, _, err := ExportSingBoxWithModules(prD.Nodes, ResolveImportedTemplate("singbox", impD.Settings), mD)
	if err != nil {
		t.Fatal(err)
	}
	var docD map[string]any
	if err := json.Unmarshal([]byte(outD), &docD); err != nil {
		t.Fatal(err)
	}
	if n := sbFindOutbound(docD, "Node1"); n == nil || n["detour"] != "direct-out" {
		t.Fatalf("Node1 detour to direct-out not preserved:\n%s", outD)
	}
	sbCheckBin(t, outD)
}

func TestR3SingBoxDirectFallbackUniqueNameNoInfiniteLoop(t *testing.T) {
	// 带超时单元测试：direct 被组占用，direct-fallback / -1 被普通出站占用，direct-fallback-2 被 endpoint tag 占用。
	rendered := `{
  "outbounds": [
    {"type": "block", "tag": "direct"},
    {"type": "shadowsocks", "tag": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "x"},
    {"type": "block", "tag": "direct-fallback"},
    {"type": "block", "tag": "direct-fallback-1"}
  ],
  "endpoints": [{"type": "wireguard", "tag": "direct-fallback-2"}],
  "route": {"final": "n1"}
}`
	mods := TemplateModules{
		PruneRefs: true,
		Groups:    []ModuleGroup{{Name: "G", Type: "select", Members: []string{"n1", "GONE_GROUP_MEMBER"}}},
	}
	done := make(chan string, 1)
	go func() {
		done <- applySingBoxModules(rendered, mods, []string{"n1"}, &report.Report{})
	}()
	var out string
	select {
	case out = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("applySingBoxModules timed out (infinite loop allocating direct fallback tag)")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	tags := map[string]int{}
	for _, item := range doc["outbounds"].([]any) {
		m := item.(map[string]any)
		if tag, ok := m["tag"].(string); ok && tag != "" {
			tags[tag]++
		}
	}
	for _, item := range doc["endpoints"].([]any) {
		if m, ok := item.(map[string]any); ok {
			tags[m["tag"].(string)]++
		}
	}
	for tag, cnt := range tags {
		if cnt > 1 {
			t.Errorf("duplicate tag %s count %d in output", tag, cnt)
		}
	}
	if tags["direct-fallback-3"] != 1 {
		t.Errorf("expected unique fallback tag direct-fallback-3 (all tags=%v)", tags)
	}

	// 内核校验（不用假 endpoint，改用组与 block 出站占名，输出过 sing-box check）。
	modsCore := TemplateModules{PruneRefs: true, Groups: []ModuleGroup{{Name: "G2", Type: "select", Members: []string{"n1"}}}}
	outCore := applySingBoxModules(renderedCoreNoEndpoint(), modsCore, []string{"n1"}, &report.Report{})
	var docCore map[string]any
	if err := json.Unmarshal([]byte(outCore), &docCore); err != nil {
		t.Fatal(err)
	}
	if sbFindOutbound(docCore, "direct-fallback-2") == nil {
		t.Fatalf("expected fallback direct tag direct-fallback-2:\n%s", outCore)
	}
	sbCheckBin(t, outCore)
}

func renderedCoreNoEndpoint() string {
	return `{
  "outbounds": [
    {"type": "block", "tag": "direct"},
    {"type": "shadowsocks", "tag": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "x"},
    {"type": "block", "tag": "direct-fallback"},
    {"type": "block", "tag": "direct-fallback-1"}
  ],
  "route": {"final": "n1"}
}`
}

func TestR3MihomoExcludeFilterExplicitAndFilterSemantics(t *testing.T) {
	raw := `proxies:
  - {name: N1, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-128-gcm, password: x}
  - {name: N2, type: ss, server: 1.1.1.2, port: 8388, cipher: aes-128-gcm, password: x}
  - {name: N3, type: ss, server: 1.1.1.3, port: 8388, cipher: aes-128-gcm, password: x}
proxy-groups:
  - {name: SubG, type: select, proxies: [N1]}
  - {name: GExplicit, type: select, proxies: [N1, N2, DIRECT, SubG], exclude-filter: "N2|DIRECT|^SubG$"}
  - {name: GEmpty, type: select, proxies: [N2], exclude-filter: "N2"}
rules:
  - MATCH,GExplicit
`
	imp, err := ImportFullConfig(raw, "mihomo", []string{"N1", "N2", "N3"})
	if err != nil {
		t.Fatal(err)
	}
	gm := groupMap(imp.Modules)
	if strings.Contains(gm["GExplicit"].Extra, "exclude-filter") {
		t.Fatalf("managed exclude-filter leaked into Extra: %q", gm["GExplicit"].Extra)
	}
	hasExcl := false
	for _, m := range gm["GExplicit"].Members {
		if m == memberExcludePrefix+"N2|DIRECT|^SubG$}}" {
			hasExcl = true
		}
	}
	if !hasExcl {
		t.Fatalf("exclude-filter on explicit-only group not represented as EXCLUDE member: %v", gm["GExplicit"].Members)
	}

	mods := imp.Modules
	mods.PruneRefs = true
	merged := []model.Proxy{ssNode("N1"), ssNode("N2"), ssNode("N3"), ssNode("HK-1")}
	out, rep, err := ExportMihomoWithModules(merged, ResolveImportedTemplate("mihomo", imp.Settings), mods)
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
		t.Fatal(err)
	}
	proxiesByName := map[string][]string{}
	for _, g := range doc.Groups {
		proxiesByName[g.Name] = g.Proxies
	}
	gotEx := proxiesByName["GExplicit"]
	if len(gotEx) != 1 || gotEx[0] != "N1" {
		t.Errorf("GExplicit proxies = %v, want [N1] (exclude N2, DIRECT and group member SubG)", gotEx)
	}
	gotEmpty := proxiesByName["GEmpty"]
	if len(gotEmpty) != 1 || gotEmpty[0] != "DIRECT" || rep.DegradedByReason["group_empty_direct"] < 1 {
		t.Errorf("all-excluded group should fall back DIRECT with group_empty_direct: members=%v rep=%v", gotEmpty, rep.DegradedByReason)
	}
	runMihomoTestBin(t, out)

	// filter 不作用于手写 proxies；exclude-filter 作用于手写 proxies。
	raw2 := `proxy-groups:
  - {name: G, type: select, proxies: [N3, N1], use: [sub1], filter: "HK", exclude-filter: "N3"}
proxy-providers:
  sub1: {type: http, url: "https://sub.example/s"}
rules:
  - MATCH,G
`
	imp2, err := ImportFullConfig(raw2, "mihomo", []string{"N1", "N3", "HK-1"})
	if err != nil {
		t.Fatal(err)
	}
	m2 := imp2.Modules
	expanded := expandModuleMembers(m2.Groups[0].Members, []string{"N1", "N3", "HK-1"}, "DIRECT")
	hasN1, hasN3, hasHK := false, false, false
	for _, e := range expanded {
		if e == "N1" {
			hasN1 = true
		}
		if e == "N3" {
			hasN3 = true
		}
		if e == "HK-1" {
			hasHK = true
		}
	}
	if !hasN1 || hasN3 || !hasHK {
		t.Errorf("explicit + filter + exclude-filter semantics wrong: %v", expanded)
	}
}

func runMihomoTestBin(t *testing.T, out string) {
	t.Helper()
	t.Run("mihomo -t", func(t *testing.T) {
		bin := mihomoCoreBin(t)
		dir := t.TempDir()
		f := filepath.Join(dir, "m.yaml")
		if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "-t", "-d", dir, "-f", f)
		cmd.Dir = dir
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mihomo -t failed: %v\n%s\nconfig:\n%s", err, b, out)
		}
	})
}

func TestR3LoonRemoteFilterTypesAndKeywordQuote(t *testing.T) {
	raw := `[General]
dns-server = 1.1.1.1
[Proxy]
n = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x
[Remote Filter]
FKey = NameKeyword,Subs1,Subs2,FilterKey="A.B"
FCase = NameKeyword,FilterKey="HK"
FReg = NameRegex,FilterKey="(?i)hk"
Sel = NodeSelect,Subs1
Unk = URLRegex,FilterKey="^https://"
[Proxy Group]
GK = select, FKey
GC = select, FCase
GR = select, FReg
GS = select, Sel
GU = select, Unk
[Rule]
FINAL,GK
[mitm]
ca-p12 = AAAA
`
	imp, err := ImportFullConfig(raw, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if imp.Target != "loon" {
		t.Fatalf("expected loon target, got %s", imp.Target)
	}
	w := strings.Join(imp.Warnings, "\n")
	if !strings.Contains(w, "FKey") || !strings.Contains(w, "订阅范围") {
		t.Errorf("missing subscription scope warning for FKey: %v", imp.Warnings)
	}
	if strings.Contains(w, "「FReg」限定了订阅范围") {
		t.Errorf("FReg has no subscription scope, should not emit scope warning")
	}
	if !strings.Contains(w, "NodeSelect") || !strings.Contains(w, "Sel") {
		t.Errorf("NodeSelect warning missing: %v", imp.Warnings)
	}
	if !strings.Contains(w, "Unk") || !strings.Contains(w, "URLRegex") {
		t.Errorf("unknown filter type warning missing: %v", imp.Warnings)
	}
	if !strings.Contains(imp.Settings, "[mitm]") || !strings.Contains(w, "MITM") {
		t.Errorf("case-insensitive [mitm] handling broken: settings=%q warnings=%v", imp.Settings, w)
	}

	groups := groupMap(imp.Modules)
	names := []string{"AxB", "A.B"}
	exK := expandModuleMembers(groups["GK"].Members, names, "DIRECT")
	if len(exK) != 1 || exK[0] != "A.B" {
		t.Errorf("NameKeyword A.B must match only literal A.B (not AxB): %v", exK)
	}
	exC := expandModuleMembers(groups["GC"].Members, []string{"HK-node", "hk-node"}, "DIRECT")
	if len(exC) != 1 || exC[0] != "HK-node" {
		t.Errorf("NameKeyword HK should be case-sensitive (no implicit (?i) in research): %v", exC)
	}
	exR := expandModuleMembers(groups["GR"].Members, []string{"HK-node", "other"}, "DIRECT")
	if len(exR) != 1 || exR[0] != "HK-node" {
		t.Errorf("NameRegex (?i)hk regex semantics must be kept: %v", exR)
	}
	exS := expandModuleMembers(groups["GS"].Members, names, "DIRECT")
	if len(exS) != 2 {
		t.Errorf("NodeSelect fallback should include all nodes with warning: %v", exS)
	}
}

func TestR3URLTestOmittedFieldsKeptOmitted(t *testing.T) {
	raw := `{
  "outbounds": [
    {"type": "shadowsocks", "tag": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "x"},
    {"type": "shadowsocks", "tag": "n2", "server": "1.1.1.2", "server_port": 8388, "method": "aes-128-gcm", "password": "y"},
    {"type": "urltest", "tag": "UDefault", "outbounds": ["n1", "n2"]},
    {"type": "urltest", "tag": "UCustom", "outbounds": ["n1", "n2"], "url": "http://example.com/gen", "interval": "45s"}
  ],
  "route": {"final": "UDefault"}
}`
	imp, err := ImportFullConfig(raw, "singbox", []string{"n1", "n2"})
	if err != nil {
		t.Fatal(err)
	}
	imp.Modules.PruneRefs = true
	out, _, err := ExportSingBoxWithModules([]model.Proxy{ssNode("n1"), ssNode("n2")}, ResolveImportedTemplate("singbox", imp.Settings), imp.Modules)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	uDef := sbFindOutbound(doc, "UDefault")
	if uDef == nil {
		t.Fatalf("UDefault missing:\n%s", out)
	}
	if _, ok := uDef["url"]; ok {
		t.Errorf("UDefault url was defaulted instead of omitted: %+v", uDef)
	}
	if _, ok := uDef["interval"]; ok {
		t.Errorf("UDefault interval was defaulted to 300s instead of omitted: %+v", uDef)
	}
	uCust := sbFindOutbound(doc, "UCustom")
	if uCust == nil || uCust["url"] != "http://example.com/gen" || uCust["interval"] != "45s" {
		t.Errorf("user-specified url/interval lost: %+v", uCust)
	}
	sbCheckBin(t, out)
}

func TestR3UnsupportedRegexWarningIncludesTruncatedExpr(t *testing.T) {
	longPat := "(?<=" + strings.Repeat("a", 260) + ")"
	badWithCtrl := "(?<=" + strings.Repeat("b", 195) + "\n\r\x07\t" + strings.Repeat("c", 40)
	out := &ImportedConfig{}
	_ = out.nodeFilterMembers("GFilter", []string{longPat})
	warns := strings.Join(out.Warnings, "\n")
	if strings.Contains(warns, strings.Repeat("a", 197)) {
		t.Errorf("warning was not truncated to 200 chars: %q", warns)
	}
	if !strings.Contains(warns, strings.Repeat("a", 100)) {
		t.Errorf("warning missing original expression snippet: %q", warns)
	}

	out2 := &ImportedConfig{}
	_ = out2.nodeFilterMembers("GFilter", []string{badWithCtrl})
	w2 := strings.Join(out2.Warnings, "\n")
	if strings.ContainsAny(w2, "\r\x07\t") {
		t.Errorf("warning retained control chars from pattern: %q", w2)
	}
	// 行内换行由 yaml 单引号折行也可出现控制符 U+0085 等，这里直接校验 cleanWarnExpr 结果长度 ≤200。
	if n := utf8.RuneCountInString(cleanWarnExpr(longPat)); n != 200 {
		t.Errorf("cleanWarnExpr length = %d, want 200", n)
	}

	// 导入链路 filter 与 exclude-filter 警告都带表达式。
	raw := `proxy-groups:
  - {name: GF, type: select, use: [u], filter: '(a)\1'}
  - {name: GE, type: select, proxies: [DIRECT], exclude-filter: '(b)\1'}
rules:
  - MATCH,GF
`
	imp, err := ImportFullConfig(raw, "mihomo", nil)
	if err != nil {
		t.Fatal(err)
	}
	jw := strings.Join(imp.Warnings, "\n")
	if !strings.Contains(jw, `(a)\1`) || !strings.Contains(jw, `(b)\1`) {
		t.Errorf("import warnings missing original filter/exclude-filter expressions: %v", imp.Warnings)
	}
}

func TestR3NegativeFilterKeepsExplicitMembersAndUnion(t *testing.T) {
	// 复现 1：mihomo 显式成员 DIRECT/Expire-Group + include-all + 否定前瞻 filter
	raw := `proxies:
  - {name: Expire-1, type: ss, server: 1.1.1.3, port: 8388, cipher: aes-128-gcm, password: x}
proxy-groups:
  - {name: Expire-Group, type: select, proxies: [Expire-1]}
  - {name: G, type: select, proxies: [DIRECT, Expire-Group], include-all: true, filter: '^(?!.*(Expire|DIRECT)).*$'}
rules:
  - MATCH,G
`
	imp, err := ImportFullConfig(raw, "mihomo", []string{"HK-1", "JP-1", "Expire-1"})
	if err != nil {
		t.Fatal(err)
	}
	gm := groupMap(imp.Modules)
	gotM := gm["G"].Members
	joined := strings.Join(gotM, ",")
	if strings.Contains(joined, "{{EXCLUDE:") {
		t.Errorf("negative filter must not turn into EXCLUDE member: %v", gotM)
	}
	wantM := []string{"DIRECT", "Expire-Group", "{{FILTER:^(?!.*(Expire|DIRECT)).*$}}"}
	if strings.Join(gotM, "|") != strings.Join(wantM, "|") {
		t.Errorf("imported members = %v, want %v", gotM, wantM)
	}
	// 展开：DIRECT、Expire-Group 保留，Expire-1 被 filter 排除，HK-1/JP-1 加入
	ex := expandModuleMembers(gotM, []string{"HK-1", "JP-1", "Expire-1"}, "DIRECT")
	wantEx := []string{"DIRECT", "Expire-Group", "HK-1", "JP-1"}
	if strings.Join(ex, "|") != strings.Join(wantEx, "|") {
		t.Errorf("expanded members = %v, want %v", ex, wantEx)
	}

	// 复现 1 Surge 版
	surgeRaw := "[Proxy Group]\nExpire-Group = select, Expire-1\nG = select, DIRECT, Expire-Group, policy-path=https://sub.example/nodes, policy-regex-filter=^(?!.*(Expire|DIRECT)).*$\n[Rule]\nFINAL,G\n"
	impS, err := ImportFullConfig(surgeRaw, "surge", []string{"HK-1", "JP-1", "Expire-1"})
	if err != nil {
		t.Fatal(err)
	}
	mS := groupMap(impS.Modules)["G"].Members
	if strings.Contains(strings.Join(mS, ","), "{{EXCLUDE:") {
		t.Errorf("surge negative policy-regex-filter turned into EXCLUDE: %v", mS)
	}
	exS := expandModuleMembers(mS, []string{"HK-1", "JP-1", "Expire-1"}, "DIRECT")
	if strings.Join(exS, "|") != strings.Join(wantEx, "|") {
		t.Errorf("surge expanded = %v, want %v", exS, wantEx)
	}

	// 复现 2：多个 filter 求并集，否定 filter 不删另一个 filter 命中的 Expire-1
	multi := `proxy-groups:
  - {name: G, type: select, use: [sub1], filter: "Expire` + "`" + `^(?!.*Expire).*$"}
proxy-providers:
  sub1: {type: http, url: "https://sub.example/s"}
rules:
  - MATCH,G
`
	impM, err := ImportFullConfig(multi, "mihomo", []string{"HK-1", "JP-1", "Expire-1"})
	if err != nil {
		t.Fatal(err)
	}
	exMulti := expandModuleMembers(impM.Modules.Groups[0].Members, []string{"HK-1", "JP-1", "Expire-1"}, "DIRECT")
	if len(exMulti) != 3 || exMulti[0] != "Expire-1" {
		t.Errorf("union of filters expanded = %v, want all 3 nodes (first filter order)", exMulti)
	}

	// Loon 同组引用两个筛选器（一个正向、一个否定 NameRegex）同样求并集且不转 EXCLUDE
	loon := "[Proxy]\n[Remote Filter]\nF1 = NameRegex, FilterKey = Expire\nF2 = NameRegex, FilterKey = ^(?!.*Expire).*$\n[Proxy Group]\nG = select, F1, F2\n[Rule]\nFINAL,G\n[Remote Proxy]\ns = https://example.com/s\n"
	impL, err := ImportFullConfig(loon, "loon", []string{"HK-1", "JP-1", "Expire-1"})
	if err != nil {
		t.Fatal(err)
	}
	gL := groupMap(impL.Modules)["G"]
	for _, m := range gL.Members {
		if strings.Contains(m, "{{EXCLUDE:") {
			t.Errorf("loon negative NameRegex produced EXCLUDE: %v", gL.Members)
		}
	}
	exL := expandModuleMembers(gL.Members, []string{"HK-1", "JP-1", "Expire-1"}, "DIRECT")
	seenLN := map[string]bool{}
	for _, e := range exL {
		seenLN[e] = true
	}
	if len(exL) != 3 || !seenLN["HK-1"] || !seenLN["JP-1"] || !seenLN["Expire-1"] {
		t.Errorf("loon two filters expanded = %v, want all 3 nodes", exL)
	}

	// 确认真正的 exclude-filter 仍然作用于手写成员（不受 FILTER 改动影响）
	exclRaw := `proxy-groups:
  - {name: G, type: select, proxies: [HK-1, Expire-1, DIRECT], exclude-filter: "Expire"}
rules:
  - MATCH,G
`
	impE, err := ImportFullConfig(exclRaw, "mihomo", []string{"HK-1", "JP-1", "Expire-1"})
	if err != nil {
		t.Fatal(err)
	}
	// 手写成员子集不触发全集收拢，成员保持 [HK-1, Expire-1, DIRECT] + EXCLUDE。
	if strings.Contains(strings.Join(groupMap(impE.Modules)["G"].Members, ","), "{{ALL_NODES}}") {
		t.Fatalf("explicit subset unexpectedly collapsed: %v", groupMap(impE.Modules)["G"].Members)
	}
	exE := expandModuleMembers(impE.Modules.Groups[0].Members, []string{"HK-1", "JP-1", "Expire-1"}, "DIRECT")
	if strings.Join(exE, "|") != "HK-1|DIRECT" {
		t.Errorf("real exclude-filter must still filter explicit members: %v", exE)
	}
}

func TestR3SurgePolicyRegexFilterWithIncludeOtherGroup(t *testing.T) {
	// 情形 1：被引用组 A 为纯固定成员 -> 按官方“筛选作用于引用组解析后的成员”静态精确筛选，显式成员 DIRECT 不受影响
	rawStatic := `[Proxy Group]
A = select, HK-1, JP-1, Expire-1
G = select, DIRECT, include-other-group=A, policy-regex-filter=HK
[Rule]
FINAL,G
`
	imp, err := ImportFullConfig(rawStatic, "surge", []string{"HK-1", "JP-1", "Expire-1"})
	if err != nil {
		t.Fatal(err)
	}
	gG := groupMap(imp.Modules)["G"]
	if strings.Contains(gG.Extra, "policy-regex-filter") || strings.Contains(strings.Join(gG.Members, ","), "A") && gG.Members[len(gG.Members)-1] != "HK-1" {
		t.Logf("G members = %v extra=%q", gG.Members, gG.Extra)
	}
	ex := expandModuleMembers(gG.Members, []string{"HK-1", "JP-1", "Expire-1"}, "DIRECT")
	if strings.Join(ex, "|") != "DIRECT|HK-1" {
		t.Errorf("static include-other-group + filter expanded = %v, want DIRECT|HK-1", ex)
	}
	for _, w := range imp.Warnings {
		if strings.Contains(w, "policy-regex-filter「HK」") {
			t.Errorf("static filterable include-other-group should not warn about lost filter: %v", imp.Warnings)
		}
	}

	// 情形 2a：被引用组 A 解析后为 {{ALL_NODES}} 动态成员 -> 与筛选的交集就是 {{FILTER:re}}，可精确表示且不串范围
	rawDynAll := `[Proxy Group]
A = select, policy-path=https://sub.example/a
G = select, DIRECT, include-other-group=A, policy-regex-filter=HK.*expired
[Rule]
FINAL,G
`
	impDAll, err := ImportFullConfig(rawDynAll, "surge", []string{"HK-1-expired", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	gDAll := groupMap(impDAll.Modules)["G"]
	if strings.Join(gDAll.Members, "|") != "DIRECT|{{FILTER:HK.*expired}}" {
		t.Errorf("ALL_NODES intersection with filter should be FILTER:re, got %v", gDAll.Members)
	}
	exAll := expandModuleMembers(gDAll.Members, []string{"HK-1-expired", "HK-other-plain", "JP-1"}, "DIRECT")
	if strings.Join(exAll, "|") != "DIRECT|HK-1-expired" {
		t.Errorf("ALL_NODES filter expansion wrong (non-matching nodes leaked): %v", exAll)
	}

	// 情形 2b：引用组 A 解析后含 {{FILTER:x}} 动态成员 -> 与当前筛选求交集无法表示，警告须含两条原表达式且不扩大范围
	rawDyn := `[Proxy Group]
A = select, policy-path=https://sub.example/a, policy-regex-filter=^HK
G = select, DIRECT, include-other-group=A, policy-regex-filter=.*expired$
[Rule]
FINAL,G
`
	impD, err := ImportFullConfig(rawDyn, "surge", []string{"HK-1-expired", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	gD := groupMap(impD.Modules)["G"]
	jw := strings.Join(impD.Warnings, "\n")
	if !strings.Contains(jw, "^HK") || !strings.Contains(jw, ".*expired$") || !strings.Contains(jw, "交集") {
		t.Errorf("expected warning containing BOTH filter expressions for FILTER-x intersection, got: %v", impD.Warnings)
	}
	// 候选同时放入：同时满足 x 和 re 的节点（HK-1-expired）与只满足当前筛选 re、不属于 A 的范围外节点（JP-expired-OUTSIDER）。
	// 新规则：在已知节点上求交集展开为固定成员（含 G 的显式 DIRECT），范围外的 JP-expired-OUTSIDER 不得混入。
	if strings.Join(gD.Members, "|") != "DIRECT|HK-1-expired" {
		t.Errorf("FILTER-x intersection fixed members = %v, want [DIRECT HK-1-expired]", gD.Members)
	}
	if !strings.Contains(jw, "只含当前已知节点") {
		t.Errorf("fixed intersection warning must mention only current known nodes: %v", impD.Warnings)
	}
	exD := expandModuleMembers(gD.Members, []string{"HK-1-expired", "JP-expired-OUTSIDER", "HK-plain"}, "DIRECT")
	if strings.Join(exD, "|") != "DIRECT|HK-1-expired" {
		t.Errorf("FILTER-x intersection expanded must not widen scope, got %v (members=%v)", exD, gD.Members)
	}

	// 情形 3：有 policy-regex-filter 但没有任何动态来源 -> 给出提示警告且不静默丢筛选成员
	rawNoSrc := `[Proxy Group]
G = select, DIRECT, HK-1, policy-regex-filter=HK
[Rule]
FINAL,G
`
	impN, err := ImportFullConfig(rawNoSrc, "surge", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	jwN := strings.Join(impN.Warnings, "\n")
	if !strings.Contains(jwN, "HK") || !strings.Contains(jwN, "筛选条件") {
		t.Errorf("expected warning for filter with no dynamic source: %v", impN.Warnings)
	}
	hasFilterMember := false
	for _, m := range groupMap(impN.Modules)["G"].Members {
		if m == "{{FILTER:HK}}" {
			hasFilterMember = true
		}
	}
	if !hasFilterMember {
		t.Errorf("filter member must be retained rather than dropped silently: %v", groupMap(impN.Modules)["G"].Members)
	}
}
