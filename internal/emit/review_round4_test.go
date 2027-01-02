package emit

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/parser"
	"subconverter/internal/report"
)

func TestR3ImportINIGroupMatrixSourcesOtherFilter(t *testing.T) {
	nodeNames := []string{"HK-1", "JP-1", "HK-SUB"}
	// 被引用组（按官方 include-other-group 语义展开成成员而非嵌套组名）：
	//   A = select, HK-1, JP-1（纯固定成员）
	//   D = select, HK-1, policy-path=...（基础成员 HK-1 + pull 动态成员 {{ALL_NODES}}）
	//   ZZ 不存在 -> 导入时警告并忽略，直接从 G.Members 移除（测试不手动过滤 ZZ）
	for _, ex := range []bool{false, true} {
		for _, src := range []string{"none", "policy-path", "include-all-proxies"} {
			for _, oth := range []string{"none", "static", "dynamic", "missing"} {
				for _, flt := range []bool{false, true} {
					name := fmt.Sprintf("ex=%v/src=%s/oth=%s/flt=%v", ex, src, oth, flt)
					t.Run(name, func(t *testing.T) {
						var toks []string
						toks = append(toks, "select")
						if ex {
							toks = append(toks, "DIRECT")
						}
						switch src {
						case "policy-path":
							toks = append(toks, "policy-path=https://sub.example/nodes")
						case "include-all-proxies":
							toks = append(toks, "include-all-proxies=true")
						}
						switch oth {
						case "static":
							toks = append(toks, "include-other-group=A")
						case "dynamic":
							toks = append(toks, "include-other-group=D")
						case "missing":
							toks = append(toks, "include-other-group=ZZ")
						}
						if flt {
							toks = append(toks, "policy-regex-filter=HK")
						}
						raw := "[Proxy]\nHK-1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\nA = select, HK-1, JP-1\nD = select, HK-1, policy-path=https://sub.example/d\nG = " + strings.Join(toks, ", ") + "\n[Rule]\nFINAL,G\n"

						imp, err := ImportFullConfig(raw, "surge", nodeNames)
						if err != nil {
							t.Fatal(err)
						}
						g, ok := groupMap(imp.Modules)["G"]
						if !ok {
							t.Fatal("group G not imported")
						}
						// 直接断言缺失引用 ZZ 已被移除（不在成员里）
						for _, m := range g.Members {
							if m == "ZZ" || m == "A" || m == "D" {
								t.Errorf("include-other-group should expand members rather than keep nested ref %q: %v", m, g.Members)
							}
						}

						// 期望成员顺序：显式 → include-other-group 展开 → pull 动态成员
						var wantMembers []string
						if ex {
							wantMembers = append(wantMembers, "DIRECT")
						}
						switch oth {
						case "static":
							if flt {
								wantMembers = append(wantMembers, "HK-1")
							} else {
								wantMembers = append(wantMembers, "HK-1", "JP-1")
							}
						case "dynamic":
							if flt {
								wantMembers = append(wantMembers, "HK-1", "{{FILTER:HK}}")
							} else {
								wantMembers = append(wantMembers, "HK-1", "{{ALL_NODES}}")
							}
						}
						if src != "none" || (flt && oth == "none") {
							if flt {
								wantMembers = append(wantMembers, "{{FILTER:HK}}")
							} else {
								wantMembers = append(wantMembers, "{{ALL_NODES}}")
							}
						}
						seenExp := map[string]bool{}
						dedupWant := make([]string, 0, len(wantMembers))
						for _, m := range wantMembers {
							if !seenExp[m] {
								seenExp[m] = true
								dedupWant = append(dedupWant, m)
							}
						}
						wantMembers = dedupWant
						if len(wantMembers) == 0 {
							wantMembers = []string{"{{ALL_NODES}}"}
						}
						if strings.Join(g.Members, "|") != strings.Join(wantMembers, "|") {
							t.Errorf("members = %v, want %v", g.Members, wantMembers)
						}

						jw := strings.Join(imp.Warnings, "\n")
						if oth == "missing" {
							if !strings.Contains(jw, "ZZ") || !strings.Contains(jw, "已忽略该引用") {
								t.Errorf("expected missing group reference warning mentioning ZZ: %v", imp.Warnings)
							}
						}

						exMembers := expandModuleMembers(g.Members, nodeNames, "DIRECT")
						exSet := map[string]bool{}
						for _, m := range exMembers {
							exSet[m] = true
						}
						if ex && !exSet["DIRECT"] {
							t.Errorf("explicit DIRECT lost in expansion: %v", exMembers)
						}
						if src != "none" {
							if flt {
								if !exSet["HK-SUB"] {
									t.Errorf("pull FILTER did not include HK-SUB: %v", exMembers)
								}
							} else {
								for _, n := range nodeNames {
									if !exSet[n] {
										t.Errorf("pull without filter must include %s, got %v", n, exMembers)
									}
								}
							}
						}
					})
				}
			}
		}
	}
}

func TestR3INIVariantsOtherClientsSources(t *testing.T) {
	// QuanX server-tag-regex：pull 为真，即使无 policy-path 也必须拉入匹配节点（核对上一轮连带丢失 pull=true 的修复）
	qx := `[policy]
url-latency-benchmark = QG, DIRECT, server-tag-regex=香港, check-interval=600
[server_local]
[filter_local]
final, QG
`
	impQ, err := ImportFullConfig(qx, "quanx", []string{"香港1", "香港2", "日本1"})
	if err != nil {
		t.Fatal(err)
	}
	gQ := groupMap(impQ.Modules)["QG"]
	if !strings.Contains(strings.Join(gQ.Members, ","), memberFilterPrefix+"香港}}") {
		t.Fatalf("quanx server-tag-regex lost filter member: %+v", gQ.Members)
	}
	exQ := expandModuleMembers(gQ.Members, []string{"香港1", "香港2", "日本1"}, "direct")
	if strings.Join(exQ, "|") != "DIRECT|香港1|香港2" {
		t.Errorf("quanx server-tag-regex expanded = %v, want DIRECT|香港1|香港2", exQ)
	}
	mQ := impQ.Modules
	mQ.PruneRefs = true
	outQ, _, namesQ := ExportQuanXResolvedWithNames([]model.Proxy{ssNode("香港1"), ssNode("香港2"), ssNode("日本1")}, "", ResolveImportedTemplate("quanx", impQ.Settings))
	outQ = ApplyTemplateModules(model.TargetQuanX, outQ, mQ, namesQ, &report.Report{})
	policySec := strings.Split(strings.Split(outQ, "[policy]")[1], "[")[0]
	qLine := ""
	for _, ln := range strings.Split(policySec, "\n") {
		if strings.Contains(ln, "QG") {
			qLine = ln
		}
	}
	if !strings.Contains(qLine, "香港1") || !strings.Contains(qLine, "香港2") || strings.Contains(qLine, "日本1") {
		t.Errorf("quanx QG policy line wrong: %q\nfull:\n%s", qLine, outQ)
	}

	// Surfboard include-all-proxies + policy-regex-filter（无 policy-path）保留 FILTER 成员
	sb := "[Proxy Group]\nS = select, DIRECT, include-all-proxies=true, policy-regex-filter=HK\n[Rule]\nFINAL,S\n"
	impSB, err := ImportFullConfig(sb, "surfboard", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	exSB := expandModuleMembers(groupMap(impSB.Modules)["S"].Members, []string{"HK-1", "JP-1"}, "DIRECT")
	if strings.Join(exSB, "|") != "DIRECT|HK-1" {
		t.Errorf("surfboard include-all + policy-regex-filter expanded = %v, want DIRECT|HK-1", exSB)
	}

	// Loon [Remote Filter] NameRegex 拉取订阅节点与直接组引用共存
	loon := "[Proxy]\n[Remote Filter]\nF = NameRegex, FilterKey = ^HK\n[Proxy Group]\nG = select, DIRECT, F\n[Rule]\nFINAL,G\n[Remote Proxy]\nr = https://sub.example/l\n"
	impL, err := ImportFullConfig(loon, "loon", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	exL := expandModuleMembers(groupMap(impL.Modules)["G"].Members, []string{"HK-1", "JP-1"}, "DIRECT")
	if strings.Join(exL, "|") != "DIRECT|HK-1" {
		t.Errorf("loon NameRegex filter expanded = %v, want DIRECT|HK-1", exL)
	}
}

func TestMihomoSelectURLIntervalOutput(t *testing.T) {
	// select：有 url+interval、只有 url、只有 interval、都没有、只有 tolerance
	mods := TemplateModules{
		Groups: []ModuleGroup{
			{Name: "Both", Type: "select", URL: "http://example.com/204", Interval: 120, Members: []string{"A", "B"}},
			{Name: "OnlyURL", Type: "select", URL: "http://example.com/only-url", Members: []string{"A", "B"}},
			{Name: "OnlyInterval", Type: "select", Interval: 77, Members: []string{"A", "B"}},
			{Name: "Neither", Type: "select", Tolerance: 50, Members: []string{"A", "B"}},
			{Name: "UT", Type: "url-test", Members: []string{"A", "B"}},
		},
	}
	base := "proxies: []\nproxy-groups: []\nrules: [MATCH,DIRECT]\n"
	out := applyMihomoModules(base, mods, []string{"A", "B"}, &report.Report{})
	var doc struct {
		Groups []map[string]any `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	byName := map[string]map[string]any{}
	for _, g := range doc.Groups {
		byName[g["name"].(string)] = g
	}
	if byName["Both"]["url"] != "http://example.com/204" || byName["Both"]["interval"] != 120 {
		t.Errorf("Both select missing url/interval: %+v", byName["Both"])
	}
	if _, hasTol := byName["Both"]["tolerance"]; hasTol {
		t.Errorf("tolerance must not be output on select: %+v", byName["Both"])
	}
	if byName["OnlyURL"]["url"] != "http://example.com/only-url" {
		t.Errorf("OnlyURL select missing url: %+v", byName["OnlyURL"])
	}
	if _, hasIv := byName["OnlyURL"]["interval"]; hasIv {
		t.Errorf("OnlyURL select must not gain default interval: %+v", byName["OnlyURL"])
	}
	if byName["OnlyInterval"]["interval"] != 77 {
		t.Errorf("OnlyInterval select missing interval: %+v", byName["OnlyInterval"])
	}
	if _, hasURL := byName["OnlyInterval"]["url"]; hasURL {
		t.Errorf("OnlyInterval select must not gain default url: %+v", byName["OnlyInterval"])
	}
	if _, hasURL := byName["Neither"]["url"]; hasURL {
		t.Errorf("Neither select must not gain url: %+v", byName["Neither"])
	}
	if _, hasIv := byName["Neither"]["interval"]; hasIv {
		t.Errorf("Neither select must not gain default 300 interval: %+v", byName["Neither"])
	}
	if _, hasTol := byName["Neither"]["tolerance"]; hasTol {
		t.Errorf("tolerance belongs only to url-test: %+v", byName["Neither"])
	}
	// url-test 缺省补默认的行为保持不变（第 2 项只汇报不改）
	if byName["UT"]["interval"] != 300 || byName["UT"]["url"] != "http://www.gstatic.com/generate_204" {
		t.Errorf("url-test default behavior unexpectedly changed: %+v", byName["UT"])
	}
}

func TestBuiltinMihomoSelectUnchangedNoURLInterval(t *testing.T) {
	for _, tmpl := range []string{"balanced", "minimal", "region", "whitelist"} {
		mods, err := ExtractTemplateModules("mihomo", tmpl)
		if err != nil {
			t.Fatal(err)
		}
		rt, ok := ResolveTemplateFor("mihomo", tmpl)
		if !ok {
			t.Fatalf("template %s not found", tmpl)
		}
		nodes := []model.Proxy{ssNode("N1"), ssNode("N2")}
		out, _, err := ExportMihomoWithModules(nodes, rt, mods)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Groups []map[string]any `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatal(err)
		}
		selectCount := 0
		for _, g := range doc.Groups {
			if g["type"] == "select" {
				selectCount++
				if _, has := g["url"]; has {
					t.Errorf("%s builtin select group %v gained url", tmpl, g["name"])
				}
				if _, has := g["interval"]; has {
					t.Errorf("%s builtin select group %v gained interval", tmpl, g["name"])
				}
			}
		}
		if selectCount == 0 {
			t.Errorf("%s expected at least one builtin select group", tmpl)
		}
	}
}

func TestManualSelectOtherClientsIgnoredURLIntervalWarnings(t *testing.T) {
	// Surge / Surfboard / Loon：select 带 url/interval 合并警告；不带则不警告；url-test 写 url/interval 也不触发该警告
	surge := `[Proxy Group]
S1 = select, HK-1, url=http://u.example/1, interval=120
S2 = select, HK-1, url=http://u.example/2
UT = url-test, HK-1, url=http://u.example/ut, interval=100
[Rule]
FINAL,S1
`
	imp, err := ImportFullConfig(surge, "surge", []string{"HK-1"})
	if err != nil {
		t.Fatal(err)
	}
	countNetWarn := 0
	foundNamesInWarn := false
	for _, w := range imp.Warnings {
		if strings.Contains(w, "url/interval 参数") {
			countNetWarn++
			if strings.Contains(w, "S1") && strings.Contains(w, "S2") && !strings.Contains(w, "UT") {
				foundNamesInWarn = true
			}
		}
	}
	if countNetWarn != 1 || !foundNamesInWarn {
		t.Errorf("expected one merged warning with S1/S2 only, got %d: %v", countNetWarn, imp.Warnings)
	}
	// 验证渲染出的 select 行不带 url/interval（被忽略而不写入）
	mods := imp.Modules
	mods.PruneRefs = true
	out, _, names := ExportSurgeResolvedWithNames([]model.Proxy{ssNode("HK-1")}, model.SurgeVer6, "", ResolveImportedTemplate("surge", imp.Settings))
	out = ApplyTemplateModules(model.TargetSurge, out, mods, names, &report.Report{})
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "S1 = select,") {
			if strings.Contains(ln, "url=") || strings.Contains(ln, "interval=") {
				t.Errorf("surge select output must not contain url/interval: %s", ln)
			}
		}
		if strings.HasPrefix(ln, "UT = url-test,") && !strings.Contains(ln, "url=http://u.example/ut") {
			t.Errorf("surge url-test url/interval must still be output: %s", ln)
		}
	}

	// 没有写 url/interval 的 select 不警告
	clean, err := ImportFullConfig("[Proxy Group]\nS = select, DIRECT\n[Rule]\nFINAL,S\n", "loon", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range clean.Warnings {
		if strings.Contains(w, "url/interval 参数") {
			t.Errorf("select without url/interval should not warn: %s", w)
		}
	}

	// QuanX static (select) 写了 url/check-interval 给出合并警告
	qx := "[policy]\nstatic = Q1, direct, url=http://u.example, check-interval=120\n[server_local]\n[filter_local]\nfinal, Q1\n"
	impQ, err := ImportFullConfig(qx, "quanx", nil)
	if err != nil {
		t.Fatal(err)
	}
	qWarn := false
	for _, w := range impQ.Warnings {
		if strings.Contains(w, "Q1") && strings.Contains(w, "url/interval 参数") {
			qWarn = true
		}
	}
	if !qWarn {
		t.Errorf("expected quanx select url/interval warning: %v", impQ.Warnings)
	}

	// sing-box selector 带 url/interval 合并警告且不输出
	sbRaw := `{
  "outbounds": [
    {"type":"direct","tag":"d"},
    {"type":"selector","tag":"SB1","outbounds":["d"],"url":"http://x","interval":"10m"},
    {"type":"selector","tag":"SB2","outbounds":["d"],"interval":300},
    {"type":"selector","tag":"CleanSel","outbounds":["d"]}
  ],
  "route":{"final":"SB1"}
}`
	impSB, err := ImportFullConfig(sbRaw, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	sbWarnCount := 0
	for _, w := range impSB.Warnings {
		if strings.Contains(w, "selector") && strings.Contains(w, "url/interval") {
			sbWarnCount++
			if !strings.Contains(w, "SB1") || !strings.Contains(w, "SB2") || strings.Contains(w, "CleanSel") {
				t.Errorf("singbox selector warning names wrong: %s", w)
			}
		}
	}
	if sbWarnCount != 1 {
		t.Errorf("expected one merged sing-box selector warning, got %d: %v", sbWarnCount, impSB.Warnings)
	}
}

func TestNegativeLookaheadTruthTableAndRejectUnsupported(t *testing.T) {
	nodes := []string{"West-HK", "HK-First", "West-US", "Bad-Node", "HK-1"}
	// 期望匹配集合表（按原正则真实语义）
	wantSets := map[string][]string{
		`^(?!.*Bad|HK).*$`:    {"West-HK", "West-US"},
		`^(?!.*Bad|HK).*`:     {"West-HK", "West-US"},
		`^(?!HK).*$`:          {"West-HK", "West-US", "Bad-Node"},
		`^(?!HK).*`:           {"West-HK", "West-US", "Bad-Node"},
		`^((?!HK).)*$`:        {"West-US", "Bad-Node"},
		`(?i)^(?!.*hk).*$`:    {"West-US", "Bad-Node"},
		`(?i)^((?!hk).)*$`:    {"West-US", "Bad-Node"},
		`^(?!.*[(]Bad[)]).*$`: nodes,
	}
	for pat, wantNames := range wantSets {
		m := compileModuleFilter(pat)
		if m == nil {
			t.Errorf("compileModuleFilter(%q) returned nil, expected convertible", pat)
			continue
		}
		wantSet := map[string]bool{}
		for _, n := range wantNames {
			wantSet[n] = true
		}
		for _, n := range nodes {
			if got := m.MatchString(n); got != wantSet[n] {
				t.Errorf("pattern %q on node %q = %v, want %v", pat, n, got, wantSet[n])
			}
		}
	}

	// 不可证明等价或不支持的写法：compileModuleFilter 为 nil，导入时走“不支持”分支给含原表达式的警告
	badForms := []string{
		`(?!.*HK).*$`,         // 无 ^
		`^((?!HK).)*`,         // 无 $
		`((?!HK).)*$`,         // 无 ^
		`^(?!.*(?!x)y).*$`,    // X 内再含环视
		`^(?!.*(unclosed).*$`, // X 内括号不配平
		`^(?!.*(?=x)y).*$`,    // X 内正向前瞻
		`^(?!x)foo`,           // 尾部不是 .* 或 .*$
	}
	for _, pat := range badForms {
		if compileModuleFilter(pat) != nil {
			t.Errorf("compileModuleFilter(%q) must return nil (unsupported)", pat)
		}
		raw := "proxy-groups:\n  - {name: G, type: select, use: [sub], filter: '" + strings.ReplaceAll(pat, "'", "''") + "'}\nproxy-providers:\n  sub: {type: http, url: 'https://sub.example/s'}\nrules:\n  - MATCH,G\n"
		imp, err := ImportFullConfig(raw, "mihomo", []string{"HK-1", "West-US"})
		if err != nil {
			t.Fatalf("import %q err: %v", pat, err)
		}
		jw := strings.Join(imp.Warnings, "\n")
		cleanedPat := cleanWarnExpr(pat)
		if !strings.Contains(jw, cleanedPat) || !strings.Contains(jw, "不支持") {
			t.Errorf("expected unsupported warning with original expression for %q, warnings: %v", pat, imp.Warnings)
		}
	}
}

func TestIncludeOtherGroupOfficialSemanticsAndNoCollapse(t *testing.T) {
	nodeNames := []string{"HK-1", "JP-1", "Expire-1", "HK-OTHER"}

	// 1) 基本展开：G 是 load-balance，include A -> [DIRECT, HK-1, JP-1]，不含嵌套组名 A
	raw1 := `[Proxy Group]
A = select, HK-1, JP-1
G = load-balance, DIRECT, include-other-group=A
[Rule]
FINAL,G
`
	imp1, err := ImportFullConfig(raw1, "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	g1 := groupMap(imp1.Modules)["G"]
	if strings.Join(g1.Members, "|") != "DIRECT|HK-1|JP-1" {
		t.Errorf("include A without filter members = %v, want [DIRECT HK-1 JP-1]", g1.Members)
	}

	// 2) A 带 hidden/icon-url 非成员参数：不误判为动态，静态精确筛选且不混入范围外 HK-OTHER
	raw2 := `[Proxy Group]
A = select, HK-1, JP-1, hidden=true, icon-url=https://i.example/a.png
G = select, include-other-group=A, policy-regex-filter=HK
[Rule]
FINAL,G
`
	imp2, err := ImportFullConfig(raw2, "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	g2 := groupMap(imp2.Modules)["G"]
	if strings.Join(g2.Members, "|") != "HK-1" {
		t.Errorf("A with non-member params should filter statically to [HK-1], got %v", g2.Members)
	}
	ex2 := expandModuleMembers(g2.Members, nodeNames, "DIRECT")
	if strings.Join(ex2, "|") != "HK-1" {
		t.Errorf("filter result must not include out-of-scope HK-OTHER: %v", ex2)
	}

	// 3) 不收拢测试：include-other-group / policy-regex-filter 产生的成员恰好与原节点顺序一致且占满全集，也不得收拢；纯手写组仍收拢
	rawNoCol := `[Proxy Group]
A = select, HK-1, JP-1, Expire-1, HK-OTHER
G = select, include-other-group=A
F = select, policy-path=https://sub.example/n, policy-regex-filter=^(HK-1|JP-1)$
H = select, HK-1, JP-1, Expire-1, HK-OTHER
[Rule]
FINAL,G
`
	// F 的 filter 静态? F 有 pull 所以动态；用 include A 加 filter `^(HK-1|JP-1)$` 再补一个固定成员例子：
	rawNoCol2 := `[Proxy Group]
A = select, N1, N2
G = select, include-other-group=A, policy-regex-filter=N
H = select, N1, N2
[Rule]
FINAL,G
`
	_ = rawNoCol
	impNC, err := ImportFullConfig(rawNoCol2, "surge", []string{"N1", "N2"})
	if err != nil {
		t.Fatal(err)
	}
	gNC := groupMap(impNC.Modules)["G"]
	if strings.Contains(strings.Join(gNC.Members, ","), "{{ALL_NODES}}") || strings.Contains(strings.Join(gNC.Members, ","), "{{REGION_NODES") {
		t.Errorf("filtered group members must not collapse: %v", gNC.Members)
	}
	exNC := expandModuleMembers(gNC.Members, []string{"N1", "N2", "JP-OTHER"}, "DIRECT")
	for _, m := range exNC {
		if m == "JP-OTHER" {
			t.Errorf("collapsed group mixed in outside node JP-OTHER: %v", exNC)
		}
	}
	hNC := groupMap(impNC.Modules)["H"]
	// 纯手写全集成员组 H 保持原有收拢行为（无 filter/include 时仍收拢）
	if len(hNC.Members) != 1 || hNC.Members[0] != "{{ALL_NODES}}" {
		t.Errorf("pure handwritten full-list group should still collapse as before: %v", hNC.Members)
	}

	// 4) 引用顺序先于定义、缺失引用忽略、循环引用忽略
	rawOrder := `[Proxy Group]
G = select, include-other-group=A, include-other-group=ZZ
H = select, include-other-group=I1
I1 = select, include-other-group=I2
I2 = select, include-other-group=H
A = select, HK-1, JP-1
[Rule]
FINAL,G
`
	impOrd, err := ImportFullConfig(rawOrder, "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	gg := groupMap(impOrd.Modules)["G"]
	if strings.Join(gg.Members, "|") != "HK-1|JP-1" {
		t.Errorf("forward include-other-group A expanded wrong or missing ZZ not removed: %v", gg.Members)
	}
	jw := strings.Join(impOrd.Warnings, "\n")
	if !strings.Contains(jw, "ZZ") || !strings.Contains(jw, "循环引用") {
		t.Errorf("expected warnings for missing ZZ and cyclic I1/I2/H: %v", impOrd.Warnings)
	}
	gh := groupMap(impOrd.Modules)["H"]
	if len(gh.Members) == 0 {
		t.Logf("H members after ignoring cyclic ref = %v (non-empty from I1 or empty fallback)", gh.Members)
	}
}

func TestSingBoxNodeNamedREJECTFinalPreservedAndCoreChecked(t *testing.T) {
	cases := map[string]string{
		"explicit_final_to_node_REJECT": `{
  "outbounds": [
    {"type":"shadowsocks","tag":"REJECT","server":"1.1.1.1","server_port":8388,"method":"aes-128-gcm","password":"pw"},
    {"type":"shadowsocks","tag":"n2","server":"1.1.1.2","server_port":8388,"method":"aes-128-gcm","password":"pw2"},
    {"type":"direct","tag":"direct-out"}
  ],
  "route": {
    "rules": [
      {"domain":"to-node.example","action":"route","outbound":"REJECT"},
      {"domain":"reject-action.example","action":"reject"},
      {"domain":"via-group.example","outbound":"REJECT","type":"default"}
    ],
    "final": "REJECT"
  }
}`,
		"omitted_final_first_is_node_REJECT": `{
  "outbounds": [
    {"type":"shadowsocks","tag":"REJECT","server":"1.1.1.1","server_port":8388,"method":"aes-128-gcm","password":"pw"},
    {"type":"shadowsocks","tag":"n2","server":"1.1.1.2","server_port":8388,"method":"aes-128-gcm","password":"pw2"},
    {"type":"direct","tag":"direct-out"}
  ],
  "route": {"rules": [{"domain":"to-node.example","action":"route","outbound":"REJECT"},{"domain":"reject-action.example","action":"reject"}]}
}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			pr := parser.ParseSubscription(raw)
			names := make([]string, 0, len(pr.Nodes))
			for _, n := range pr.Nodes {
				names = append(names, n.Name)
			}
			imp, err := ImportFullConfig(raw, "singbox", names)
			if err != nil {
				t.Fatal(err)
			}
			var bridge string
			for _, g := range imp.Modules.Groups {
				if strings.HasPrefix(g.Name, "REJECT-node") {
					bridge = g.Name
					if strings.Join(g.Members, "|") != "REJECT" {
						t.Errorf("bridge group members = %v, want [REJECT]", g.Members)
					}
				}
			}
			if bridge == "" {
				t.Fatalf("bridge group not created: %+v", imp.Modules.Groups)
			}
			lastRule := imp.Modules.Rules[len(imp.Modules.Rules)-1]
			if lastRule.Type != "MATCH" || lastRule.Policy != bridge {
				t.Errorf("MATCH rule for final should point to bridge group %s, got %+v", bridge, lastRule)
			}
			mods := imp.Modules
			mods.PruneRefs = true
			// 合并含原名 REJECT 的真实节点（pr.Nodes 来自 parser，包含节点 REJECT）
			out, _, err := ExportSingBoxWithModules(pr.Nodes, ResolveImportedTemplate("singbox", imp.Settings), mods)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatal(err)
			}
			if fin := doc["route"].(map[string]any)["final"]; fin != bridge {
				t.Errorf("route.final = %v, want bridge %s\n%s", fin, bridge, out)
			}
			bObs := sbFindOutbound(doc, bridge)
			if bObs == nil || bObs["type"] != "selector" {
				t.Fatalf("bridge outbound missing or not selector: %+v", bObs)
			}
			nREJECT := sbFindOutbound(doc, "REJECT")
			if nREJECT == nil || nREJECT["type"] != "shadowsocks" {
				t.Fatalf("node outbound REJECT missing or changed type: %+v", nREJECT)
			}
			// 普通 route 到 REJECT 的规则仍是 route 且指向 REJECT；action=reject 的规则仍保持 reject
			rRoute := sbRuleByDomain(doc, "to-node.example")
			rRej := sbRuleByDomain(doc, "reject-action.example")
			if rRoute == nil || rRej == nil {
				t.Fatalf("expected both route and reject rules present in output, got rRoute=%v rRej=%v\n%s", rRoute, rRej, out)
			}
			if rRoute["action"] == "reject" || rRoute["outbound"] != "REJECT" {
				t.Errorf("route rule to node REJECT changed: %+v", rRoute)
			}
			if rRej["action"] != "reject" {
				t.Errorf("reject action rule changed: %+v", rRej)
			}
			sbCheckBin(t, out)
		})
	}
}

func TestSingBoxGroupNamedREJECTUnchanged(t *testing.T) {
	raw := `{
  "outbounds": [
    {"type":"direct","tag":"d"},
    {"type":"selector","tag":"REJECT","outbounds":["d"]},
    {"type":"selector","tag":"Other","outbounds":["d","REJECT"]}
  ],
  "route": {
    "rules": [
      {"domain":"group.example","outbound":"REJECT"},
      {"domain":"direct-group.example","action":"route","outbound":"REJECT"}
    ],
    "final": "REJECT"
  }
}`
	imp, err := ImportFullConfig(raw, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range imp.Modules.Groups {
		if strings.HasPrefix(g.Name, "REJECT-node") {
			t.Errorf("selector group REJECT should not trigger node bridge group: %s", g.Name)
		}
	}
	mods := imp.Modules
	mods.PruneRefs = true
	out, _, err := ExportSingBoxWithModules(nil, ResolveImportedTemplate("singbox", imp.Settings), mods)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["route"].(map[string]any)["final"] != "REJECT" {
		t.Errorf("final should still reference selector group REJECT: %s", out)
	}
	for _, domain := range []string{"group.example", "direct-group.example"} {
		if r := sbRuleByDomain(doc, domain); r == nil || r["action"] == "reject" || r["outbound"] != "REJECT" {
			t.Errorf("route rule to selector group REJECT changed: %+v", r)
		}
	}
	sbCheckBin(t, out)
}

func TestR6UnsupportedIncludeFilterKeepsAllRefMembersAndWarnsOnce(t *testing.T) {
	// 1) 不支持筛选 + 静态引用组 + 有显式 DIRECT：保留 A 全部成员 [HK-1, JP-1]，精确警告一次含组名和原表达式
	raw1 := "[Proxy]\nHK-1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\nA = select, HK-1, JP-1\nG = select, DIRECT, include-other-group=A, policy-regex-filter=(?=HK).*\n[Rule]\nFINAL,G\n"
	imp1, err := ImportFullConfig(raw1, "surge", []string{"HK-1", "JP-1", "HK-SUB"})
	if err != nil {
		t.Fatal(err)
	}
	g1 := groupMap(imp1.Modules)["G"]
	if strings.Join(g1.Members, "|") != "DIRECT|HK-1|JP-1" {
		t.Errorf("G members = %v, want [DIRECT HK-1 JP-1]", g1.Members)
	}
	cnt1 := 0
	for _, w := range imp1.Warnings {
		if strings.Contains(w, "(?HK)") || strings.Contains(w, "(?=HK).*") {
			cnt1++
			if !strings.Contains(w, "G") || !strings.Contains(w, "A") {
				t.Errorf("warning missing group names: %s", w)
			}
		}
	}
	if cnt1 != 1 {
		t.Errorf("expected exactly 1 unsupported-filter warning, got %d: %v", cnt1, imp1.Warnings)
	}
	ex1 := expandModuleMembers(g1.Members, []string{"HK-1", "JP-1", "HK-SUB"}, "DIRECT")
	if strings.Join(ex1, "|") != "DIRECT|HK-1|JP-1" {
		// 未扩大到 A 之外的 HK-SUB
		t.Errorf("must not widen beyond A's members: %v", ex1)
	}

	// 2) 不支持筛选 + 引用组含 {{ALL_NODES}}（无显式无 pull）：保留 A 的 {{ALL_NODES}}，不误触发“没有可用成员”
	raw2 := "[Proxy Group]\nA = select, include-all-proxies=true\nG = select, include-other-group=A, policy-regex-filter=(?=HK).*\n[Rule]\nFINAL,G\n"
	imp2, err := ImportFullConfig(raw2, "surge", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	g2 := groupMap(imp2.Modules)["G"]
	if strings.Join(g2.Members, "|") != "{{ALL_NODES}}" {
		t.Errorf("G members = %v, want [{{ALL_NODES}}]", g2.Members)
	}
	w2 := strings.Join(imp2.Warnings, "\n")
	if strings.Contains(w2, "没有可用成员") {
		t.Errorf("non-empty ref members must not trigger empty-group fallback: %v", imp2.Warnings)
	}
	cnt2 := strings.Count(w2, "(?=HK).*")
	if cnt2 != 1 {
		t.Errorf("expected original expression appear exactly once, got %d in: %v", cnt2, imp2.Warnings)
	}

	// 3) 多条筛选为并集：一条可编译一条不可编译 -> 仍走保留全部引用组成员分支
	raw3 := "[Proxy]\n[Proxy Group]\nA = select, HK-1, JP-1\nG = select, include-other-group=A, policy-regex-filter=HK, policy-regex-filter=(?<=HK).*\n[Rule]\nFINAL,G\n"
	imp3, err := ImportFullConfig(raw3, "surge", []string{"HK-1", "JP-1", "JP-2"})
	if err != nil {
		t.Fatal(err)
	}
	g3 := groupMap(imp3.Modules)["G"]
	if strings.Join(g3.Members, "|") != "HK-1|JP-1" {
		t.Errorf("union with one uncompilable filter should keep all ref members, got %v", g3.Members)
	}

	// 4) 组同时有 pull 来源时 nodeFilterMembers 已警告一次，不重复警告
	raw4 := "[Proxy]\nHK-1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\nA = select, HK-1, JP-1\nG = select, policy-path=https://sub.example/n, include-other-group=A, policy-regex-filter=(?=HK).*\n[Rule]\nFINAL,G\n"
	imp4, err := ImportFullConfig(raw4, "surge", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	g4 := groupMap(imp4.Modules)["G"]
	if strings.Join(g4.Members, "|") != "HK-1|JP-1|{{ALL_NODES}}" {
		t.Errorf("with pull fallback nodeFilterMembers returns ALL_NODES, members = %v", g4.Members)
	}
	cnt4 := 0
	for _, w := range imp4.Warnings {
		if strings.Contains(w, "(?=HK).*") {
			cnt4++
		}
	}
	if cnt4 != 1 {
		t.Errorf("pull + include must warn only once for same expression, got %d: %v", cnt4, imp4.Warnings)
	}
}

func TestR6IncludeExpandedSelfNameRemovedButExplicitKept(t *testing.T) {
	// A 显式成员含 G（对 A 而言是手写显式引用，对展开进 G 的结果则含自名）
	raw := "[Proxy]\nHK-1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\nA = select, G, HK-1\nG = select, JP-1, include-other-group=A\n[Rule]\nFINAL,G\n"
	imp, err := ImportFullConfig(raw, "surge", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	g := groupMap(imp.Modules)["G"]
	if strings.Join(g.Members, "|") != "JP-1|HK-1" {
		t.Errorf("G members should drop self name from included members and keep explicit JP-1: %v", g.Members)
	}
	// A 自己的手写显式成员不动
	a := groupMap(imp.Modules)["A"]
	if strings.Join(a.Members, "|") != "G|HK-1" {
		t.Errorf("A explicit handwritten members must not be modified: %v", a.Members)
	}
	selfWarn := 0
	for _, w := range imp.Warnings {
		if strings.Contains(w, "自引用") {
			selfWarn++
		}
	}
	if selfWarn != 1 {
		t.Errorf("expected exactly one self-member warning, got %d: %v", selfWarn, imp.Warnings)
	}
}

func TestR6BridgeGroupOnlyWhenFinalIsREJECT(t *testing.T) {
	node := `{"type":"shadowsocks","tag":"REJECT","server":"1.1.1.1","server_port":1,"method":"aes-128-gcm","password":"p"}`
	grp := `{"type":"selector","tag":"Grp","outbounds":["REJECT"]}`
	// final 指向 Grp：不应产生多余的 REJECT-node 桥接组，也无桥接警告
	rawGrp := `{"outbounds":[` + grp + `,` + node + `],"route":{"final":"Grp","rules":[{"domain":"a","action":"route","outbound":"Grp"}]}}`
	c1, err := ImportFullConfig(rawGrp, "singbox", []string{"REJECT"})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range c1.Modules.Groups {
		if strings.HasPrefix(g.Name, "REJECT-node") {
			t.Errorf("unexpected bridge group created when final is Grp: %+v", g)
		}
	}
	for _, w := range c1.Warnings {
		if strings.Contains(w, "REJECT-node") || strings.Contains(w, "已新增手动选择组") {
			t.Errorf("unexpected bridge warning when final is Grp: %s", w)
		}
	}

	// final 指向 REJECT：建桥接组并让 final 指向桥接组
	rawR := `{"outbounds":[` + grp + `,` + node + `],"route":{"final":"REJECT","rules":[{"domain":"a","action":"route","outbound":"Grp"}]}}`
	c2, err := ImportFullConfig(rawR, "singbox", []string{"REJECT"})
	if err != nil {
		t.Fatal(err)
	}
	foundBridge := false
	for _, g := range c2.Modules.Groups {
		if strings.HasPrefix(g.Name, "REJECT-node") && strings.Join(g.Members, "|") == "REJECT" {
			foundBridge = true
		}
	}
	if !foundBridge {
		t.Errorf("expected bridge group for final=REJECT: %+v", c2.Modules.Groups)
	}
	mods := c2.Modules
	mods.PruneRefs = true
	out, _, err := ExportSingBoxWithModules(nil, ResolveImportedTemplate("singbox", c2.Settings), mods)
	if err != nil {
		t.Fatal(err)
	}
	sbCheckBin(t, out)
}
