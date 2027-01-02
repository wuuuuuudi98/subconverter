package emit

import (
	"strings"
	"testing"
)

func TestFilterIncludedDynamicIntersectionNotSyntheticDirect(t *testing.T) {
	// 情形 1：nodeNames 非空但只有 JP-Premium；A 的动态 FILTER 展开为空时被 expandModuleMembers 补的 DIRECT 不能算命中。
	raw := `[Proxy Group]
A = select, include-all-proxies=true, policy-regex-filter=^HK
G = select, include-other-group=A, policy-regex-filter=^DIRECT$
[Rule]
FINAL,G
`
	imp1, err := ImportFullConfig(raw, "surge", []string{"JP-Premium"})
	if err != nil {
		t.Fatal(err)
	}
	g1 := groupMap(imp1.Modules)["G"]
	if strings.Join(g1.Members, "|") != "A" {
		t.Errorf("non-empty nodeNames without DIRECT: G.Members = %v, want [A] (rule b fallback)", g1.Members)
	}
	if !strings.Contains(strings.Join(imp1.Warnings, "\n"), "筛选未能应用") {
		t.Errorf("expected rule b fallback warning containing 筛选未能应用, got: %v", imp1.Warnings)
	}

	// 情形 2：nodeNames 为空 []，同样不能因合成的 DIRECT 而不走规则 b。
	imp2, err := ImportFullConfig(raw, "surge", []string{})
	if err != nil {
		t.Fatal(err)
	}
	g2 := groupMap(imp2.Modules)["G"]
	if strings.Join(g2.Members, "|") != "A" {
		t.Errorf("empty nodeNames: G.Members = %v, want [A]", g2.Members)
	}
	if !strings.Contains(strings.Join(imp2.Warnings, "\n"), "筛选未能应用") {
		t.Errorf("empty nodeNames expected rule b warning, got: %v", imp2.Warnings)
	}

	// 情形 3：nodeNames 里真有名字为 DIRECT 的节点，交集命中它时应正常保留为固定成员（不触发规则 b 引用 A 警告）。
	rawRealDirect := `[Proxy Group]
A = select, policy-path=https://sub.example/a, policy-regex-filter=.*
G = select, include-other-group=A, policy-regex-filter=^DIRECT$
[Rule]
FINAL,G
`
	imp3, err := ImportFullConfig(rawRealDirect, "surge", []string{"DIRECT", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	g3 := groupMap(imp3.Modules)["G"]
	if strings.Join(g3.Members, "|") != "DIRECT" {
		t.Errorf("real node named DIRECT should be kept in intersection as fixed member, got %v", g3.Members)
	}
	if strings.Contains(strings.Join(imp3.Warnings, "\n"), "筛选未能应用") {
		t.Errorf("real DIRECT hit should not emit rule b not-applied warning: %v", imp3.Warnings)
	}
}

func TestImportNoMergeableNodeWarningOnlyWhenAppropriate(t *testing.T) {
	want := "这份配置里没有可合并的节点，保存前请至少添加一个订阅链接或自建节点"
	// 正常含节点的完整配置不应出现该提示
	normal := "proxy-groups:\n  - {name: G, type: select, proxies: [HK]}\nrules:\n  - MATCH,G\n"
	imp, err := ImportFullConfig(normal, "mihomo", []string{"HK"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range imp.Warnings {
		if w == want {
			t.Errorf("config with nodes should not emit no-mergeable-node warning: %v", imp.Warnings)
		}
	}
	// 有 proxy-providers 节点提供者链接但没有直接节点时也不应出现（已有 provider 链接可拉取节点）
	provOnly := "proxy-providers:\n  p:\n    type: http\n    url: 'https://sub.example/list'\nproxy-groups:\n  - {name: G, type: select, use: [p]}\nrules:\n  - MATCH,G\n"
	imp2, err := ImportFullConfig(provOnly, "mihomo", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range imp2.Warnings {
		if w == want {
			t.Errorf("config with provider URL should not emit no-mergeable-node warning: %v", imp2.Warnings)
		}
	}
	// endpoint-only 但有其他来源可合并节点时该提示仍只在导入结果上作为提示出现（已在上面的 HTTP 测试中覆盖）
}

func TestFilterIncludedIntersectionWithNodeNamedDirectNotSyntheticFallback(t *testing.T) {
	// 真实节点里恰好有名字为 DIRECT 的节点，但 A 的筛选是 ^HK，DIRECT 不满足 ^HK：
	// 交集必须为空并走规则 b 引用 A，而不能因为 expandModuleMembers 补了兜底 DIRECT 而误判命中。
	raw := `[Proxy Group]
A = select, include-all-proxies=true, policy-regex-filter=^HK
G = select, include-other-group=A, policy-regex-filter=^DIRECT$
[Rule]
FINAL,G
`
	imp, err := ImportFullConfig(raw, "surge", []string{"DIRECT"})
	if err != nil {
		t.Fatal(err)
	}
	g := groupMap(imp.Modules)["G"]
	if strings.Join(g.Members, "|") != "A" {
		t.Errorf("G.Members = %v, want [A] (empty intersection -> rule b group ref, not synthetic DIRECT)", g.Members)
	}
	jw := strings.Join(imp.Warnings, "\n")
	if !strings.Contains(jw, "筛选未能应用") {
		t.Errorf("expected rule b warning (筛选未能应用), got: %v", imp.Warnings)
	}
	// 哨兵值（\x00）不能出现在成员、警告或渲染输出中
	for _, m := range g.Members {
		if strings.ContainsRune(m, '\x00') {
			t.Errorf("sentinel leaked into members: %q", m)
		}
	}
	if strings.ContainsRune(jw, '\x00') {
		t.Errorf("sentinel leaked into warnings: %q", jw)
	}
	ex := expandModuleMembers(g.Members, []string{"DIRECT", "JP-1"}, "DIRECT")
	for _, m := range ex {
		if strings.ContainsRune(m, '\x00') {
			t.Errorf("sentinel leaked into expanded members: %q", m)
		}
	}
}

func TestFilterIncludedRealDirectSatisfiesBothFiltersKept(t *testing.T) {
	// 对照：真实节点叫 DIRECT，且 A 的动态筛选是 .*（两道筛选都满足），则交集保留 DIRECT。
	raw := `[Proxy Group]
A = select, policy-path=https://sub.example/a, policy-regex-filter=.*
G = select, include-other-group=A, policy-regex-filter=^DIRECT$
[Rule]
FINAL,G
`
	imp, err := ImportFullConfig(raw, "surge", []string{"DIRECT", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	g := groupMap(imp.Modules)["G"]
	if strings.Join(g.Members, "|") != "DIRECT" {
		t.Errorf("real DIRECT satisfying both filters must be kept as fixed member, got %v", g.Members)
	}
}
