package emit

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"subconverter/internal/parser"
)

func TestR5NegLookaheadEndAnchorTruthTable(t *testing.T) {
	nodes := []string{"West-HK", "West-US", "Bad-Node", "Bad", "HK", "", "xBad", "HK-Premium"}
	expected := map[string][]bool{
		`^((?!Bad|$).)*$`: {true, true, false, false, true, true, false, true},
		`^((?!HK$).)*$`:   {false, true, true, true, false, true, true, true},
		`^((?!HK).)*$`:    {false, true, true, true, false, true, true, false},
		`^(?!Bad|$).*$`:   {true, true, false, false, true, false, true, true},
		`^(?!HK$).*$`:     {true, true, true, true, false, true, true, true},
	}
	for pat, wants := range expected {
		m := compileModuleFilter(pat)
		if m == nil {
			t.Errorf("compileModuleFilter(%q) = nil, expected convertible", pat)
			continue
		}
		for i, n := range nodes {
			if got := m.MatchString(n); got != wants[i] {
				t.Errorf("pattern %q on %q = %v, want %v (node truth)", pat, n, got, wants[i])
			}
		}
	}
}

func TestR5IncludeDynamicFilterIntersectionAndFallback(t *testing.T) {
	nodeNames := []string{"HK-Premium", "HK-Normal", "JP-Premium"}

	rawA := `[Proxy Group]
A = select, include-all-proxies=true, policy-regex-filter=^HK
G = select, include-other-group=A, policy-regex-filter=Premium
[Rule]
FINAL,G
`
	impA, err := ImportFullConfig(rawA, "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	gA := groupMap(impA.Modules)["G"]
	if strings.Join(gA.Members, "|") != "HK-Premium" {
		t.Errorf("a intersection members = %v, want [HK-Premium]", gA.Members)
	}
	exA := expandModuleMembers(gA.Members, []string{"HK-Premium", "JP-Premium", "JP-OTHER"}, "DIRECT")
	if strings.Join(exA, "|") != "HK-Premium" {
		t.Errorf("a expanded must only have HK-Premium, got %v", exA)
	}
	wA := strings.Join(impA.Warnings, "\n")
	if !strings.Contains(wA, "^HK") || !strings.Contains(wA, "Premium") || !strings.Contains(wA, "只含当前已知节点") {
		t.Errorf("a warning missing both expressions or known-nodes note: %v", impA.Warnings)
	}

	mkG := func(gLine string) string {
		return "[Proxy Group]\nA = select, include-all-proxies=true, policy-regex-filter=^HK\n" + gLine + "\n[Rule]\nFINAL,G\n"
	}
	impB1, err := ImportFullConfig(mkG("G = select, include-other-group=A, policy-regex-filter=^JP"), "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	gB1 := groupMap(impB1.Modules)["G"]
	if strings.Join(gB1.Members, "|") != "A" {
		t.Errorf("b1 empty intersection without DIRECT should reference A, got %v", gB1.Members)
	}
	wB1 := strings.Join(impB1.Warnings, "\n")
	if !strings.Contains(wB1, "筛选未能应用") || !strings.Contains(wB1, "A") {
		t.Errorf("b1 warning should explain filter not applied and scope limited to A: %v", impB1.Warnings)
	}
	exB1 := expandModuleMembers(gB1.Members, nodeNames, "DIRECT")
	if strings.Contains(strings.Join(exB1, "|"), "JP-Premium") {
		t.Errorf("b1 referencing A should still stay within A's HK scope, got %v", exB1)
	}

	impB2, err := ImportFullConfig(mkG("G = select, DIRECT, include-other-group=A, policy-regex-filter=^JP"), "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	gB2 := groupMap(impB2.Modules)["G"]
	if strings.Join(gB2.Members, "|") != "DIRECT|A" {
		t.Errorf("b2 empty intersection with DIRECT should be [DIRECT A], got %v", gB2.Members)
	}

	rawC := `[Proxy Group]
A = select, HK-1, JP-1
G1 = select, include-other-group=A, policy-regex-filter=^ZZ
G2 = select, DIRECT, include-other-group=A, policy-regex-filter=^ZZ
[Rule]
FINAL,G1
`
	impC, err := ImportFullConfig(rawC, "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	gmC := groupMap(impC.Modules)
	if strings.Join(gmC["G1"].Members, "|") != "A" {
		t.Errorf("c G1 (no other members) should reference A instead of ALL_NODES, got %v", gmC["G1"].Members)
	}
	if strings.Join(gmC["G2"].Members, "|") != "DIRECT" {
		t.Errorf("c G2 (has DIRECT) should just filter members, got %v", gmC["G2"].Members)
	}

	rawD := `[Proxy Group]
A = select, G
G = select, include-other-group=A, policy-regex-filter=^ZZ
[Rule]
FINAL,G
`
	impD, err := ImportFullConfig(rawD, "surge", nodeNames)
	if err != nil {
		t.Fatal(err)
	}
	gD := groupMap(impD.Modules)["G"]
	for _, m := range gD.Members {
		if m == "A" {
			t.Errorf("d fallback must not reference A when A depends on G (cycle), members=%v", gD.Members)
		}
	}
	wD := strings.Join(impD.Warnings, "\n")
	if !strings.Contains(wD, "循环") {
		t.Errorf("d expected cycle warning, got %v", impD.Warnings)
	}
}

func TestR5SingBoxDirectTagREJECTFinal(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"direct_explicit_final", `{"outbounds":[{"type":"direct","tag":"REJECT"},{"type":"direct","tag":"d2"}],"route":{"final":"REJECT"}}`},
		{"direct_omitted_final", `{"outbounds":[{"type":"direct","tag":"REJECT"},{"type":"direct","tag":"d2"}],"route":{}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sbCheckBin(t, tc.raw)
			imp, err := ImportFullConfig(tc.raw, "singbox", nil)
			if err != nil {
				t.Fatal(err)
			}
			var bridge string
			for _, g := range imp.Modules.Groups {
				if strings.HasPrefix(g.Name, "REJECT-node") {
					bridge = g.Name
				}
			}
			if bridge == "" {
				t.Fatal("expected bridge select group for direct outbound tag REJECT")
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
			if doc["route"].(map[string]any)["final"] != bridge {
				t.Errorf("final should point to bridge group %s, got %v", bridge, doc["route"].(map[string]any)["final"])
			}
			b := sbFindOutbound(doc, bridge)
			if b == nil || b["type"] != "selector" {
				t.Fatalf("bridge group missing in output: %+v", b)
			}
			dObs := sbFindOutbound(doc, "REJECT")
			if dObs == nil || dObs["type"] != "direct" {
				t.Fatalf("direct outbound tag REJECT missing/changed: %+v", dObs)
			}
			for _, item := range doc["route"].(map[string]any)["rules"].([]any) {
				if m, ok := item.(map[string]any); ok && m["action"] == "reject" {
					t.Errorf("direct outbound must not become action=reject rule: %+v", m)
				}
			}
			sbCheckBin(t, out)
		})
	}

	rawBlock := `{"outbounds":[{"type":"block","tag":"REJECT"},{"type":"direct","tag":"d2"}],"route":{"final":"REJECT"}}`
	sbCheckBin(t, rawBlock)
	impB, err := ImportFullConfig(rawBlock, "singbox", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range impB.Modules.Groups {
		if strings.HasPrefix(g.Name, "REJECT-node") {
			t.Errorf("block tag REJECT should not create bridge group: %s", g.Name)
		}
	}
	modsB := impB.Modules
	modsB.PruneRefs = true
	outB, _, err := ExportSingBoxWithModules(nil, ResolveImportedTemplate("singbox", impB.Settings), modsB)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(outB, `"action": "reject"`) {
		t.Errorf("block REJECT final should output reject action:\n%s", outB)
	}
	sbCheckBin(t, outB)
}

func TestR5SingBoxEndpointsOnlyImportAndCheck(t *testing.T) {
	compactOmit := `{"log":{"level":"error"},"endpoints":[{"type":"wireguard","tag":"wg-ep","address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"192.0.2.1","port":51820,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"]}]}],"route":{"final":"wg-ep"}}`
	compactEmpty := `{"log":{"level":"error"},"outbounds":[],"endpoints":[{"type":"wireguard","tag":"wg-ep","address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"192.0.2.1","port":51820,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"]}]}],"route":{"final":"wg-ep"}}`
	for _, raw := range []string{compactOmit, compactEmpty} {
		sbCheckBin(t, raw)
		if det := DetectFullConfig(raw); det != "singbox" {
			t.Errorf("DetectFullConfig endpoints-only = %q, want singbox", det)
		}
		imp, err := ImportFullConfig(raw, "singbox", nil)
		if err != nil {
			t.Fatalf("ImportFullConfig endpoints-only rejected: %v", err)
		}
		if imp.Target != "singbox" {
			t.Errorf("import target = %s, want singbox", imp.Target)
		}
		for _, prune := range []bool{false, true} {
			mods := imp.Modules
			mods.PruneRefs = prune
			out, _, err := ExportSingBoxWithModules(nil, ResolveImportedTemplate("singbox", imp.Settings), mods)
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatal(err)
			}
			if doc["route"].(map[string]any)["final"] != "wg-ep" {
				t.Errorf("final not preserved to endpoint wg-ep: %v", doc["route"].(map[string]any)["final"])
			}
			eps, _ := doc["endpoints"].([]any)
			foundEp := false
			for _, e := range eps {
				if m, ok := e.(map[string]any); ok && m["tag"] == "wg-ep" {
					foundEp = true
				}
			}
			if !foundEp {
				t.Errorf("wireguard endpoint wg-ep missing from output endpoints")
			}
			sbCheckBin(t, out)
		}
	}

	for _, bad := range []string{
		`[{"type":"shadowsocks","tag":"s1","server":"1.1.1.1","server_port":8388}]`,
		`{"outbounds":[{"type":"shadowsocks","tag":"s1"}]}`,
		`{"outbounds":[],"route":{}}`,
		`{}`,
		`{"route":{"rules":[]}}`,
		`not json at all`,
	} {
		if det := DetectFullConfig(bad); det != "" {
			t.Errorf("DetectFullConfig(%s) = %s, want empty", bad, det)
		}
		if _, err := ImportFullConfig(bad, "singbox", nil); err == nil {
			t.Errorf("ImportFullConfig(%s) must reject", bad)
		}
	}
}

func TestR7GroupReachesScaleAndExpansionBounded(t *testing.T) {
	// 32 层、每层 3 组的扇出引用拓扑（含 G 共 97 组，在 ImportMaxGroups=100 上限内；若去重/预算失效仍呈 3^32 指数）
	makeTopo := func(gLine string, leafMember string) string {
		var sb strings.Builder
		sb.WriteString("[Proxy]\nHK-1 = trojan, a.example, 443, password=x\n[Proxy Group]\n")
		sb.WriteString(gLine + "\n")
		for l := 0; l < 32; l++ {
			for w := 0; w < 3; w++ {
				nm := fmt.Sprintf("L%dN%d", l, w)
				if l < 31 {
					next := fmt.Sprintf("L%dN0,L%dN1,L%dN2", l+1, l+1, l+1)
					fmt.Fprintf(&sb, "%s = select, include-other-group=\"%s\"\n", nm, next)
				} else {
					fmt.Fprintf(&sb, "%s = select, %s\n", nm, leafMember)
				}
			}
		}
		sb.WriteString("[Rule]\nFINAL,G\n")
		return sb.String()
	}

	// 1) 40 层扇出 + 筛选回退（触发 groupReaches）：2 秒内完成且 G 含顶层组名
	done1 := make(chan *ImportedConfig, 1)
	go func() {
		c, err := ImportFullConfig(makeTopo("G = select, include-other-group=L0N0, policy-regex-filter=ZZZ", "HK-1"), "surge", []string{"HK-1"})
		if err != nil {
			done1 <- nil
			return
		}
		done1 <- c
	}()
	select {
	case c := <-done1:
		if c == nil {
			t.Fatal("32-layer fan-out import failed")
		}
		g := groupMap(c.Modules)["G"]
		foundTop := false
		for _, m := range g.Members {
			if m == "L0N0" {
				foundTop = true
			}
		}
		if !foundTop {
			t.Errorf("expected G members to contain top group name L0N0, got %v", g.Members)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("32-layer fan-out groupReaches import timed out (>2s)")
	}

	// 2) 40 层扇出 include 无筛选：includedOut 保序去重后成员列表大小有界
	done2 := make(chan *ImportedConfig, 1)
	go func() {
		c, err := ImportFullConfig(makeTopo("G = select, include-other-group=L0N0", "HK-1"), "surge", []string{"HK-1"})
		if err != nil {
			done2 <- nil
			return
		}
		done2 <- c
	}()
	select {
	case c := <-done2:
		if c == nil {
			t.Fatal("32-layer no-filter fan-out import failed")
		}
		g := groupMap(c.Modules)["G"]
		if strings.Join(g.Members, "|") != "HK-1" {
			t.Errorf("deduped fan-out members should be [HK-1], got len=%d %v", len(g.Members), g.Members)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("32-layer fan-out include expansion timed out (>2s)")
	}
}

func TestR7EndpointOnlyNoBadLines(t *testing.T) {
	raw := `{"log":{"level":"error"},"endpoints":[{"type":"wireguard","tag":"wg-ep","address":["172.16.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"192.0.2.1","port":51820,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"]}]}],"route":{"final":"wg-ep"}}`
	pr := parser.ParseSubscription(raw)
	if pr.BadLines != 0 {
		t.Errorf("endpoint-only sing-box subscription BadLines = %d, want 0", pr.BadLines)
	}
	imp, err := ImportFullConfig(raw, "singbox", nil)
	if err != nil || imp.Target != "singbox" {
		t.Errorf("ImportFullConfig endpoint-only failed: %v", err)
	}
}
