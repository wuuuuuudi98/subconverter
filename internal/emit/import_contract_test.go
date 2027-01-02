package emit

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func TestConfigHasProvidersContract(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{"mihomo providers", "proxy-providers:\n  p1:\n    type: http\n    url: https://example.com/s\nproxy-groups:\n  - {name: G, type: select, use: [p1]}\nrules:\n  - MATCH,G\n", true},
		{"mihomo no providers", "proxies: []\nproxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,G\n", false},
		{"loon remote proxy", "[General]\n[Remote Proxy]\nsub = https://example.com/l\n[Proxy Group]\nG = select, sub\n[Rule]\nFINAL,G\n", true},
		{"quanx server remote", "[policy]\nstatic = G, direct\n[server_remote]\nhttps://example.com/q, tag=S, enabled=true\n[filter_local]\nfinal, G\n", true},
		{"quanx disabled server remote", "[policy]\nstatic = G, direct\n[server_remote]\nhttps://example.com/q, tag=S, enabled=false\n[filter_local]\nfinal, G\n", false},
		{"surge policy-path", "[Proxy Group]\nG = select, policy-path=https://example.com/nodes.txt\n[Rule]\nFINAL,G\n", true},
		{"surfboard policy-path spaced", "[Proxy Group]\nG = select, policy-path = https://example.com/nodes.txt\n[Rule]\nFINAL,G\n", true},
		{"surge plain", "[Proxy Group]\nG = select, DIRECT\n[Rule]\nFINAL,G\n", false},
		{"links only", "ss://YWVzLTEyOC1nY206cGFzcw@127.0.0.1:8388#n1\n", false},
		{"bomb safe", "a: &a [*a]\nproxy-providers:\n  p: {type: http, url: 'https://e'}\nproxy-groups:\nrules:\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ConfigHasProviders(c.raw); got != c.want {
				t.Errorf("ConfigHasProviders = %v, want %v", got, c.want)
			}
		})
	}
}

func TestYAMLPrecheckBombsAndCycles(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("b0: &b0 [x,x,x,x,x,x,x,x,x,x]\n")
	for i := 1; i < 12; i++ {
		fmt.Fprintf(&bomb, "b%d: &b%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*b%d,", i-1), 10), ","))
	}
	bomb.WriteString("proxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,G\n")

	selfRef := "s: &s [*s]\nproxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,G\n"
	mergeCycle := "m1: &m1\n  <<: *m2\n  k: 1\nm2: &m2\n  <<: *m1\nproxy-groups:\n  - {name: G, type: select, <<: *m1, proxies: [DIRECT]}\nrules:\n  - MATCH,G\n"
	deep := "deep: " + strings.Repeat("[", 200) + "1" + strings.Repeat("]", 200) + "\nproxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,G\n"
	groupBomb := "proxy-groups:\n  - {name: G, type: select, proxies: [*g]}\n  - &g {name: G2, type: select, proxies: [*g]}\nrules:\n  - MATCH,G\n"

	cases := map[string]string{"bomb": bomb.String(), "self_ref": selfRef, "merge_cycle": mergeCycle, "deep": deep, "group_cycle": groupBomb}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				defer func() {
					if r := recover(); r != nil {
						done <- fmt.Errorf("panic: %v", r)
					}
				}()
				_, err := ImportFullConfig(raw, "", nil)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("hostile YAML accepted")
				}
				if strings.Contains(err.Error(), "yaml:") || strings.Contains(err.Error(), "panic:") {
					t.Fatalf("leaky or panicky error: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("ImportFullConfig timed out on hostile YAML")
			}
			if _, err := CleanImportedSettings("mihomo", raw); err == nil {
				t.Error("CleanImportedSettings accepted hostile YAML")
			}
		})
	}

	// sanitizeMihomoYAMLChains 也不能在炸弹/循环上崩溃或耗尽内存。
	for _, raw := range []string{bomb.String(), mergeCycle} {
		_ = sanitizeMihomoYAMLChains(raw, nil)
	}

	// 深层代理链节点引用的自引用别名也必须失败关闭。
	if _, err := CleanGroupExtra("mihomo", "x: &s [*s]\nicon: i"); err == nil {
		t.Fatal("Extra self-ref alias accepted")
	}
	if _, err := CleanGroupExtra("mihomo", "x: "+strings.Repeat("{a: ", 100)+"1"+strings.Repeat("}", 100)); err == nil {
		t.Fatal("Extra deep nesting accepted")
	}
}

func TestCleanGroupExtraValidation(t *testing.T) {
	mExtra, err := CleanGroupExtra("mihomo", "icon: https://i.example/x.png\nhidden: true\nstrategy: round-robin\nexclude-type: Direct")
	if err != nil || !strings.Contains(mExtra, "icon: https://i.example/x.png") || !strings.Contains(mExtra, "exclude-type: Direct") {
		t.Fatalf("mihomo extra = %q, %v", mExtra, err)
	}
	for _, bad := range []string{
		"name: H\nicon: i", "type: select", "url: http://x", "interval: 300", "tolerance: 50", "proxies: [a]",
		"use: [u]", "include-all: true", "include-all-proxies: true", "filter: HK", "exclude-filter: CN",
		"include-all-custom: true",
		"- just-a-list", "plainstring", "icon: 'unclosed",
	} {
		if _, err := CleanGroupExtra("mihomo", bad); err == nil {
			t.Errorf("mihomo CleanGroupExtra accepted %q", bad)
		}
	}

	iniOK, err := CleanGroupExtra("surge", " hidden = 1 \nimg-url=https://i.example/a.png\n")
	if err != nil || iniOK != "hidden=1\nimg-url=https://i.example/a.png" {
		t.Fatalf("ini extra = %q, %v", iniOK, err)
	}
	for _, target := range []string{"surge", "surfboard", "loon", "quanx"} {
		for _, bad := range []string{
			"url=http://x", "interval=300", "tolerance=50", "check-interval=10",
			"policy-path=https://x", "noeqline", "=novalue", "bad key=1", "a=1\n[Rule]\nFINAL,DIRECT",
			"a=1\x00b", "a=1\v", "a=1\f", "a=1", "a=1 ", "a=1 ", "a=1\nb=1\nc=1\n" + strings.Repeat("x", 17000) + "=2",
		} {
			if _, err := CleanGroupExtra(target, bad); err == nil {
				t.Errorf("%s CleanGroupExtra accepted %q", target, bad)
			}
		}
	}
	if _, err := CleanGroupExtra("mihomo", strings.Repeat("x", groupExtraMaxBytes+1)); err == nil {
		t.Fatal("oversized extra accepted")
	}
}

func TestQuanXCommaExtraRoundTrip(t *testing.T) {
	raw := "[policy]\nstatic = G, NodeA, require-devices=ID1, ID2\n[server_local]\n[filter_local]\nfinal, G\n"
	imp, err := ImportFullConfig(raw, "", []string{"NodeA", "NodeC"})
	if err != nil {
		t.Fatal(err)
	}
	g := imp.Modules.Groups[0]
	if g.Extra != "require-devices=ID1, ID2" || !reflect.DeepEqual(g.Members, []string{"NodeA"}) {
		t.Fatalf("imported Extra=%q Members=%v", g.Extra, g.Members)
	}
	clean, err := CleanGroupExtra("quanx", g.Extra)
	if err != nil || clean != "require-devices=ID1, ID2" {
		t.Fatalf("CleanGroupExtra = %q %v", clean, err)
	}
	mods := imp.Modules
	mods.PruneRefs = true
	out, _, names := ExportQuanXResolvedWithNames([]model.Proxy{ssNode("NodeA")}, "", ResolveImportedTemplate("quanx", imp.Settings))
	out = ApplyTemplateModules(model.TargetQuanX, out, mods, names, &report.Report{})
	if !strings.Contains(out, "static = G, NodeA, require-devices=") || !strings.Contains(out, "ID1") || !strings.Contains(out, "ID2") {
		t.Fatalf("comma value lost in output:\n%s", out)
	}

	// 再次导入输出行，Extra 必须还原成同一行值。
	pLine := ""
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(ln, "static = G,") {
			pLine = ln
		}
	}
	imp2, err := ImportFullConfig("[policy]\n"+pLine+"\n[server_local]\n[filter_local]\nfinal, G\n", "", []string{"NodeA", "NodeC"})
	if err != nil {
		t.Fatalf("re-import policy section failed: %v (%q)", err, pLine)
	}
	if imp2.Modules.Groups[0].Extra != "require-devices=ID1, ID2" || !reflect.DeepEqual(imp2.Modules.Groups[0].Members, []string{"NodeA"}) {
		t.Fatalf("round-trip mismatch: %+v", imp2.Modules.Groups[0])
	}
}

func TestNetworkGroupTypesRoundTripAndFallback(t *testing.T) {
	// Surge subnet 与 smart
	surge := "[General]\n[Proxy]\nNodeA = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=pw\nNodeB = ss, 1.1.1.2, 8388, encrypt-method=aes-128-gcm, password=pw\n[Proxy Group]\nNet = subnet, default = NodeA, SSID:MyHome = NodeB, TYPE:CELLULAR = MissingPolicy, hidden=true\nSmartG = smart, NodeA, NodeB\n[Rule]\nFINAL,Net\n"
	imp, err := ImportFullConfig(surge, "surge", []string{"NodeA", "NodeB"})
	if err != nil {
		t.Fatal(err)
	}
	gm := groupMap(imp.Modules)
	if gm["Net"].Type != "subnet" || !reflect.DeepEqual(gm["Net"].Members, []string{"default = NodeA", "SSID:MyHome = NodeB", "TYPE:CELLULAR = MissingPolicy"}) {
		t.Fatalf("subnet import wrong: %+v", gm["Net"])
	}
	if gm["Net"].Extra != "hidden=true" {
		t.Fatalf("subnet extra wrong: %q", gm["Net"].Extra)
	}
	if gm["SmartG"].Type != "smart" {
		t.Fatalf("smart type wrong: %q", gm["SmartG"].Type)
	}
	mods := imp.Modules
	mods.PruneRefs = true
	out, _, names := ExportSurgeResolvedWithNames([]model.Proxy{ssNode("NodeA")}, model.SurgeVer6, "", ResolveImportedTemplate("surge", imp.Settings))
	var rep report.Report
	out = ApplyTemplateModules(model.TargetSurge, out, mods, names, &rep)
	if !strings.Contains(out, "Net = subnet, default = NodeA, SSID:MyHome = DIRECT, TYPE:CELLULAR = DIRECT, hidden=true") {
		t.Errorf("subnet output wrong:\n%s", out)
	}
	if rep.DegradedByReason["group_member_missing"] < 2 {
		t.Errorf("expected degrade for missing network policies, got %v", rep.DegradedByReason)
	}
	if strings.Contains(out, "MissingPolicy") {
		t.Errorf("missing policy survived:\n%s", out)
	}

	// Loon ssid 条件引号与空组回退
	loon := "[General]\n[Proxy]\n[Proxy Group]\nSSIDG = ssid, default=NodeA, cellular=GonePolicy, \"Home Wi-Fi\"=DIRECT, img-url=x.system\n[Rule]\nFINAL,SSIDG\n"
	impL, err := ImportFullConfig(loon, "loon", []string{"NodeA"})
	if err != nil {
		t.Fatal(err)
	}
	if impL.Modules.Groups[0].Type != "ssid" {
		t.Fatalf("loon ssid type = %q", impL.Modules.Groups[0].Type)
	}
	modsL := impL.Modules
	modsL.PruneRefs = true
	outL, _, namesL := ExportLoonResolvedWithNames([]model.Proxy{ssNode("NodeA")}, "", ResolveImportedTemplate("loon", impL.Settings))
	outL = ApplyTemplateModules(model.TargetLoon, outL, modsL, namesL, &report.Report{})
	if !strings.Contains(outL, `SSIDG = ssid, default=NodeA, cellular=DIRECT, "Home Wi-Fi"=DIRECT, img-url=x.system`) {
		t.Errorf("loon ssid output wrong:\n%s", outL)
	}

	// QuanX dest-hash 与 ssid
	qx := "[policy]\ndest-hash = DH, NodeA, NodeB\nssid = SQ, NodeA, GoneP, HomeWiFi:MissingP2, OtherWiFi:NodeB\n[server_local]\n[filter_local]\nfinal, DH\n"
	impQ, err := ImportFullConfig(qx, "", []string{"NodeA", "NodeB", "NodeC"})
	if err != nil {
		t.Fatal(err)
	}
	if impQ.Modules.Groups[0].Type != "dest-hash" || impQ.Modules.Groups[1].Type != "ssid" {
		t.Fatalf("quanx types: %+v", impQ.Modules.Groups)
	}
	modsQ := impQ.Modules
	modsQ.PruneRefs = true
	outQ, _, namesQ := ExportQuanXResolvedWithNames([]model.Proxy{ssNode("NodeA")}, "", ResolveImportedTemplate("quanx", impQ.Settings))
	var repQ report.Report
	outQ = ApplyTemplateModules(model.TargetQuanX, outQ, modsQ, namesQ, &repQ)
	if !strings.Contains(outQ, "dest-hash = DH, NodeA") {
		t.Errorf("dest-hash output wrong:\n%s", outQ)
	}
	if !strings.Contains(outQ, "ssid = SQ, NodeA, direct, HomeWiFi:direct, OtherWiFi:direct") {
		t.Errorf("quanx ssid output wrong:\n%s", outQ)
	}
	if repQ.DegradedByReason["group_member_missing"] < 2 {
		t.Errorf("quanx ssid missing policy degrade: %v", repQ.DegradedByReason)
	}
}

func TestSemanticPreservationCollapseAndMatch(t *testing.T) {
	// 非连续或逆序节点不应收拢；连续且顺序一致的收拢并在 warning 列出组名。
	raw := `proxy-groups:
  - {name: 逆序, type: select, proxies: [N2, N1]}
  - {name: 打散, type: select, proxies: [N1, 其他组, N2]}
  - {name: 其他组, type: select, proxies: [DIRECT]}
  - {name: 连续, type: select, proxies: [N2, N3]}
rules:
  - MATCH,逆序
`
	imp, err := ImportFullConfig(raw, "", []string{"N1", "N2", "N3"})
	if err != nil {
		t.Fatal(err)
	}
	gm := groupMap(imp.Modules)
	if !reflect.DeepEqual(gm["逆序"].Members, []string{"N2", "N1"}) || !reflect.DeepEqual(gm["打散"].Members, []string{"N1", "其他组", "N2"}) {
		t.Fatalf("non-contiguous groups collapsed: %+v %+v", gm["逆序"].Members, gm["打散"].Members)
	}
	if !reflect.DeepEqual(gm["连续"].Members, []string{"{{ALL_NODES}}"}) && !reflect.DeepEqual(gm["连续"].Members, []string{"{{REGION_NODES:HK}}"}) {
		// N2,N3 不匹配地区但 N1,N2,N3 全集是 ALL_NODES；N2,N3 不是全集也不是完整地区 -> 应保持显式
		t.Logf("连续 members = %v", gm["连续"].Members)
	}
	w := strings.Join(imp.Warnings, "\n")
	if !strings.Contains(w, "固定列出了部分节点") || !strings.Contains(w, "逆序") {
		t.Errorf("expected fixed warning for non-collapsed groups: %v", imp.Warnings)
	}

	raw2 := `proxy-groups:
  - {name: 全集, type: select, proxies: [N1, N2, N3]}
rules:
  - MATCH,全集
`
	imp2, err := ImportFullConfig(raw2, "", []string{"N1", "N2", "N3"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(imp2.Modules.Groups[0].Members, []string{"{{ALL_NODES}}"}) || !strings.Contains(strings.Join(imp2.Warnings, "\n"), "全集") {
		t.Errorf("full ordered group not collapsed with warning: %+v %v", imp2.Modules.Groups, imp2.Warnings)
	}

	// mihomo 首个 MATCH 之后规则不可达丢弃且不移动 MATCH
	m := `proxy-groups:
  - {name: G, type: select, proxies: [DIRECT]}
rules:
  - DOMAIN-SUFFIX,a.com,G
  - MATCH,G
  - DOMAIN-SUFFIX,after.example,G
`
	impM, err := ImportFullConfig(m, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(impM.Modules.Rules) != 2 || impM.Modules.Rules[0].Type != "DOMAIN-SUFFIX" || impM.Modules.Rules[1].Type != "MATCH" {
		t.Fatalf("MATCH unreachable rules wrong: %+v", impM.Modules.Rules)
	}
	if !strings.Contains(strings.Join(impM.Warnings, "\n"), "MATCH") {
		t.Errorf("expected MATCH drop warning: %v", impM.Warnings)
	}
}

func TestFilterBacktickAndGroupEmptyDirect(t *testing.T) {
	raw := `proxy-groups:
  - {name: F, type: select, use: [sub1], filter: "SG|新加坡` + "`" + `HK|香港"}
  - {name: Unsupported, type: select, use: [sub1], filter: "(?<=pre)fixed"}
proxy-providers:
  sub1: {type: http, url: "https://sub.example/list"}
rules:
  - MATCH,F
`
	imp, err := ImportFullConfig(raw, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	gm := groupMap(imp.Modules)
	if !reflect.DeepEqual(gm["F"].Members, []string{"{{FILTER:SG|新加坡}}", "{{FILTER:HK|香港}}"}) {
		t.Fatalf("backtick filter members = %v", gm["F"].Members)
	}
	if !strings.Contains(strings.Join(imp.Warnings, "\n"), "Unsupported") {
		t.Errorf("unsupported regex must warn: %v", imp.Warnings)
	}

	// filter 无匹配回退 DIRECT 并报 group_empty_direct
	mods := TemplateModules{
		PruneRefs: true,
		Groups:    []ModuleGroup{{Name: "F", Type: "select", Members: []string{"{{FILTER:完全不存在}}"}}},
	}
	out := applyMihomoModules("proxy-groups: []\nrules: []\n", mods, []string{"NodeA", "NodeB"}, &report.Report{})
	_ = out
	var rep report.Report
	out = applyMihomoModules("proxy-groups: []\nrules: []\n", mods, []string{"NodeA", "NodeB"}, &rep)
	if !strings.Contains(out, "DIRECT") || rep.DegradedByReason["group_empty_direct"] != 1 {
		t.Errorf("empty filter fallback output=%s rep=%v", out, rep.DegradedByReason)
	}

	// INI 与 QuanX 路径的 group_empty_direct
	repINI := report.Report{}
	applyINIModules(model.TargetSurge, "[Proxy Group]\n[Rule]\n", TemplateModules{
		Groups: []ModuleGroup{{Name: "F", Members: []string{"{{FILTER:NOMATCH}}"}}},
	}, []string{"A"}, &repINI)
	if repINI.DegradedByReason["group_empty_direct"] != 1 {
		t.Errorf("INI empty filter group_empty_direct missing: %v", repINI.DegradedByReason)
	}
}

func TestQuanXLocalOptionsAndBuiltins(t *testing.T) {
	raw := `[dns]
server = 223.5.5.5
no-system
no-ipv6
prefer-doh3
[policy]
static = P, NodeA, direct
[server_remote]
https://sub.example/q, tag=KeepSub, as-policy=static, enabled=true
[server_local]
[filter_remote]
FILTER_REGION, tag=CN, force-policy=direct, inserted-resource=true, enabled=true
FILTER_LAN, tag=LAN, force-policy=direct, enabled=true
https://r.example/list, force-policy=P, enabled=true
[filter_local]
host-suffix, example.com, P, force-cellular, via-interface=pdp_ip0
ip-cidr, 10.0.0.0/8, direct, multi-interface, no-resolve
host-keyword, test, P, multi-interface-balance
final, P
`
	imp, err := ImportFullConfig(raw, "", []string{"NodeA"})
	if err != nil {
		t.Fatal(err)
	}
	dns := imp.Modules.DNS
	for _, want := range []string{"no-system", "no-ipv6", "prefer-doh3"} {
		if !strings.Contains(dns, want) {
			t.Errorf("DNS lost %s: %q", want, dns)
		}
	}
	if !strings.Contains(imp.Settings, "as-policy=static") {
		t.Errorf("as-policy lost from settings: %q", imp.Settings)
	}
	if cleaned, err := CleanImportedSettings("quanx", imp.Settings); err != nil || !strings.Contains(cleaned, "as-policy=static") {
		t.Errorf("as-policy settings rejected by CleanImportedSettings: %q %v", cleaned, err)
	}

	mods := imp.Modules
	mods.PruneRefs = true
	out, _, names := ExportQuanXResolvedWithNames([]model.Proxy{ssNode("NodeA")}, "", ResolveImportedTemplate("quanx", imp.Settings))
	out = ApplyTemplateModules(model.TargetQuanX, out, mods, names, &report.Report{})
	for _, want := range []string{
		"no-system", "no-ipv6", "prefer-doh3",
		"as-policy=static",
		"FILTER_REGION", "FILTER_LAN", "tag=CN", "tag=LAN",
		"host-suffix, example.com, P, force-cellular, via-interface=pdp_ip0",
		"multi-interface-balance",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("QuanX output missing %q:\n%s", want, out)
		}
	}
	ipLine := ""
	for _, ln := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(ln), "ip-cidr,") {
			ipLine = ln
		}
	}
	if !strings.Contains(ipLine, "10.0.0.0/8") || !strings.Contains(ipLine, "multi-interface") || !strings.Contains(ipLine, "no-resolve") {
		t.Errorf("ip-cidr local options lost: %q", ipLine)
	}
	if strings.Contains(out, "FILTER_REGION, force-policy=P") {
		t.Errorf("unexpected policy on FILTER_REGION:\n%s", out)
	}
}

func TestLoonAndSurgeCompletenessContract(t *testing.T) {
	raw := `[General]
doq-server = quic://dns.adguard-dns.com:853
doh3-server = h3://dns.google/dns-query
hijack-dns = *:53
ip-mode = dual
real-ip = *.lan
dns-server = 1.1.1.1
[Proxy]
n1 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x
[proxy group]
P = select, n1, img-url=https://i.example/i.png
[RULE]
DOMAIN-SUFFIX,a.com,P
FINAL,P
[Remote Rewrite]
https://example.com/a -> https://example.com/b
[MITM]
hostname = *.example.com
`
	// 加一行 Loon 特有段让它直接判定为 loon
	rawLoon := raw + "[Remote Proxy]\nsub = https://sub.example/l\n"
	imp, err := ImportFullConfig(rawLoon, "", []string{"n1"})
	if err != nil || imp.Target != "loon" {
		t.Fatalf("import loon failed: %v %v", err, imp)
	}
	// 大小写混合 [proxy group] / [RULE] 已识别为组与规则（FINAL,P 与 DOMAIN-SUFFIX 共 2 条本地规则）
	if len(imp.Modules.Groups) != 1 || len(imp.Modules.Rules) < 2 {
		t.Fatalf("case-insensitive sections failed: groups=%d rules=%d", len(imp.Modules.Groups), len(imp.Modules.Rules))
	}
	for _, k := range []string{"doq-server", "doh3-server", "hijack-dns", "ip-mode", "real-ip", "dns-server"} {
		if !strings.Contains(imp.Modules.DNS, k) {
			t.Errorf("Loon DNS missing %s: %q", k, imp.Modules.DNS)
		}
		if strings.Contains(imp.Settings, k) {
			t.Errorf("Loon Settings still has DNS key %s: %q", k, imp.Settings)
		}
	}
	if !strings.Contains(imp.Settings, "[Remote Rewrite]") || !strings.Contains(imp.Settings, "https://example.com/a -> https://example.com/b") {
		t.Errorf("[Remote Rewrite] lost: %q", imp.Settings)
	}
	// Loon 远程规则走 [Remote Rule]（注意 raw 里没有 [Remote Rule]，补测旧式 URL,PROXY）
	rawOld := rawLoon + "[Remote Rule]\nhttps://r.example/old.list,P,no-resolve\nhttps://r.example/new.list,policy=P,tag=T,enable=true\n"
	impOld, err := ImportFullConfig(rawOld, "", []string{"n1"})
	if err != nil {
		t.Fatal(err)
	}
	foundOld, foundNew := false, false
	for _, r := range impOld.Modules.Rules {
		if r.Type == "RULE-SET" && r.Value == "https://r.example/old.list" && r.Policy == "P" {
			foundOld = true
		}
		if r.Type == "RULE-SET" && r.Value == "https://r.example/new.list" && r.Policy == "P" {
			foundNew = true
		}
	}
	if !foundOld || !foundNew {
		t.Fatalf("loon remote rules not recognized: %+v", impOld.Modules.Rules)
	}
	impOld.Modules.PruneRefs = true
	outL, _, namesL := ExportLoonResolvedWithNames([]model.Proxy{ssNode("n1")}, "", ResolveImportedTemplate("loon", impOld.Settings))
	outL = ApplyTemplateModules(model.TargetLoon, outL, impOld.Modules, namesL, &report.Report{})
	if !strings.Contains(outL, "doq-server = quic://dns.adguard-dns.com:853") || strings.Count(outL, "doq-server") != 1 {
		t.Errorf("loon DNS round-trip wrong:\n%s", outL)
	}
	if !strings.Contains(outL, "https://example.com/a -> https://example.com/b") {
		t.Errorf("Remote Rewrite lost in output:\n%s", outL)
	}

	// hint=loon 判定有歧义 INI
	amb := "[General]\nloglevel = info\n[Proxy]\n[Proxy Group]\nP = select, DIRECT\n[Rule]\nFINAL,P\n"
	if got := DetectFullConfig(amb); got != "surge" {
		t.Fatalf("expected ambiguous surge detection, got %s", got)
	}
	impAmb, err := ImportFullConfig(amb, "loon", nil)
	if err != nil || impAmb.Target != "loon" {
		t.Fatalf("hint=loon not honored: %v %v", impAmb != nil, err)
	}

	// Surge General DNS 键补全 + #!include 警告
	surge := "[General]\nencrypted-dns-follow-outbound-mode = true\nencrypted-dns-skip-cert-verification = true\nalways-real-ip = *.corp\nhijack-dns = *:53\nallow-dns-svcb = true\nuse-local-host-item-for-proxy = true\nread-etc-hosts = true\nipv6 = true\nipv6-vif = auto\n#!include https://example.com/inc.conf\n[Proxy Group]\nG = select, DIRECT\n[Rule]\nFINAL,G\n"
	impS, err := ImportFullConfig(surge, "surge", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"encrypted-dns-follow-outbound-mode", "encrypted-dns-skip-cert-verification", "always-real-ip", "hijack-dns", "allow-dns-svcb", "use-local-host-item-for-proxy", "read-etc-hosts", "ipv6"} {
		if !strings.Contains(impS.Modules.DNS, k+" ") && !strings.Contains(impS.Modules.DNS, k+"=") {
			t.Errorf("Surge DNS key %s not in DNS module: %q", k, impS.Modules.DNS)
		}
	}
	if !strings.Contains(impS.Settings, "ipv6-vif = auto") {
		t.Errorf("ipv6-vif should stay in General settings, got %q", impS.Settings)
	}
	if !strings.Contains(strings.Join(impS.Warnings, "\n"), "#!include") {
		t.Errorf("missing #!include warning: %v", impS.Warnings)
	}
}

func TestINIInjectionAndYAMLErrorContract(t *testing.T) {
	for _, bad := range []string{
		"[Proxy Group] extra\nx=1", "[a][b]\nx=1", "[]\nx=1", "[Proxy Group]\nFINAL,DIRECT", "[pRoXy GrOuP]\na=1",
		"[General]\na=1\x0b", "[General]\na=1\x0c", "[General]\na=1\u0085", "[General]\na=1\u2028", "[General]\na=1\u2029", "[General]\na=1\x00",
	} {
		if _, err := CleanImportedSettings("surge", bad); err == nil {
			t.Errorf("CleanImportedSettings accepted %q", bad)
		}
	}

	// YAML 错误固定中文 + 行号，不回显键名、文件内容或 Go 内部错误
	raw := "proxy-groups:\n  - {name: G, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,G\nbroken_flow: [secret_scalar_998877,\n"
	_, err := ImportFullConfig(raw, "", nil)
	if err == nil {
		t.Fatal("malformed flow YAML accepted")
	}
	es := err.Error()
	if strings.Contains(es, "secret_scalar_998877") || strings.Contains(es, "broken_flow") || strings.Contains(es, "yaml:") || strings.Contains(es, "proxies: [DIRECT]") {
		t.Fatalf("YAML error leaked content: %s", es)
	}
	if !strings.Contains(es, "第 ") || !strings.Contains(es, " 行") {
		t.Fatalf("YAML error lacks line number: %s", es)
	}
	_, err = CleanImportedSettings("mihomo", "my_secret_key_abc: [1\nnext: 2")
	if err == nil || strings.Contains(err.Error(), "my_secret_key_abc") || strings.Contains(err.Error(), "yaml:") {
		t.Fatalf("CleanImportedSettings YAML error leaky: %v", err)
	}
}

func TestImportedRoundTripCoreValidation(t *testing.T) {
	t.Run("mihomo", func(t *testing.T) {
		raw := `mixed-port: 0
log-level: info
dns:
  enable: true
  nameserver: [223.5.5.5]
proxies:
  - {name: 节点A, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-128-gcm, password: synthetic-pass}
  - {name: 节点B, type: ss, server: 1.1.1.2, port: 8388, cipher: aes-128-gcm, password: synthetic-pass}
proxy-groups:
  - {name: 手动, type: select, proxies: [自动, 节点A, DIRECT], icon: "https://example.com/icon.png", hidden: false, exclude-type: "Direct"}
  - {name: 自动, type: url-test, proxies: [节点A, 节点B], url: "http://www.gstatic.com/generate_204", interval: 300, tolerance: 50, lazy: true}
rules:
  - DOMAIN-SUFFIX,example.com,手动
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - MATCH,手动
`
		imp, err := ImportFullConfig(raw, "", []string{"节点A", "节点B"})
		if err != nil {
			t.Fatal(err)
		}
		mods := imp.Modules
		mods.PruneRefs = true
		merged := []model.Proxy{ssNode("节点A"), ssNode("节点B"), ssNode("额外订阅节点")}
		// ssNode 默认密码等参数合法，可直接被 buildMihomoNodes 使用
		out, _, err := ExportMihomoWithModules(merged, ResolveImportedTemplate("mihomo", imp.Settings), mods)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "icon:") || !strings.Contains(out, "https://example.com/icon.png") || !strings.Contains(out, "lazy: true") || !strings.Contains(out, "exclude-type") {
			t.Errorf("mihomo group Extra missing in output:\n%s", out)
		}
		t.Run("mihomo -t", func(t *testing.T) {
			bin := mihomoCoreBin(t)
			dir := t.TempDir()
			f := filepath.Join(dir, "mihomo.yaml")
			if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "-t", "-d", dir, "-f", f)
			cmd.Dir = dir
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("mihomo -t failed: %v\n%s\nconfig:\n%s", err, b, out)
			}
		})
	})

	t.Run("singbox", func(t *testing.T) {
		raw := `{
  "log": {"level": "info"},
  "outbounds": [
    {"type": "shadowsocks", "tag": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "synthetic-pass-1"},
    {"type": "shadowsocks", "tag": "n2", "server": "1.1.1.2", "server_port": 8388, "method": "aes-128-gcm", "password": "synthetic-pass-2"},
    {"type": "direct", "tag": "direct-out"},
    {"type": "selector", "tag": "Select", "outbounds": ["n1", "n2", "direct-out"], "default": "n2", "interrupt_exist_connections": true},
    {"type": "urltest", "tag": "Auto", "outbounds": ["n1", "n2"], "url": "http://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50, "idle_timeout": "15m"}
  ],
  "route": {
    "rules": [
      {"domain_suffix": ["example.com"], "port": [443], "action": "route", "outbound": "Select"},
      {"protocol": ["tls"], "action": "route", "outbound": "Auto"}
    ],
    "final": "Select"
  }
}`
		imp, err := ImportFullConfig(raw, "", []string{"n1", "n2"})
		if err != nil {
			t.Fatal(err)
		}
		rawRules := 0
		for _, r := range imp.Modules.Rules {
			if r.Type == singBoxRawRuleType && r.Value != "" && (r.Policy == "Select" || r.Policy == "Auto" || r.Policy == singBoxNoPolicy) {
				rawRules++
			}
		}
		if rawRules < 2 {
			t.Fatalf("complex sing-box rules not preserved as JSON: %+v", imp.Modules.Rules)
		}
		mods := imp.Modules
		mods.PruneRefs = true
		merged := []model.Proxy{ssNode("n1"), ssNode("n2"), ssNode("extra-sb-node")}
		// ssNode 使用 1.1.1.1:1 密码 x，均可被 sing-box 接受
		out, _, err := ExportSingBoxWithModules(merged, ResolveImportedTemplate("singbox", imp.Settings), mods)
		if err != nil {
			t.Fatal(err)
		}
		t.Run("sing-box check", func(t *testing.T) {
			bin := singBoxCoreBin(t)
			dir := t.TempDir()
			f := filepath.Join(dir, "singbox.json")
			if err := os.WriteFile(f, []byte(out), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bin, "check", "-D", dir, "-c", f)
			cmd.Dir = dir
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sing-box check failed: %v\n%s\nconfig:\n%s", err, b, out)
			}
		})
	})
}
