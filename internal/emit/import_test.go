package emit

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

const importYAML = `# 注释 secret-link
mixed-port: 7890
tun: {enable: true}
secret: abc
pr: &pr {type: select, use: [sub1]}
dns: {enable: true, nameserver: ['https://a/dns', 'https://b/dns']}
proxies:
  - {name: 香港1, type: ss, server: 1.1.1.1, port: 1, cipher: aes-128-gcm, password: x}
  - {name: 香港2, type: ss, server: 1.1.1.2, port: 1, cipher: aes-128-gcm, password: x}
  - {name: 美国1, type: ss, server: 1.1.1.3, port: 1, cipher: aes-128-gcm, password: x}
  - {name: 直连, type: direct}
proxy-providers:
  sub1: {type: http, url: 'https://sub.example/t', interval: 3600}
proxy-groups:
  - {name: 节点选择, type: select, proxies: [自动, 直连, 香港1, 香港2, 美国1], icon: 'https://i/x.png'}
  - {name: 自动, type: url-test, proxies: [香港1, 香港2, 美国1], url: 'http://t/204', interval: 300, lazy: true}
  - {name: 港组, type: select, proxies: [香港1, 香港2]}
  - {name: 固定, type: select, proxies: [美国1, 香港1, 不存在]}
  - {name: 筛选, <<: *pr, filter: '(?i)日本|JP'}
  - {name: 排除, <<: *pr, filter: '^(?!.*(官网|到期)).*$'}
  - {name: 中继, type: relay, proxies: [港组, 自动]}
rule-providers:
  ads: {type: http, behavior: domain, url: 'https://r/ads.yaml', path: ./ads.yaml, interval: 1}
rules:
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - DST-PORT,853,REJECT
  - RULE-SET,ads,REJECT
  - IP-CIDR,1.0.0.0/8,直连,no-resolve,src
  - MATCH,节点选择
`

func groupMap(m TemplateModules) map[string]ModuleGroup {
	out := map[string]ModuleGroup{}
	for _, g := range m.Groups {
		out[g.Name] = g
	}
	return out
}

func ssNode(name string) model.Proxy {
	return model.Proxy{Type: model.ProxySS, Name: name, Server: "1.1.1.1", Port: 1, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}}
}

func TestImportMihomoConfig(t *testing.T) {
	imp, err := ImportFullConfig(strings.ReplaceAll(importYAML, "\n", "\r\n"), "", []string{"香港1", "香港2", "美国1"})
	if err != nil {
		t.Fatal(err)
	}
	g := groupMap(imp.Modules)
	for name, want := range map[string][]string{
		"节点选择": {"自动", "DIRECT", "{{ALL_NODES}}"},
		"自动":   {"{{ALL_NODES}}"},
		"港组":   {"{{REGION_NODES:HK}}"},
		"固定":   {"美国1", "香港1"},
		"筛选":   {"{{FILTER:(?i)日本|JP}}"},
		"排除":   {"{{FILTER:^(?!.*(官网|到期)).*$}}"},
		"中继":   {"港组", "自动"},
	} {
		if !reflect.DeepEqual(g[name].Members, want) {
			t.Errorf("%s members = %v, want %v", name, g[name].Members, want)
		}
	}
	r := imp.Modules.Rules
	if len(r) != 5 || r[0].Type != "AND" || r[0].Value != "((NETWORK,UDP),(DST-PORT,443))" || r[3].Policy != "DIRECT" || !r[3].NoResolve || r[3].Options != "src" || r[4].Type != "MATCH" {
		t.Errorf("rules = %+v", r)
	}
	if !reflect.DeepEqual(imp.ProviderURLs, []string{"https://sub.example/t"}) || strings.Count(imp.Modules.DNS, "\n") < 3 {
		t.Errorf("providers=%v dns=%q", imp.ProviderURLs, imp.Modules.DNS)
	}
	// 其余设置保留，节点、订阅地址、注释不能留在模板里。
	for _, bad := range []string{"1.1.1.1", "sub.example", "secret-link", "aes-128-gcm", "a/dns"} {
		if strings.Contains(imp.Settings, bad) {
			t.Errorf("skeleton leaks %q:\n%s", bad, imp.Settings)
		}
	}

	imp.Modules.PruneRefs = true
	out, rep, err := ExportMihomoWithModules([]model.Proxy{ssNode("日本9"), ssNode("香港1"), ssNode("官网")}, ResolveImportedTemplate("mihomo", imp.Settings), imp.Modules)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Port   int              `yaml:"mixed-port"`
		Tun    map[string]any   `yaml:"tun"`
		RP     map[string]any   `yaml:"rule-providers"`
		Groups []map[string]any `yaml:"proxy-groups"`
		Rules  []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err, out)
	}
	got := map[string]map[string]any{}
	for _, x := range doc.Groups {
		got[x["name"].(string)] = x
	}
	if doc.Port != 7890 || doc.Tun["enable"] != true || doc.RP["ads"] == nil || got["节点选择"]["icon"] != "https://i/x.png" || got["自动"]["lazy"] != true {
		t.Errorf("settings lost:\n%s", out)
	}
	if !reflect.DeepEqual(got["筛选"]["proxies"], []any{"日本9"}) || !reflect.DeepEqual(got["排除"]["proxies"], []any{"日本9", "香港1"}) || !reflect.DeepEqual(got["固定"]["proxies"], []any{"香港1"}) {
		t.Errorf("members: %v %v %v", got["筛选"], got["排除"], got["固定"])
	}
	if rep.DegradedByReason["group_member_missing"] != 1 || doc.Rules[0] != "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT" || doc.Rules[3] != "IP-CIDR,1.0.0.0/8,DIRECT,no-resolve,src" {
		t.Errorf("rules=%v rep=%v", doc.Rules, rep.DegradedByReason)
	}
	if strings.Contains(out, "{{") || strings.Contains(out, "proxies: [") {
		t.Errorf("placeholder or inline list left:\n%s", out)
	}
}

func TestPruneReplacesMissingRulePolicy(t *testing.T) {
	var rep report.Report
	m := pruneModuleRefs(TemplateModules{PruneRefs: true, Groups: []ModuleGroup{{Name: "G", Members: []string{"gone"}}}, Rules: []ModuleRule{{Type: "DOMAIN", Value: "a", Policy: "gone"}, {Type: "MATCH", Policy: "G"}}}, []string{"n"}, &rep)
	if m.Rules[0].Policy != "G" || m.Groups[0].Members[0] != "DIRECT" || rep.DegradedByReason["group_empty_direct"] != 1 {
		t.Fatalf("%+v", m)
	}
}

const importSurge = `#!MANAGED-CONFIG https://old.example/x interval=1
[General]
loglevel = notify
dns-server = 1.1.1.1
encrypted-dns-server = https://a/dns
[Proxy]
On = direct
HK = ss, 1.1.1.1, 1, encrypt-method=aes-128-gcm, password=x
[Proxy Group]
🚀 P = select, policy-path=https://sub.example/s, update-interval=-1, no-alert=0, hidden=1, include-all-proxies=0
🇯🇵 J = select, policy-path=https://sub.example/s, policy-regex-filter=🇯🇵, hidden=0
S = smart, HK, On
[Rule]
PROTOCOL,DOH,🚀 P // note
RULE-SET,https://r/a.conf,REJECT-DROP,extended-matching,pre-matching
FINAL,🚀 P,dns-failed
[Host]
router.lan = 192.168.1.1
[MITM]
ca-p12 = AAAA
`

func TestImportSurgeConfig(t *testing.T) {
	imp, err := ImportFullConfig(importSurge, "surfboard", []string{"HK"})
	if err != nil || imp.Target != "surfboard" {
		t.Fatal(err, imp)
	}
	imp, err = ImportFullConfig(importSurge, "mihomo", []string{"HK"})
	if err != nil || imp.Target != "surge" {
		t.Fatal(err)
	}
	g := groupMap(imp.Modules)
	if !reflect.DeepEqual(g["🚀 P"].Members, []string{"{{ALL_NODES}}"}) || !reflect.DeepEqual(g["🇯🇵 J"].Members, []string{"{{FILTER:🇯🇵}}"}) || !reflect.DeepEqual(g["S"].Members, []string{"{{ALL_NODES}}", "DIRECT"}) || g["S"].Type != "smart" {
		t.Errorf("groups %+v", imp.Modules.Groups)
	}
	if len(imp.ProviderURLs) != 1 || strings.Contains(imp.Settings, "old.example") || strings.Contains(imp.Settings, "dns-server") {
		t.Errorf("providers %v skeleton %s", imp.ProviderURLs, imp.Settings)
	}
	imp.Modules.PruneRefs = true
	out, rep, names := ExportSurgeResolvedWithNames([]model.Proxy{ssNode("HK"), ssNode("🇯🇵 1")}, model.SurgeVer6, "#!MANAGED-CONFIG https://new/", ResolveImportedTemplate("surge", imp.Settings))
	out = ApplyTemplateModules(model.TargetSurge, out, imp.Modules, names, &rep)
	for _, want := range []string{"#!MANAGED-CONFIG https://new/", "loglevel = notify", "dns-server = 1.1.1.1", "router.lan = 192.168.1.1", "ca-p12 = AAAA",
		"no-alert=0, hidden=1", "PROTOCOL,DOH,🚀 P\n", "REJECT-DROP,extended-matching,pre-matching\n", "FINAL,🚀 P,dns-failed\n", "[Proxy]\nHK = ss"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "{{") || strings.Count(out, "[Rule]") != 1 || strings.Count(out, "[Proxy Group]") != 1 {
		t.Errorf("bad output:\n%s", out)
	}
}

func TestImportLoonAndQuanX(t *testing.T) {
	loon := "[General]\ndns-server = 1.1.1.1\n[Proxy]\n[Remote Proxy]\nmysub = https://sub.example/l,enabled=true\n[Remote Filter]\nHKF = NameRegex, FilterKey = \"(?i)hk|香港\"\n[Proxy Group]\nP = select,HKF,mysub,DIRECT,img-url = https://i/a.png\n[Rule]\nFINAL,P\n[Remote Rule]\nhttps://r/a.list,policy=P,tag=A,enabled=true\nhttps://r/off.list,policy=P,enabled=false\n"
	imp, err := ImportFullConfig(loon, "", nil)
	if err != nil || imp.Target != "loon" {
		t.Fatal(err, imp)
	}
	if !reflect.DeepEqual(imp.Modules.Groups[0].Members, []string{"{{FILTER:(?i)hk|香港}}", "{{ALL_NODES}}", "DIRECT"}) || len(imp.Modules.Rules) != 2 || imp.ProviderURLs[0] != "https://sub.example/l" {
		t.Errorf("loon %+v %v", imp.Modules, imp.ProviderURLs)
	}
	imp.Modules.PruneRefs = true
	out, rep, names := ExportLoonResolvedWithNames([]model.Proxy{ssNode("HK1")}, "", ResolveImportedTemplate("loon", imp.Settings))
	out = ApplyTemplateModules(model.TargetLoon, out, imp.Modules, names, &rep)
	if !strings.Contains(out, "P = select, HK1, DIRECT, img-url") || !strings.Contains(out, "https://r/a.list,policy=P,tag=A,enabled=true") || strings.Contains(out, "{{") {
		t.Errorf("loon out:\n%s", out)
	}

	qx := "[general]\nserver_check_url=http://t/\n[dns]\nserver=1.1.1.1\n[policy]\nstatic=P, A, direct, img-url=https://i/a.png\nurl-latency-benchmark=A, server-tag-regex=香港, check-interval=600, tolerance=50\n[server_remote]\nhttps://sub.example/q, tag=S, enabled=true\n[server_local]\n[filter_remote]\nhttps://r/a.list, tag=T, force-policy=P, enabled=true\n[filter_local]\nhost-suffix, lan, direct\nfinal, P\n"
	imp, err = ImportFullConfig(qx, "", nil)
	if err != nil || imp.Target != "quanx" {
		t.Fatal(err, imp)
	}
	imp.Modules.PruneRefs = true
	out, rep, names = ExportQuanXResolvedWithNames([]model.Proxy{ssNode("香港1")}, "", ResolveImportedTemplate("quanx", imp.Settings))
	out = ApplyTemplateModules(model.TargetQuanX, out, imp.Modules, names, &rep)
	for _, want := range []string{"static = P, A, direct, img-url=https://i/a.png", "url-latency-benchmark = A, 香港1, check-interval=600, tolerance=50", "https://r/a.list, force-policy=P, tag=T, enabled=true", "host-suffix, lan, direct", "final, P", "server=1.1.1.1"} {
		if !strings.Contains(out, want) {
			t.Errorf("quanx missing %q:\n%s", want, out)
		}
	}
}

func TestImportRejects(t *testing.T) {
	for in, want := range map[string]error{
		"trojan://p@a:1#x":            ErrNotFullConfig,
		"proxies: []\n":               ErrNotFullConfig,
		`{"outbounds":[],"route":{}}`: ErrNotFullConfig,
		"proxies:\n  {{PROXIES}}\nproxy-groups: []\nrules: []\n": ErrImportPlaceholders,
	} {
		if _, err := ImportFullConfig(in, "", nil); err != want {
			t.Errorf("%q: %v", in, err)
		}
	}
	bomb := "a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n"
	for i := 1; i < 9; i++ {
		p, c := string(rune('0'+i-1)), string(rune('0'+i))
		bomb += "a" + c + ": &a" + c + " [" + strings.TrimSuffix(strings.Repeat("*a"+p+",", 10), ",") + "]\n"
	}
	if _, err := ImportFullConfig(bomb+"proxy-groups: []\nrules: []\n", "", nil); err == nil {
		t.Error("alias bomb accepted")
	}
}

func TestCleanImportedSettings(t *testing.T) {
	if got, err := CleanImportedSettings("mihomo", "{tun: {enable: true}}"); err != nil || got != "tun:\n  enable: true" {
		t.Errorf("%q %v", got, err)
	}
	for _, c := range [][2]string{{"mihomo", "a: 1\nrules: []"}, {"mihomo", "a: [1"}, {"mihomo", "x"}, {"mihomo", "a: '{{ALL_NODES}}'"}, {"surge", "[rule]\nFINAL,DIRECT"}, {"surge", "a = 1"}, {"quanx", "[policy]"}, {"loon", "[General]\na={{PROXIES}}"}} {
		if got, err := CleanImportedSettings(c[0], c[1]); err == nil {
			t.Errorf("accepted %v -> %q", c, got)
		}
	}
}
