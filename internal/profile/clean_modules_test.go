package profile

import (
	"errors"
	"strings"
	"testing"

	"subconverter/internal/emit"
)

func TestCleanModulesGroupTypesByTarget(t *testing.T) {
	cases := []struct {
		target  string
		allowed []string
		denied  []string
	}{
		{"mihomo", []string{"select", "url-test", "fallback", "load-balance"}, []string{"smart", "subnet", "ssid", "dest-hash"}},
		{"surge", []string{"select", "url-test", "fallback", "load-balance", "smart", "subnet"}, []string{"ssid", "dest-hash"}},
		{"surfboard", []string{"select", "url-test", "fallback", "load-balance", "subnet"}, []string{"smart", "ssid", "dest-hash"}},
		{"loon", []string{"select", "url-test", "fallback", "load-balance", "ssid"}, []string{"smart", "subnet", "dest-hash"}},
		{"quanx", []string{"select", "url-test", "fallback", "load-balance", "dest-hash", "ssid"}, []string{"smart", "subnet"}},
		{"singbox", []string{"select", "url-test"}, []string{"fallback", "load-balance", "subnet", "smart"}},
	}
	for _, c := range cases {
		for _, gt := range c.allowed {
			members := []string{"A", "B"}
			if gt == "subnet" || gt == "ssid" {
				if c.target == "quanx" {
					members = []string{"A", "B", "WiFi:A"}
				} else {
					members = []string{"default = A", "cellular=A"}
				}
			}
			in := &ProfileModules{Groups: []ProxyGroupSpec{{Name: "G", Type: gt, Members: members}}}
			if _, err := CleanModules(in, c.target); err != nil {
				t.Errorf("%s type %s should be allowed: %v", c.target, gt, err)
			}
		}
		for _, gt := range c.denied {
			in := &ProfileModules{Groups: []ProxyGroupSpec{{Name: "G", Type: gt, Members: []string{"A"}}}}
			_, err := CleanModules(in, c.target)
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%s type %s should be rejected with ErrInvalidInput, got %v", c.target, gt, err)
			}
			if err != nil && (!strings.Contains(err.Error(), "G") || !strings.Contains(err.Error(), "type")) {
				t.Errorf("error should name group and field: %v", err)
			}
		}
	}
}

func TestCleanModulesErrorsAreSpecificChinese(t *testing.T) {
	longPat := strings.Repeat("(", maxPatternBytes+1)
	manyRegex := make([]string, MaxRegexMembers+1)
	for i := range manyRegex {
		manyRegex[i] = "{{FILTER:a}}"
	}
	cases := []struct {
		name   string
		target string
		in     *ProfileModules
		want   string
	}{
		{"regex too long before compile", "mihomo", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "正则组", Type: "select", Members: []string{"{{FILTER:" + longPat + "}}"}}}}, "长度"},
		{"regex count limit", "mihomo", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "G", Type: "select", Members: manyRegex}}}, "正则"},
		{"regex compile error chinese", "mihomo", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "坏正则组", Type: "select", Members: []string{"{{FILTER:([}}"}}}}, "正则成员"},
		{"bad extra managed", "mihomo", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "图标组", Type: "select", Members: []string{"A"}, Extra: "url: http://x"}}}, "图标组"},
		{"bad extra syntax", "surge", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "S组", Type: "select", Members: []string{"A"}, Extra: "broken-line"}}}, "S组"},
		{"bad interval", "mihomo", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "测速组", Type: "url-test", Members: []string{"A"}, Interval: 99999}}}, "interval"},
		{"bad member char", "surge", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "成员组", Type: "select", Members: []string{"A\u2028B"}}}}, "成员组"},
		{"empty members", "mihomo", &ProfileModules{Groups: []ProxyGroupSpec{{Name: "空组", Type: "select"}}}, "空组"},
		{"dns section inject", "surge", &ProfileModules{DNS: "dns-server = 1.1.1.1\n[Rule]\nFINAL,DIRECT"}, "DNS"},
		{"rule missing policy", "mihomo", &ProfileModules{Rules: []RoutingRuleSpec{{Type: "DOMAIN", Value: "a.com", Policy: ""}}}, "Policy"},
		{"rule bad val comma", "mihomo", &ProfileModules{Rules: []RoutingRuleSpec{{Type: "DOMAIN", Value: "a.com,b.com", Policy: "D"}}}, "Value"},
		{"rule options newline", "quanx", &ProfileModules{Rules: []RoutingRuleSpec{{Type: "IP-CIDR", Value: "10.0.0.0/8", Policy: "D", Options: "via-interface=pdp_ip0\r\nforce-cellular"}}}, "Options"},
		{"rule url invalid", "mihomo", &ProfileModules{Rules: []RoutingRuleSpec{{Type: "RULE-SET", Value: "ftp://user:pass@example.com/x.yaml", Policy: "D"}}}, "远程规则"},
		{"singbox json rule bad", "singbox", &ProfileModules{Rules: []RoutingRuleSpec{{Type: "JSON", Value: "{not-json-secret", Policy: "-"}}}, "JSON"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := CleanModules(c.in, c.target)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("errors.Is(ErrInvalidInput) false: %v", err)
			}
			es := err.Error()
			if strings.Contains(es, ErrInvalidInput.Error()) || strings.Contains(es, "yaml:") || strings.Contains(es, "error parsing regexp") || strings.Contains(es, "invalid character") {
				t.Fatalf("error contains internal Go error text: %s", es)
			}
			if !strings.Contains(es, c.want) {
				t.Errorf("error %q does not mention %q", es, c.want)
			}
			if strings.Contains(es, "user:pass@example.com") {
				t.Errorf("error leaked URL credentials: %s", es)
			}
		})
	}

	// 正例：singbox JSON 规则压缩且 Policy 可为 "-"；网络组条件保留；MaxDNSBytes 提到 128 KiB
	okIn := &ProfileModules{
		Groups: []ProxyGroupSpec{{Name: "SG", Type: "select", Extra: `{"interrupt_exist_connections": true}`, Members: []string{"n1"}}},
		Rules:  []RoutingRuleSpec{{Type: "JSON", Value: "{ \"domain\": \"a.com\", \"action\": \"route\", \"outbound\": \"SG\" }", Policy: "-"}},
	}
	got, err := CleanModules(okIn, "singbox")
	if err != nil || len(got.Rules) != 1 || got.Rules[0].Value != `{"action":"route","domain":"a.com","outbound":"SG"}` || got.Rules[0].Policy != "-" {
		t.Fatalf("singbox JSON rule CleanModules failed: %+v %v", got, err)
	}
	if MaxDNSBytes != 128<<10 {
		t.Fatalf("MaxDNSBytes = %d, want 131072", MaxDNSBytes)
	}
	if _, err := CleanModules(&ProfileModules{DNS: strings.Repeat("a", MaxDNSBytes)}, "mihomo"); err != nil {
		t.Errorf("128 KiB DNS should pass: %v", err)
	}
	if _, err := CleanModules(&ProfileModules{DNS: strings.Repeat("a", MaxDNSBytes+1)}, "mihomo"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("over 128 KiB DNS should fail ErrInvalidInput: %v", err)
	}
}

func TestCleanModulesStoreIntegrationAndImportedInputs(t *testing.T) {
	cfg := baseTestConfig()
	s := newTestStore(t, "", &cfg)
	sp, _, err := s.CreateSpace("clean-modules", true, 5)
	if err != nil {
		t.Fatal(err)
	}
	in := validInput("cleanmods")
	in.Modules = &ProfileModules{Groups: []ProxyGroupSpec{{Name: "G", Type: "smart", Members: []string{"A"}}}}
	if _, err := s.CreateProfile(sp.OwnerID, in); !errors.Is(err, ErrInvalidInput) || err.Error() == ErrInvalidInput.Error() {
		t.Fatalf("store must surface specific CleanModules error, got %v", err)
	}
	// store 使用 CleanModules 清洗 Extra 规范化结果
	in.Modules = &ProfileModules{
		Groups: []ProxyGroupSpec{{Name: "G", Type: "select", Members: []string{"A"}, Extra: "hidden = true"}},
		Rules:  []RoutingRuleSpec{{Type: "MATCH", Policy: "G"}},
	}
	in.Target = "surge"
	p, err := s.CreateProfile(sp.OwnerID, in)
	if err != nil {
		t.Fatal(err)
	}
	if p.Modules.Groups[0].Extra != "hidden=true" {
		t.Errorf("store did not keep normalized Extra: %+v", p.Modules.Groups[0])
	}

	// 六种客户端的导入结果都必须能通过 CleanModules（供 B 在导入时前置校验）。
	samples := map[string]struct {
		hint, raw string
		names     []string
	}{
		"mihomo":    {"mihomo", "proxy-groups:\n  - {name: G, type: select, proxies: [DIRECT], icon: 'i.png'}\nrules:\n  - MATCH,G\n", nil},
		"surge":     {"surge", "[Proxy Group]\nG = select, DIRECT, hidden=true\n[Rule]\nFINAL,G\n", nil},
		"surfboard": {"surfboard", "[Proxy Group]\nSub = subnet, default = DIRECT, SSID:Home = DIRECT\nG = select, DIRECT\n[Rule]\nFINAL,G\n", nil},
		"loon":      {"loon", "[Proxy Group]\nS = ssid, default=DIRECT, cellular=DIRECT\nG = select, DIRECT\n[Rule]\nFINAL,G\n[Remote Proxy]\nr = https://example.com/s\n", nil},
		"quanx":     {"quanx", "[policy]\nDH = dest-hash, A, direct\nQ = ssid, direct, direct\n[server_local]\n[filter_local]\nfinal, DH\n", nil},
		"singbox":   {"singbox", `{"outbounds":[{"type":"selector","tag":"G","outbounds":["n1"],"default":"n1","interrupt_exist_connections":true}],"route":{"rules":[{"domain":"a.com","port":[80],"action":"route","outbound":"G"}],"final":"G"}}`, []string{"n1"}},
	}
	for target, sc := range samples {
		imp, err := emit.ImportFullConfig(sc.raw, sc.hint, sc.names)
		if err != nil || imp.Target != target {
			t.Fatalf("import %s failed: gotTarget=%v err=%v", target, func() string {
				if imp == nil {
					return ""
				}
				return imp.Target
			}(), err)
		}
		pm := &ProfileModules{}
		pm.DNS = imp.Modules.DNS
		for _, g := range imp.Modules.Groups {
			pm.Groups = append(pm.Groups, ProxyGroupSpec{Name: g.Name, Type: g.Type, Members: append([]string(nil), g.Members...), URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance, Extra: g.Extra})
		}
		for _, r := range imp.Modules.Rules {
			pm.Rules = append(pm.Rules, RoutingRuleSpec{Type: r.Type, Value: r.Value, Policy: r.Policy, NoResolve: r.NoResolve, Behavior: r.Behavior, Format: r.Format, Options: r.Options})
		}
		cleaned, err := CleanModules(pm, target)
		if err != nil {
			t.Errorf("imported %s modules failed CleanModules: %v", target, err)
			continue
		}
		if target != "singbox" && len(cleaned.Groups) == 0 {
			t.Errorf("imported %s groups lost", target)
		}
	}
}
