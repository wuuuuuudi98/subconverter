package emit_test

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
	"subconverter/internal/profile"
)

// 经真实保存校验 profile.CleanModules 后渲染输出，验证否定 filter 保存校验不拒绝且语义保持。
func TestR3FilterSaveValidationThenRender(t *testing.T) {
	conv := func(mods emit.TemplateModules) *profile.ProfileModules {
		pm := &profile.ProfileModules{DNS: mods.DNS}
		for _, g := range mods.Groups {
			pm.Groups = append(pm.Groups, profile.ProxyGroupSpec{
				Name: g.Name, Type: g.Type, Members: append([]string(nil), g.Members...),
				URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance, Extra: g.Extra,
			})
		}
		for _, r := range mods.Rules {
			pm.Rules = append(pm.Rules, profile.RoutingRuleSpec{
				Type: r.Type, Value: r.Value, Policy: r.Policy, NoResolve: r.NoResolve,
				Behavior: r.Behavior, Format: r.Format, Options: r.Options,
			})
		}
		return pm
	}
	back := func(pm *profile.ProfileModules, target string, prune bool) emit.TemplateModules {
		m := emit.TemplateModules{Target: target, DNS: pm.DNS, PruneRefs: prune}
		for _, g := range pm.Groups {
			m.Groups = append(m.Groups, emit.ModuleGroup{
				Name: g.Name, Type: g.Type, Members: append([]string(nil), g.Members...),
				URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance, Extra: g.Extra,
			})
		}
		for _, r := range pm.Rules {
			m.Rules = append(m.Rules, emit.ModuleRule{
				Type: r.Type, Value: r.Value, Policy: r.Policy, NoResolve: r.NoResolve,
				Behavior: r.Behavior, Format: r.Format, Options: r.Options,
			})
		}
		return m
	}

	t.Run("mihomo", func(t *testing.T) {
		raw := `proxy-groups:
  - {name: Expire-Group, type: select, proxies: [Expire-1]}
  - {name: G, type: select, proxies: [DIRECT, Expire-Group], include-all: true, filter: '^(?!.*(Expire|DIRECT)).*$'}
rules:
  - MATCH,G
`
		imp, err := emit.ImportFullConfig(raw, "mihomo", []string{"HK-1", "JP-1", "Expire-1"})
		if err != nil {
			t.Fatal(err)
		}
		cleaned, err := profile.CleanModules(conv(imp.Modules), "mihomo")
		if err != nil {
			t.Fatalf("profile.CleanModules rejected negative FILTER member: %v", err)
		}
		mods := back(cleaned, "mihomo", true)
		nodes := []model.Proxy{
			{Type: model.ProxySS, Name: "HK-1", Server: "1.1.1.1", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
			{Type: model.ProxySS, Name: "JP-1", Server: "1.1.1.2", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
			{Type: model.ProxySS, Name: "Expire-1", Server: "1.1.1.3", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
		}
		out, _, err := emit.ExportMihomoWithModules(nodes, emit.ResolveImportedTemplate("mihomo", imp.Settings), mods)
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
		for _, g := range doc.Groups {
			if g.Name == "G" {
				want := []string{"DIRECT", "Expire-Group", "HK-1", "JP-1"}
				if strings.Join(g.Proxies, "|") != strings.Join(want, "|") {
					t.Fatalf("mihomo G proxies after save+render = %v, want %v\n%s", g.Proxies, want, out)
				}
				return
			}
		}
		t.Fatalf("group G missing in output:\n%s", out)
	})

	t.Run("surge", func(t *testing.T) {
		raw := "[Proxy Group]\nExpire-Group = select, Expire-1\nG = select, DIRECT, Expire-Group, policy-path=https://sub.example/n, policy-regex-filter=^(?!.*(Expire|DIRECT)).*$\n[Rule]\nFINAL,G\n"
		imp, err := emit.ImportFullConfig(raw, "surge", []string{"HK-1", "JP-1", "Expire-1"})
		if err != nil {
			t.Fatal(err)
		}
		cleaned, err := profile.CleanModules(conv(imp.Modules), "surge")
		if err != nil {
			t.Fatalf("profile.CleanModules rejected surge negative FILTER: %v", err)
		}
		mods := back(cleaned, "surge", true)
		nodes := []model.Proxy{
			{Type: model.ProxySS, Name: "HK-1", Server: "1.1.1.1", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
			{Type: model.ProxySS, Name: "JP-1", Server: "1.1.1.2", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
			{Type: model.ProxySS, Name: "Expire-1", Server: "1.1.1.3", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
		}
		out, _, names := emit.ExportSurgeResolvedWithNames(nodes, model.SurgeVer6, "", emit.ResolveImportedTemplate("surge", imp.Settings))
		out = emit.ApplyTemplateModules(model.TargetSurge, out, mods, names, nil)
		inG := false
		for _, ln := range strings.Split(out, "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(ln, "G = select,") {
				inG = true
				if !strings.Contains(ln, "DIRECT") || !strings.Contains(ln, "Expire-Group") || !strings.Contains(ln, "HK-1") || !strings.Contains(ln, "JP-1") || strings.Contains(ln, "Expire-1") {
					t.Fatalf("surge G line wrong after save+render: %q", ln)
				}
			}
		}
		if !inG {
			t.Fatalf("G group line missing in output:\n%s", out)
		}
	})
}
