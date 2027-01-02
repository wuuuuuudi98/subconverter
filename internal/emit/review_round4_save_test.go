package emit_test

import (
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
	"subconverter/internal/profile"
)

func TestMihomoSelectURLIntervalAfterCleanModules(t *testing.T) {
	raw := `proxy-groups:
  - {name: G, type: select, url: http://www.gstatic.com/generate_204, interval: 300, proxies: [HK-1, JP-1]}
rules:
  - MATCH,G
`
	imp, err := emit.ImportFullConfig(raw, "mihomo", []string{"HK-1", "JP-1"})
	if err != nil {
		t.Fatal(err)
	}
	pm := &profile.ProfileModules{}
	for _, g := range imp.Modules.Groups {
		pm.Groups = append(pm.Groups, profile.ProxyGroupSpec{
			Name: g.Name, Type: g.Type, Members: append([]string(nil), g.Members...),
			URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance, Extra: g.Extra,
		})
	}
	for _, r := range imp.Modules.Rules {
		pm.Rules = append(pm.Rules, profile.RoutingRuleSpec{
			Type: r.Type, Value: r.Value, Policy: r.Policy, NoResolve: r.NoResolve, Options: r.Options,
		})
	}
	// 经保存校验
	cleaned, err := profile.CleanModules(pm, "mihomo")
	if err != nil {
		t.Fatalf("CleanModules failed for select url/interval: %v", err)
	}
	mods := emit.TemplateModules{Target: "mihomo", DNS: cleaned.DNS, PruneRefs: true}
	for _, g := range cleaned.Groups {
		mods.Groups = append(mods.Groups, emit.ModuleGroup{
			Name: g.Name, Type: g.Type, Members: g.Members, URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance, Extra: g.Extra,
		})
	}
	for _, r := range cleaned.Rules {
		mods.Rules = append(mods.Rules, emit.ModuleRule{Type: r.Type, Value: r.Value, Policy: r.Policy, NoResolve: r.NoResolve, Options: r.Options})
	}
	nodes := []model.Proxy{
		{Type: model.ProxySS, Name: "HK-1", Server: "1.1.1.1", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
		{Type: model.ProxySS, Name: "JP-1", Server: "1.1.1.2", Port: 8388, SS: &model.SSConfig{Cipher: "aes-128-gcm", Password: "x"}},
	}
	out, _, err := emit.ExportMihomoWithModules(nodes, emit.ResolveImportedTemplate("mihomo", imp.Settings), mods)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []map[string]any `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Groups) != 1 || doc.Groups[0]["url"] != "http://www.gstatic.com/generate_204" || doc.Groups[0]["interval"] != 300 {
		t.Fatalf("mihomo select url/interval lost after CleanModules and render:\n%s", out)
	}
}
