package emit

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

type ModuleGroup struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Members   []string `json:"members"`
	URL       string   `json:"url,omitempty"`
	Interval  int      `json:"interval,omitempty"`
	Tolerance int      `json:"tolerance,omitempty"`
}

type ModuleRule struct {
	Type      string `json:"type"`
	Value     string `json:"value,omitempty"`
	Policy    string `json:"policy"`
	NoResolve bool   `json:"no_resolve,omitempty"`
	// 仅用于值为 HTTP(S) URL 的 RULE-SET；留空按扩展名推断。
	Behavior string `json:"behavior,omitempty"`
	Format   string `json:"format,omitempty"`
}

type TemplateModules struct {
	Target   string        `json:"target"`
	Template string        `json:"template"`
	DNS      string        `json:"dns"`
	Groups   []ModuleGroup `json:"groups"`
	Rules    []ModuleRule  `json:"rules"`
}

func (m TemplateModules) IsEmpty() bool {
	return strings.TrimSpace(m.DNS) == "" && len(m.Groups) == 0 && len(m.Rules) == 0
}

var (
	modPlaceholderRe = regexp.MustCompile(`\{\{[A-Z0-9_]+\}\}`)
	modSentinelMap   = map[string]string{
		"{{PROXIES}}":               "__MOD_PH_PROXIES__",
		"{{ALL_NODES}}":             "__MOD_PH_ALL_NODES__",
		"{{AUTO_NODES}}":            "__MOD_PH_AUTO_NODES__",
		"{{AI_NODES}}":              "__MOD_PH_AI_NODES__",
		"{{REGION_GROUPS}}":         "__MOD_PH_REGION_GROUPS__",
		"{{REGION_GROUP_NAMES}}":    "__MOD_PH_REGION_GROUP_NAMES__",
		"{{AI_REGION_GROUP_NAMES}}": "__MOD_PH_AI_REGION_GROUP_NAMES__",
		"{{OUTBOUNDS}}":             "__MOD_PH_OUTBOUNDS__",
		"{{ENDPOINTS}}":             "__MOD_PH_ENDPOINTS__",
	}
	modSentinelRev = func() map[string]string {
		m := make(map[string]string, len(modSentinelMap))
		for k, v := range modSentinelMap {
			m[v] = k
		}
		return m
	}()
)

func restoreModuleSentinel(s string) string {
	if orig, ok := modSentinelRev[strings.TrimSpace(s)]; ok {
		return orig
	}
	return s
}

func ExtractTemplateModules(target, templateName string) (TemplateModules, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	switch t {
	case "mihomo", "clash", "clashr", "clash-verge", "flclash", "clash-party", "stash":
		t = "mihomo"
	case "singbox", "sing-box", "hiddify":
		t = "singbox"
	case "surge", "surge5", "surge6":
		t = "surge"
	case "surfboard":
		t = "surfboard"
	case "loon":
		t = "loon"
	case "quanx", "qx", "quantumult-x":
		t = "quanx"
	case "mixed", "shadowrocket", "auto", "":
		t = "mihomo"
	default:
		return TemplateModules{}, fmt.Errorf("unsupported target %q", target)
	}

	trimmedName := strings.TrimSpace(templateName)
	var norm string
	if trimmedName == "" || strings.EqualFold(trimmedName, "default") {
		norm = EffectiveDefaultTemplateFor(t)
	} else {
		var ok bool
		norm, ok = NormalizeTemplateFor(t, trimmedName)
		if !ok {
			return TemplateModules{}, fmt.Errorf("template %q not found for %s", trimmedName, t)
		}
	}
	raw, ok := GetTemplateRaw(t, norm)
	if !ok {
		return TemplateModules{}, fmt.Errorf("template %q not found for %s", norm, t)
	}

	out := TemplateModules{
		Target:   t,
		Template: norm,
		Groups:   []ModuleGroup{},
		Rules:    []ModuleRule{},
	}
	switch t {
	case "mihomo":
		extractMihomoModules(raw, &out)
	case "singbox":
		extractSingBoxModules(raw, &out)
	case "surge", "surfboard", "loon":
		extractINIModules(raw, t == "loon", &out)
	case "quanx":
		extractQuanXModules(raw, &out)
	}
	return out, nil
}

func extractMihomoModules(raw string, out *TemplateModules) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	sanitizedLines := make([]string, 0, len(lines))
	hasRegionGroups := false
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "{{PROXIES}}" {
			continue
		}
		if trim == "{{REGION_GROUPS}}" {
			hasRegionGroups = true
			continue
		}
		s := modPlaceholderRe.ReplaceAllStringFunc(ln, func(ph string) string {
			if sent, ok := modSentinelMap[ph]; ok {
				return `"` + sent + `"`
			}
			return `"` + ph + `"`
		})
		sanitizedLines = append(sanitizedLines, s)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(strings.Join(sanitizedLines, "\n")), &doc); err != nil || len(doc.Content) == 0 {
		return
	}
	root := yamlDeref(doc.Content[0])
	if root == nil || root.Kind != yaml.MappingNode {
		return
	}
	if dnsNode := yamlMapGet(root, "dns"); dnsNode != nil {
		out.DNS = encodeYAMLBlock(dnsNode)
	}
	if pgNode := yamlMapGet(root, "proxy-groups"); pgNode != nil && pgNode.Kind == yaml.SequenceNode {
		for _, item := range pgNode.Content {
			m := yamlDeref(item)
			if m == nil || m.Kind != yaml.MappingNode {
				continue
			}
			g := ModuleGroup{
				Name:    nodeScalarStr(yamlMapGet(m, "name")),
				Type:    nodeScalarStr(yamlMapGet(m, "type")),
				URL:     nodeScalarStr(yamlMapGet(m, "url")),
				Members: []string{},
			}
			if g.Name == "" {
				continue
			}
			if g.Type == "" {
				g.Type = "select"
			}
			if iv, err := strconv.Atoi(nodeScalarStr(yamlMapGet(m, "interval"))); err == nil && iv > 0 {
				g.Interval = iv
			}
			if tol, err := strconv.Atoi(nodeScalarStr(yamlMapGet(m, "tolerance"))); err == nil && tol > 0 {
				g.Tolerance = tol
			}
			if pSeq := yamlMapGet(m, "proxies"); pSeq != nil && pSeq.Kind == yaml.SequenceNode {
				for _, elem := range pSeq.Content {
					if sv := restoreModuleSentinel(nodeScalarStr(elem)); sv != "" {
						g.Members = append(g.Members, sv)
					}
				}
			}
			out.Groups = append(out.Groups, g)
		}
	}
	if hasRegionGroups {
		for _, spec := range defaultRegionSpecs() {
			out.Groups = append(out.Groups, ModuleGroup{
				Name:      spec.name,
				Type:      "url-test",
				Members:   []string{"{{REGION_NODES:" + spec.name + "}}"},
				URL:       "http://www.gstatic.com/generate_204",
				Interval:  300,
				Tolerance: 50,
			})
		}
	}
	if rulesNode := yamlMapGet(root, "rules"); rulesNode != nil && rulesNode.Kind == yaml.SequenceNode {
		for _, elem := range rulesNode.Content {
			if r, ok := parseModuleRuleLine(nodeScalarStr(elem)); ok {
				out.Rules = append(out.Rules, r)
			}
		}
	}
}

func nodeScalarStr(n *yaml.Node) string {
	n = yamlDeref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return strings.TrimSpace(n.Value)
}

func parseModuleRuleLine(line string) (ModuleRule, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") || strings.HasPrefix(s, "//") {
		return ModuleRule{}, false
	}
	parts := splitCSVFields(s)
	if len(parts) < 2 {
		return ModuleRule{}, false
	}
	rt := strings.ToUpper(strings.TrimSpace(parts[0]))
	if rt == "MATCH" || rt == "FINAL" {
		return ModuleRule{Type: rt, Policy: strings.TrimSpace(parts[1])}, true
	}
	if len(parts) < 3 {
		return ModuleRule{}, false
	}
	r := ModuleRule{
		Type:   rt,
		Value:  strings.TrimSpace(parts[1]),
		Policy: strings.TrimSpace(parts[2]),
	}
	for _, extra := range parts[3:] {
		if strings.EqualFold(strings.TrimSpace(extra), "no-resolve") {
			r.NoResolve = true
		}
	}
	return normalizeModuleRule(r), true
}

func extractSingBoxModules(raw string, out *TemplateModules) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return
	}
	if dnsObj, ok := doc["dns"]; ok && dnsObj != nil {
		if b, err := json.MarshalIndent(dnsObj, "", "  "); err == nil {
			out.DNS = string(b)
		}
	}
	if obs, ok := doc["outbounds"].([]any); ok {
		for _, item := range obs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			typ, _ := m["type"].(string)
			tag, _ := m["tag"].(string)
			if tag == "" || (typ != "selector" && typ != "urltest") {
				continue
			}
			g := ModuleGroup{
				Name:    tag,
				Type:    "select",
				Members: []string{},
			}
			if typ == "urltest" {
				g.Type = "url-test"
			}
			if u, ok := m["url"].(string); ok {
				g.URL = u
			}
			if iv, ok := m["interval"].(string); ok && iv != "" {
				if d, err := time.ParseDuration(iv); err == nil && d > 0 {
					g.Interval = int(d.Seconds())
				}
			}
			if tol, ok := m["tolerance"].(float64); ok && tol > 0 {
				g.Tolerance = int(tol)
			}
			if arr, ok := m["outbounds"].([]any); ok {
				for _, mb := range arr {
					if s, ok := mb.(string); ok && s != "" {
						g.Members = append(g.Members, s)
					}
				}
			}
			out.Groups = append(out.Groups, g)
		}
	}
	if routeObj, ok := doc["route"].(map[string]any); ok {
		if rArr, ok := routeObj["rules"].([]any); ok {
			for _, item := range rArr {
				rm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				action, _ := rm["action"].(string)
				if action == "sniff" || action == "hijack-dns" {
					continue
				}
				pol, _ := rm["outbound"].(string)
				if action == "reject" {
					pol = "REJECT"
				}
				if pol == "" {
					continue
				}
				extractSingBoxRuleMap(rm, pol, &out.Rules)
			}
		}
		if fin, ok := routeObj["final"].(string); ok && fin != "" {
			out.Rules = append(out.Rules, ModuleRule{Type: "MATCH", Policy: fin})
		}
	}
}

func extractSingBoxRuleMap(rm map[string]any, pol string, dst *[]ModuleRule) {
	pushValues := func(rtype string, v any) {
		switch x := v.(type) {
		case string:
			if x != "" {
				*dst = append(*dst, ModuleRule{Type: rtype, Value: x, Policy: pol})
			}
		case []any:
			for _, elem := range x {
				if s, ok := elem.(string); ok && s != "" {
					*dst = append(*dst, ModuleRule{Type: rtype, Value: s, Policy: pol})
				}
			}
		}
	}
	if v, ok := rm["rule_set"]; ok {
		pushValues("RULE-SET", v)
		return
	}
	if v, ok := rm["domain"]; ok {
		pushValues("DOMAIN", v)
		return
	}
	if v, ok := rm["domain_suffix"]; ok {
		pushValues("DOMAIN-SUFFIX", v)
		return
	}
	if v, ok := rm["domain_keyword"]; ok {
		pushValues("DOMAIN-KEYWORD", v)
		return
	}
	if v, ok := rm["ip_cidr"]; ok {
		pushValues("IP-CIDR", v)
		return
	}
	if v, ok := rm["geoip"]; ok {
		pushValues("GEOIP", v)
		return
	}
	if v, ok := rm["ip_is_private"].(bool); ok && v {
		*dst = append(*dst, ModuleRule{Type: "IP-CIDR", Value: "127.0.0.0/8", Policy: pol})
	}
}

func extractINIModules(raw string, isLoon bool, out *TemplateModules) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	section := ""
	var dnsLines []string
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "//") {
			continue
		}
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			section = strings.ToLower(trim)
			continue
		}
		switch section {
		case "[general]":
			low := strings.ToLower(trim)
			if strings.HasPrefix(low, "dns-server") || strings.HasPrefix(low, "encrypted-dns-server") || strings.HasPrefix(low, "doh-server") || strings.HasPrefix(low, "doh-follow-outbound-mode") {
				dnsLines = append(dnsLines, trim)
			}
		case "[proxy group]":
			if trim == "{{REGION_GROUPS}}" {
				for _, spec := range defaultRegionSpecs() {
					out.Groups = append(out.Groups, ModuleGroup{
						Name:      spec.name,
						Type:      "url-test",
						Members:   []string{"{{REGION_NODES:" + spec.name + "}}"},
						URL:       "http://www.gstatic.com/generate_204",
						Interval:  300,
						Tolerance: 50,
					})
				}
				continue
			}
			eq := strings.IndexByte(trim, '=')
			if eq <= 0 {
				continue
			}
			name := strings.TrimSpace(trim[:eq])
			parts := splitCSVFields(trim[eq+1:])
			if len(parts) == 0 {
				continue
			}
			g := ModuleGroup{Name: name, Type: strings.ToLower(strings.TrimSpace(parts[0])), Members: []string{}}
			for _, tok := range parts[1:] {
				t := strings.TrimSpace(tok)
				if t == "" {
					continue
				}
				if kvEq := strings.IndexByte(t, '='); kvEq > 0 {
					k := strings.ToLower(strings.TrimSpace(t[:kvEq]))
					v := strings.TrimSpace(t[kvEq+1:])
					switch k {
					case "url":
						g.URL = v
					case "interval":
						if iv, err := strconv.Atoi(v); err == nil {
							g.Interval = iv
						}
					case "tolerance":
						if tol, err := strconv.Atoi(v); err == nil {
							g.Tolerance = tol
						}
					}
					continue
				}
				g.Members = append(g.Members, t)
			}
			out.Groups = append(out.Groups, g)
		case "[rule]":
			if r, ok := parseModuleRuleLine(trim); ok {
				out.Rules = append(out.Rules, r)
			}
		case "[remote rule]":
			if isLoon {
				parts := splitCSVFields(trim)
				if len(parts) >= 2 {
					pol := iniParamValue(parts[1:], "policy")
					if pol != "" {
						out.Rules = append(out.Rules, ModuleRule{Type: "RULE-SET", Value: parts[0], Policy: pol})
					}
				}
			}
		}
	}
	out.DNS = strings.Join(dnsLines, "\n")
	out.Rules = finalRulesLast(out.Rules)
}

func extractQuanXModules(raw string, out *TemplateModules) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	section := ""
	var dnsLines []string
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			section = strings.ToLower(trim)
			continue
		}
		switch section {
		case "[dns]":
			dnsLines = append(dnsLines, trim)
		case "[policy]":
			eq := strings.IndexByte(trim, '=')
			if eq <= 0 {
				continue
			}
			rawType := strings.ToLower(strings.TrimSpace(trim[:eq]))
			parts := splitCSVFields(trim[eq+1:])
			if len(parts) == 0 {
				continue
			}
			gtype := "select"
			if strings.Contains(rawType, "latency") || strings.Contains(rawType, "url") {
				gtype = "url-test"
			} else if strings.Contains(rawType, "available") {
				gtype = "fallback"
			}
			g := ModuleGroup{Name: strings.TrimSpace(parts[0]), Type: gtype, Members: []string{}}
			for _, tok := range parts[1:] {
				t := strings.TrimSpace(tok)
				if t == "" || strings.Contains(t, "=") {
					continue
				}
				g.Members = append(g.Members, t)
			}
			out.Groups = append(out.Groups, g)
		case "[filter_local]":
			if r, ok := parseModuleRuleLine(trim); ok {
				out.Rules = append(out.Rules, r)
			}
		case "[filter_remote]":
			parts := splitCSVFields(trim)
			if len(parts) >= 2 {
				pol := iniParamValue(parts[1:], "force-policy", "policy")
				if pol != "" {
					out.Rules = append(out.Rules, ModuleRule{Type: "RULE-SET", Value: parts[0], Policy: pol})
				}
			}
		}
	}
	out.DNS = strings.Join(dnsLines, "\n")
	out.Rules = finalRulesLast(out.Rules)
}

func expandModuleMembers(members []string, exportedNames []string, directPolicy string) []string {
	autoNodes := exportedNames
	if len(autoNodes) == 0 {
		autoNodes = []string{directPolicy}
	}
	aiNodes := filterAINodes(exportedNames)
	regionNames, aiRegionNames, grouped := matchRegions(exportedNames)
	regionByName := make(map[string][]string, len(regionNames))
	for i, rn := range regionNames {
		if i < len(grouped) {
			regionByName[rn] = grouped[i]
		}
	}

	seen := make(map[string]bool, len(members)+len(exportedNames))
	out := make([]string, 0, len(members)+len(exportedNames))
	push := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	for _, m := range members {
		t := strings.TrimSpace(m)
		switch {
		case t == "{{ALL_NODES}}":
			for _, n := range exportedNames {
				push(n)
			}
		case t == "{{AUTO_NODES}}":
			for _, n := range autoNodes {
				push(n)
			}
		case t == "{{AI_NODES}}":
			for _, n := range aiNodes {
				push(n)
			}
		case t == "{{REGION_GROUP_NAMES}}":
			for _, rn := range regionNames {
				push(rn)
			}
		case t == "{{AI_REGION_GROUP_NAMES}}":
			for _, rn := range aiRegionNames {
				push(rn)
			}
		case strings.HasPrefix(t, "{{REGION_NODES:") && strings.HasSuffix(t, "}}"):
			rkey := strings.TrimSuffix(strings.TrimPrefix(t, "{{REGION_NODES:"), "}}")
			for _, n := range regionByName[rkey] {
				push(n)
			}
		default:
			push(t)
		}
	}
	if len(out) == 0 {
		out = append(out, directPolicy)
	}
	return out
}

func ApplyTemplateModules(target model.Target, baseRendered string, mods TemplateModules, exportedNames []string, rep *report.Report) string {
	if mods.IsEmpty() {
		return baseRendered
	}
	switch target {
	case model.TargetMihomo:
		return applyMihomoModules(baseRendered, mods, exportedNames, rep)
	case model.TargetSingBox:
		return applySingBoxModules(baseRendered, mods, exportedNames, rep)
	case model.TargetSurge, model.TargetSurfboard, model.TargetLoon:
		return applyINIModules(target, baseRendered, mods, exportedNames, rep)
	case model.TargetQuanX:
		return applyQuanXModules(baseRendered, mods, exportedNames)
	default:
		return baseRendered
	}
}

func yamlSetOrAppend(m *yaml.Node, key string, val *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if yamlDeref(m.Content[i]).Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val)
}

func applyMihomoModules(rendered string, mods TemplateModules, exportedNames []string, rep *report.Report) string {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return rendered
	}
	root := yamlDeref(doc.Content[0])
	if root == nil || root.Kind != yaml.MappingNode {
		return rendered
	}

	if dnsText := strings.TrimSpace(mods.DNS); dnsText != "" {
		var dnsDoc yaml.Node
		if err := yaml.Unmarshal([]byte(dnsText), &dnsDoc); err == nil && len(dnsDoc.Content) > 0 {
			dn := dnsDoc.Content[0]
			if dn.Kind == yaml.MappingNode {
				if inner := yamlMapGet(dn, "dns"); inner != nil && inner.Kind == yaml.MappingNode {
					dn = inner
				}
				yamlUseBlockStyle(dn)
				yamlSetOrAppend(root, "dns", dn)
			}
		}
	}

	if len(mods.Groups) > 0 {
		pgSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, g := range mods.Groups {
			members := expandModuleMembers(g.Members, exportedNames, "DIRECT")
			gm := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			yamlSetOrAppend(gm, "name", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: g.Name})
			gtype := g.Type
			if gtype == "" {
				gtype = "select"
			}
			yamlSetOrAppend(gm, "type", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: gtype})
			if gtype == "url-test" || gtype == "fallback" || gtype == "load-balance" {
				u := g.URL
				if u == "" {
					u = "http://www.gstatic.com/generate_204"
				}
				iv := g.Interval
				if iv <= 0 {
					iv = 300
				}
				yamlSetOrAppend(gm, "url", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: u})
				yamlSetOrAppend(gm, "interval", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(iv)})
				if gtype == "url-test" && g.Tolerance > 0 {
					yamlSetOrAppend(gm, "tolerance", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(g.Tolerance)})
				}
			}
			mSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			for _, mb := range members {
				mSeq.Content = append(mSeq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: mb})
			}
			yamlSetOrAppend(gm, "proxies", mSeq)
			pgSeq.Content = append(pgSeq.Content, gm)
		}
		yamlSetOrAppend(root, "proxy-groups", pgSeq)
	}

	if len(mods.Rules) > 0 {
		rSeq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, r := range mods.Rules {
			r = normalizeModuleRule(r)
			rt := r.Type
			if rt == "RULE-SET" && isHTTPRuleURL(r.Value) {
				r.Value = addMihomoRuleProvider(root, r)
			}
			var line string
			if rt == "MATCH" || rt == "FINAL" {
				line = "MATCH," + r.Policy
			} else {
				line = rt + "," + r.Value + "," + r.Policy
				if r.NoResolve && supportsNoResolve(rt) {
					line += ",no-resolve"
				}
			}
			rSeq.Content = append(rSeq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: line})
		}
		yamlSetOrAppend(root, "rules", rSeq)
	}

	var out strings.Builder
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return rendered
	}
	_ = enc.Close()
	return sanitizeMihomoYAMLChains(out.String(), rep)
}

func applySingBoxModules(rendered string, mods TemplateModules, exportedNames []string, rep *report.Report) string {
	var doc map[string]any
	if err := json.Unmarshal([]byte(rendered), &doc); err != nil || doc == nil {
		return rendered
	}
	if dnsText := strings.TrimSpace(mods.DNS); dnsText != "" {
		var dnsObj map[string]any
		if err := json.Unmarshal([]byte(dnsText), &dnsObj); err == nil && dnsObj != nil {
			if inner, ok := dnsObj["dns"].(map[string]any); ok {
				dnsObj = inner
			}
			doc["dns"] = dnsObj
		}
	}
	if len(mods.Groups) > 0 {
		var nonGroups []any
		if obs, ok := doc["outbounds"].([]any); ok {
			for _, item := range obs {
				if m, ok := item.(map[string]any); ok {
					typ, _ := m["type"].(string)
					if typ == "selector" || typ == "urltest" {
						continue
					}
				}
				nonGroups = append(nonGroups, item)
			}
		}
		newObs := make([]any, 0, len(mods.Groups)+len(nonGroups))
		for _, g := range mods.Groups {
			members := expandModuleMembers(g.Members, exportedNames, "direct")
			for i, mb := range members {
				if strings.EqualFold(mb, "DIRECT") {
					members[i] = "direct"
				}
			}
			typ := "selector"
			if g.Type == "url-test" || g.Type == "fallback" || g.Type == "load-balance" {
				typ = "urltest"
			}
			gm := map[string]any{
				"type":      typ,
				"tag":       g.Name,
				"outbounds": members,
			}
			if typ == "urltest" {
				u := g.URL
				if u == "" {
					u = "http://www.gstatic.com/generate_204"
				}
				iv := g.Interval
				if iv <= 0 {
					iv = 300
				}
				gm["url"] = u
				gm["interval"] = fmt.Sprintf("%ds", iv)
				if g.Tolerance > 0 {
					gm["tolerance"] = g.Tolerance
				}
			} else if len(members) > 0 {
				gm["default"] = members[0]
			}
			newObs = append(newObs, gm)
		}
		newObs = append(newObs, nonGroups...)
		doc["outbounds"] = newObs
	}
	if len(mods.Rules) > 0 {
		routeObj, _ := doc["route"].(map[string]any)
		if routeObj == nil {
			routeObj = map[string]any{}
			doc["route"] = routeObj
		}
		rules := []any{
			map[string]any{"action": "sniff"},
			map[string]any{"protocol": "dns", "action": "hijack-dns"},
		}
		for _, r := range mods.Rules {
			r = normalizeModuleRule(r)
			rt, pol := r.Type, r.Policy
			if strings.EqualFold(pol, "DIRECT") {
				pol = "direct"
			}
			if rt == "MATCH" || rt == "FINAL" {
				routeObj["final"] = pol
				continue
			}
			entry := map[string]any{}
			if strings.EqualFold(pol, "REJECT") {
				entry["action"] = "reject"
			} else {
				entry["action"] = "route"
				entry["outbound"] = pol
			}
			switch rt {
			case "RULE-SET":
				if isHTTPRuleURL(r.Value) {
					tag, ok := addSingBoxRuleSet(routeObj, r)
					if !ok {
						if rep != nil {
							rep.AddDegrade("rule_set_unsupported")
						}
						continue
					}
					r.Value = tag
				}
				entry["rule_set"] = r.Value
			case "DOMAIN":
				entry["domain"] = []string{r.Value}
			case "DOMAIN-SUFFIX":
				entry["domain_suffix"] = []string{r.Value}
			case "DOMAIN-KEYWORD":
				entry["domain_keyword"] = []string{r.Value}
			case "IP-CIDR", "IP-CIDR6":
				entry["ip_cidr"] = []string{r.Value}
			case "GEOIP":
				entry["geoip"] = []string{strings.ToLower(r.Value)}
			default:
				continue
			}
			rules = append(rules, entry)
		}
		routeObj["rules"] = rules
	}
	cleanSingBoxChains(doc, rep)
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return rendered
	}
	return string(b) + "\n"
}

func replaceINISection(rendered, sectionHeader string, newLines []string) string {
	lines := strings.Split(strings.ReplaceAll(rendered, "\r\n", "\n"), "\n")
	start, end := -1, len(lines)
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			if start >= 0 {
				end = i
				break
			}
			if strings.EqualFold(trim, sectionHeader) {
				start = i
			}
		}
	}
	block := make([]string, 0, len(newLines)+2)
	block = append(block, sectionHeader)
	block = append(block, newLines...)
	block = append(block, "")
	if start < 0 {
		out := append(lines, "")
		out = append(out, block...)
		return strings.Join(out, "\n")
	}
	out := make([]string, 0, len(lines)+len(block))
	out = append(out, lines[:start]...)
	out = append(out, block...)
	out = append(out, lines[end:]...)
	return strings.Join(out, "\n")
}

func sanitizeINIDNSLine(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "[") {
		return ""
	}
	return s
}

func sanitizeQuanXToken(raw string) string {
	return strings.TrimSpace(strings.ReplaceAll(cleanInline(raw), ",", " "))
}

func splitQuotedCSV(s string) []string {
	var parts []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote {
			cur.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			cur.WriteByte(c)
		} else if c == ',' {
			parts = append(parts, strings.TrimSpace(cur.String()))
			cur.Reset()
		} else {
			cur.WriteByte(c)
		}
	}
	if last := strings.TrimSpace(cur.String()); last != "" || len(parts) > 0 {
		parts = append(parts, last)
	}
	return parts
}

func unquoteINIVal(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		var b strings.Builder
		for i := 1; i < len(v)-1; i++ {
			if v[i] == '\\' && i+1 < len(v)-1 {
				i++
			}
			b.WriteByte(v[i])
		}
		return b.String()
	}
	return v
}

func extractINIProxyUnderlying(rendered string) (map[string]bool, map[string]string) {
	nodeSet := make(map[string]bool)
	underlying := make(map[string]string)
	inProxy := false
	for _, ln := range strings.Split(strings.ReplaceAll(rendered, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			inProxy = strings.EqualFold(trim, "[Proxy]")
			continue
		}
		if !inProxy || trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		eq := strings.IndexByte(trim, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(trim[:eq])
		if name == "" {
			continue
		}
		nodeSet[name] = true
		for _, tok := range splitQuotedCSV(trim[eq+1:]) {
			if strings.HasPrefix(strings.ToLower(tok), "underlying-proxy=") {
				if val := unquoteINIVal(tok[len("underlying-proxy="):]); val != "" {
					underlying[name] = val
				}
				break
			}
		}
	}
	return nodeSet, underlying
}

func stripINIProxyUnderlying(rendered string, stripNodes map[string]bool) string {
	if len(stripNodes) == 0 {
		return rendered
	}
	lines := strings.Split(strings.ReplaceAll(rendered, "\r\n", "\n"), "\n")
	inProxy := false
	for i, ln := range lines {
		trim := strings.TrimSpace(ln)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			inProxy = strings.EqualFold(trim, "[Proxy]")
			continue
		}
		if !inProxy || trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		eq := strings.IndexByte(trim, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(trim[:eq])
		if !stripNodes[name] {
			continue
		}
		toks := splitQuotedCSV(trim[eq+1:])
		kept := make([]string, 0, len(toks))
		for _, tok := range toks {
			if strings.HasPrefix(strings.ToLower(tok), "underlying-proxy=") {
				continue
			}
			kept = append(kept, tok)
		}
		lines[i] = name + " = " + strings.Join(kept, ", ")
	}
	return strings.Join(lines, "\n")
}

func applyINIModules(target model.Target, rendered string, mods TemplateModules, exportedNames []string, rep *report.Report) string {
	out := rendered
	if dnsText := strings.TrimSpace(mods.DNS); dnsText != "" {
		lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
		var res []string
		inGen := false
		inserted := false
		for _, ln := range lines {
			trim := strings.TrimSpace(ln)
			if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
				if inGen && !inserted {
					for _, dl := range strings.Split(strings.ReplaceAll(dnsText, "\r\n", "\n"), "\n") {
						if s := sanitizeINIDNSLine(dl); s != "" {
							res = append(res, s)
						}
					}
					inserted = true
				}
				inGen = strings.EqualFold(trim, "[General]")
				res = append(res, ln)
				continue
			}
			if inGen {
				low := strings.ToLower(trim)
				if strings.HasPrefix(low, "dns-server") || strings.HasPrefix(low, "encrypted-dns-server") || strings.HasPrefix(low, "doh-server") || strings.HasPrefix(low, "doh-follow-outbound-mode") {
					continue
				}
			}
			res = append(res, ln)
		}
		if inGen && !inserted {
			for _, dl := range strings.Split(strings.ReplaceAll(dnsText, "\r\n", "\n"), "\n") {
				if s := sanitizeINIDNSLine(dl); s != "" {
					res = append(res, s)
				}
			}
		}
		out = strings.Join(res, "\n")
	}

	if len(mods.Groups) > 0 {
		knownGroups := make(map[string]bool, len(mods.Groups))
		expandedMembers := make([][]string, len(mods.Groups))
		for i, g := range mods.Groups {
			knownGroups[g.Name] = true
			expandedMembers[i] = expandModuleMembers(g.Members, exportedNames, "DIRECT")
		}

		// Re-run dangling dialer & cycle validation against the final custom [Proxy Group] graph.
		if target == model.TargetSurge || target == model.TargetSurfboard {
			nodeSet, underlyingByName := extractINIProxyUnderlying(out)
			stripNodes := make(map[string]bool)
			for nodeName, dialer := range underlyingByName {
				if !nodeSet[nodeName] {
					continue
				}
				if dialer == nodeName || (!nodeSet[dialer] && !knownGroups[dialer] && !strings.EqualFold(dialer, "DIRECT") && !strings.EqualFold(dialer, "REJECT")) {
					stripNodes[nodeName] = true
					delete(underlyingByName, nodeName)
					if rep != nil {
						rep.AddDegrade("underlying_proxy_omitted")
					}
				}
			}
			for pass := 0; pass <= len(mods.Groups); pass++ {
				if len(underlyingByName) == 0 {
					break
				}
				edges := make(map[string][]string, len(mods.Groups))
				direct := make(map[string][]string, len(mods.Groups))
				for i, g := range mods.Groups {
					for _, m := range expandedMembers[i] {
						if knownGroups[m] {
							edges[g.Name] = append(edges[g.Name], m)
						} else if nodeSet[m] {
							direct[g.Name] = append(direct[g.Name], m)
						}
					}
				}
				exByGroup := computeGroupExclusions(knownGroups, edges, direct, underlyingByName)
				brokeEmpty := false
				for i, g := range mods.Groups {
					ex := exByGroup[g.Name]
					if len(ex) == 0 {
						continue
					}
					filtered := filterExcludedStrings(expandedMembers[i], ex)
					if len(filtered) > 0 {
						expandedMembers[i] = filtered
						continue
					}
					// Pruning would empty this group; break the cycle by stripping underlying-proxy from nodes dialing this group.
					for nodeName, dialer := range underlyingByName {
						if dialer == g.Name || ex[nodeName] {
							stripNodes[nodeName] = true
							delete(underlyingByName, nodeName)
							if rep != nil {
								rep.AddDegrade("underlying_proxy_omitted")
							}
							brokeEmpty = true
						}
					}
				}
				if !brokeEmpty {
					break
				}
			}
			if len(stripNodes) > 0 {
				out = stripINIProxyUnderlying(out, stripNodes)
			}
		}

		pgLines := make([]string, 0, len(mods.Groups))
		for i, g := range mods.Groups {
			members := expandedMembers[i]
			gtype := g.Type
			if gtype == "" {
				gtype = "select"
			}
			var csv string
			if target == model.TargetSurge {
				csv = writeSurgeCSV(members)
			} else {
				csv = writeConfGroupCSV(members)
			}
			line := surgePolicyName(g.Name) + " = " + gtype + ", " + csv
			if gtype == "url-test" || gtype == "fallback" || gtype == "load-balance" {
				u := g.URL
				if u == "" {
					u = "http://www.gstatic.com/generate_204"
				}
				iv := g.Interval
				if iv <= 0 {
					iv = 300
				}
				line += ", url=" + u + ", interval=" + strconv.Itoa(iv)
				if gtype == "url-test" && g.Tolerance > 0 {
					line += ", tolerance=" + strconv.Itoa(g.Tolerance)
				}
			}
			pgLines = append(pgLines, line)
		}
		out = replaceINISection(out, "[Proxy Group]", pgLines)
	}

	if len(mods.Rules) > 0 {
		ruleLines := make([]string, 0, len(mods.Rules))
		var loonRemotes []string
		for _, r := range mods.Rules {
			r = normalizeModuleRule(r)
			rt := r.Type
			if rt == "MATCH" || rt == "FINAL" {
				ruleLines = append(ruleLines, "FINAL,"+r.Policy)
				continue
			}
			if target == model.TargetLoon && rt == "RULE-SET" && isHTTPRuleURL(r.Value) {
				loonRemotes = append(loonRemotes, fmt.Sprintf("%s,policy=%s,enabled=true", r.Value, r.Policy))
				continue
			}
			if rt == "RULE-SET" && r.Behavior == "domain" && target != model.TargetLoon && isHTTPRuleURL(r.Value) {
				rt = "DOMAIN-SET"
			}
			ln := rt + "," + r.Value + "," + r.Policy
			if r.NoResolve && target != model.TargetSurfboard && supportsNoResolve(rt) {
				ln += ",no-resolve"
			}
			ruleLines = append(ruleLines, ln)
		}
		out = replaceINISection(out, "[Rule]", ruleLines)
		if target == model.TargetLoon {
			out = replaceINISection(out, "[Remote Rule]", loonRemotes)
		}
	}
	return out
}

func applyQuanXModules(rendered string, mods TemplateModules, exportedNames []string) string {
	out := rendered
	if dnsText := strings.TrimSpace(mods.DNS); dnsText != "" {
		var dnsLines []string
		for _, ln := range strings.Split(strings.ReplaceAll(dnsText, "\r\n", "\n"), "\n") {
			if s := sanitizeINIDNSLine(ln); s != "" {
				dnsLines = append(dnsLines, s)
			}
		}
		out = replaceINISection(out, "[dns]", dnsLines)
	}
	if len(mods.Groups) > 0 {
		pLines := make([]string, 0, len(mods.Groups))
		for _, g := range mods.Groups {
			members := expandModuleMembers(g.Members, exportedNames, "direct")
			cleanMembers := make([]string, 0, len(members))
			for _, mb := range members {
				if strings.EqualFold(mb, "DIRECT") {
					cleanMembers = append(cleanMembers, "direct")
				} else if strings.EqualFold(mb, "REJECT") {
					cleanMembers = append(cleanMembers, "reject")
				} else if cm := sanitizeQuanXToken(mb); cm != "" {
					cleanMembers = append(cleanMembers, cm)
				}
			}
			if len(cleanMembers) == 0 {
				cleanMembers = []string{"direct"}
			}
			kind := "static"
			if g.Type == "url-test" {
				kind = "url-latency-benchmark"
			} else if g.Type == "fallback" {
				kind = "available"
			}
			gname := sanitizeQuanXToken(g.Name)
			if gname == "" {
				continue
			}
			pLines = append(pLines, kind+" = "+gname+", "+strings.Join(cleanMembers, ", "))
		}
		out = replaceINISection(out, "[policy]", pLines)
	}
	if len(mods.Rules) > 0 {
		var localLines, remoteLines []string
		for _, r := range mods.Rules {
			r = normalizeModuleRule(r)
			rt, pol := strings.ToLower(r.Type), r.Policy
			if strings.EqualFold(pol, "DIRECT") {
				pol = "direct"
			} else if strings.EqualFold(pol, "REJECT") {
				pol = "reject"
			}
			if rt == "match" || rt == "final" {
				localLines = append(localLines, "final, "+pol)
				continue
			}
			if rt == "rule-set" && isHTTPRuleURL(r.Value) {
				remoteLines = append(remoteLines, fmt.Sprintf("%s, force-policy=%s, enabled=true", r.Value, pol))
				continue
			}
			switch rt {
			case "domain":
				rt = "host"
			case "domain-suffix":
				rt = "host-suffix"
			case "domain-keyword":
				rt = "host-keyword"
			case "domain-wildcard":
				rt = "host-wildcard"
			case "ip-cidr6":
				rt = "ip6-cidr"
			}
			localLines = append(localLines, rt+", "+r.Value+", "+pol)
		}
		out = replaceINISection(out, "[filter_local]", localLines)
		out = replaceINISection(out, "[filter_remote]", remoteLines)
	}
	return out
}
