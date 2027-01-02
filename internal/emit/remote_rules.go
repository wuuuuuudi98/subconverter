package emit

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

// normalizeModuleRule 统一大小写，并把 DOMAIN-SET 归一为 behavior=domain 的 RULE-SET。
// 旧版专家界面不认识 DOMAIN-SET，曾把它存成 DOMAIN-SUFFIX,<URL>；域名后缀不可能是 URL，据此还原。
func normalizeModuleRule(r ModuleRule) ModuleRule {
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	r.Behavior = strings.ToLower(strings.TrimSpace(r.Behavior))
	r.Format = strings.ToLower(strings.TrimSpace(r.Format))
	if r.Type == "DOMAIN-SET" || (r.Type == "DOMAIN-SUFFIX" && isHTTPRuleURL(r.Value)) {
		r.Type, r.Behavior = "RULE-SET", "domain"
	}
	return r
}

func supportsNoResolve(ruleType string) bool {
	return ruleType == "RULE-SET" || isIPRuleType(ruleType)
}

func ruleURLPath(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return strings.ToLower(u.Path)
	}
	return ""
}

func remoteRuleName(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "remote_" + hex.EncodeToString(sum[:5])
}

func mihomoRemoteRuleSpec(r ModuleRule) (behavior, format string) {
	p := ruleURLPath(r.Value)
	format = r.Format
	switch format {
	case "yaml", "text", "mrs":
	default:
		switch path.Ext(p) {
		case ".mrs":
			format = "mrs"
		case ".yaml", ".yml":
			format = "yaml"
		default:
			format = "text"
		}
	}
	behavior = r.Behavior
	switch behavior {
	case "domain", "ipcidr":
		return behavior, format
	}
	// mrs 只支持 domain / ipcidr，不能使用 classical。
	if format == "mrs" {
		if strings.Contains(p, "geoip") || strings.Contains(p, "ipcidr") {
			return "ipcidr", format
		}
		return "domain", format
	}
	return "classical", format
}

// addMihomoRuleProvider 在 rule-providers 中声明远程规则集，返回供 RULE-SET 引用的名称。
func addMihomoRuleProvider(root *yaml.Node, r ModuleRule) string {
	behavior, format := mihomoRemoteRuleSpec(r)
	name := remoteRuleName(r.Value, behavior, format)
	providers := yamlDeref(yamlMapGet(root, "rule-providers"))
	if providers == nil || providers.Kind != yaml.MappingNode {
		providers = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		yamlSetOrAppend(root, "rule-providers", providers)
	}
	ext := map[string]string{"mrs": ".mrs", "yaml": ".yaml", "text": ".txt"}[format]
	item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, kv := range [][3]string{
		{"type", "!!str", "http"}, {"behavior", "!!str", behavior}, {"format", "!!str", format},
		{"url", "!!str", r.Value}, {"path", "!!str", "./ruleset/" + name + ext}, {"interval", "!!int", "86400"},
	} {
		yamlSetOrAppend(item, kv[0], &yaml.Node{Kind: yaml.ScalarNode, Tag: kv[1], Value: kv[2]})
	}
	yamlSetOrAppend(providers, name, item)
	return name
}

// addSingBoxRuleSet 在 route.rule_set 中声明远程规则集；sing-box 只支持 .srs 与 JSON 源格式。
func addSingBoxRuleSet(route map[string]any, r ModuleRule) (string, bool) {
	format := r.Format
	switch format {
	case "binary", "source":
	default:
		switch path.Ext(ruleURLPath(r.Value)) {
		case ".srs":
			format = "binary"
		case ".json":
			format = "source"
		default:
			return "", false
		}
	}
	tag := remoteRuleName(r.Value, format)
	sets, _ := route["rule_set"].([]any)
	for _, item := range sets {
		if m, ok := item.(map[string]any); ok && m["tag"] == tag {
			return tag, true
		}
	}
	route["rule_set"] = append(sets, map[string]any{
		"tag": tag, "type": "remote", "format": format, "url": r.Value, "update_interval": "24h",
	})
	return tag, true
}

func yamlUseBlockStyle(n *yaml.Node) {
	yamlUseBlockStyleDepth(n, 0)
}

func yamlUseBlockStyleDepth(n *yaml.Node, depth int) {
	if n == nil || depth > 128 {
		return
	}
	n.Style &^= yaml.FlowStyle
	for _, c := range n.Content {
		yamlUseBlockStyleDepth(c, depth+1)
	}
}

func encodeYAMLBlock(n *yaml.Node) string {
	yamlUseBlockStyle(n)
	var buf strings.Builder
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if enc.Encode(n) != nil {
		return ""
	}
	_ = enc.Close()
	return strings.TrimSpace(buf.String())
}

// FormatInlineYAML 把旧方案中挤在一行的 YAML 映射展开为多行；已换行或无法解析的文本原样返回。
func FormatInlineYAML(text string) string {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "{") || strings.Contains(t, "\n") {
		return text
	}
	var doc yaml.Node
	if yaml.Unmarshal([]byte(t), &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode || yamlPrecheck(&doc) != nil {
		return text
	}
	if out := encodeYAMLBlock(doc.Content[0]); out != "" {
		return out
	}
	return text
}

// finalRulesLast 把兜底规则移到末尾：Loon / QuanX 的远程规则段写在本地规则之后，按段读取会排到 FINAL 后面。
func finalRulesLast(rules []ModuleRule) []ModuleRule {
	out := make([]ModuleRule, 0, len(rules))
	var finals []ModuleRule
	for _, r := range rules {
		if r.Type == "MATCH" || r.Type == "FINAL" {
			finals = append(finals, r)
		} else {
			out = append(out, r)
		}
	}
	return append(out, finals...)
}
