package emit

import (
	"embed"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed templates/mihomo/*.yaml templates/surge/*.conf
var templateFS embed.FS

const (
	TemplateBalanced  = "balanced"
	TemplateRegion    = "region"
	TemplateWhitelist = "whitelist"
	TemplateMinimal   = "minimal"
	DefaultTemplate   = TemplateBalanced
)

type regionRule struct {
	name  string
	forAI bool
	re    *regexp.Regexp
}

var (
	regionRules = []regionRule{
		{name: "HK", forAI: false, re: regexp.MustCompile(`(?i)(港|HK|Hong\s?Kong|🇭🇰)`)},
		{name: "TW", forAI: true, re: regexp.MustCompile(`(?i)(台|TW|Taiwan|新北|彰化|🇹🇼)`)},
		{name: "JP", forAI: true, re: regexp.MustCompile(`(?i)(日|JP|Japan|东京|大阪|🇯🇵)`)},
		{name: "SG", forAI: true, re: regexp.MustCompile(`(?i)(新|坡|SG|Singapore|狮城|🇸🇬)`)},
		{name: "US", forAI: true, re: regexp.MustCompile(`(?i)(美|US|United\s?States|America|洛杉矶|硅谷|圣何塞|🇺🇸)`)},
	}
	aiExcludeRe = regexp.MustCompile(`(?i)(港|HK|Hong\s?Kong|🇭🇰|澳|MO|Macau)`)
)

// NormalizeTemplate validates and normalizes a template name.
// Empty string or "default" resolves to DefaultTemplate.
func NormalizeTemplate(raw string) (string, bool) {
	key := strings.ToLower(strings.TrimSpace(raw))
	switch key {
	case "", "default", TemplateBalanced:
		return TemplateBalanced, true
	case TemplateRegion:
		return TemplateRegion, true
	case TemplateWhitelist:
		return TemplateWhitelist, true
	case TemplateMinimal:
		return TemplateMinimal, true
	default:
		return "", false
	}
}

func loadTemplate(kind, name string) (string, error) {
	norm, ok := NormalizeTemplate(name)
	if !ok {
		return "", fmt.Errorf("unknown template %q", name)
	}
	ext := ".yaml"
	if kind == "surge" {
		ext = ".conf"
	}
	raw, err := templateFS.ReadFile("templates/" + kind + "/" + norm + ext)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n"), nil
}

type matchedRegion struct {
	name  string
	forAI bool
	nodes []string
}

func matchRegions(names []string) []matchedRegion {
	var out []matchedRegion
	for _, r := range regionRules {
		var matched []string
		for _, n := range names {
			if r.re.MatchString(n) {
				matched = append(matched, n)
			}
		}
		if len(matched) > 0 {
			out = append(out, matchedRegion{name: r.name, forAI: r.forAI, nodes: matched})
		}
	}
	return out
}

func filterAINodes(names []string) []string {
	var out []string
	for _, n := range names {
		if !aiExcludeRe.MatchString(n) {
			out = append(out, n)
		}
	}
	return out
}

func yamlQuoteScalar(s string) string {
	b, err := yaml.Marshal(s)
	if err != nil {
		return fmt.Sprintf("%q", s)
	}
	return strings.TrimRight(string(b), "\r\n")
}

func yamlStringList(items []string, indent string) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	for i, item := range items {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(indent)
		b.WriteString("- ")
		b.WriteString(yamlQuoteScalar(item))
	}
	return b.String()
}

func indentLines(block, indent string) string {
	trimmed := strings.TrimRight(block, "\r\n")
	if trimmed == "" {
		return ""
	}
	lines := strings.Split(trimmed, "\n")
	for i, l := range lines {
		if l != "" {
			lines[i] = indent + l
		}
	}
	return strings.Join(lines, "\n")
}

func renderMihomoTemplate(tmplName string, exported []*yamlMap, names []string) (string, error) {
	tmpl, err := loadTemplate("mihomo", tmplName)
	if err != nil {
		return "", err
	}

	var proxiesYAML string
	if len(exported) > 0 {
		raw, err := yaml.Marshal(exported)
		if err != nil {
			return "", err
		}
		proxiesYAML = strings.TrimRight(string(raw), "\r\n")
	}

	autoNodes := names
	if len(autoNodes) == 0 {
		autoNodes = []string{"DIRECT"}
	}
	aiNodes := filterAINodes(names)

	regions := matchRegions(names)
	var regionNames, aiRegionNames []string
	var regionGroupsYAML string
	if len(regions) > 0 {
		var groups []*yamlMap
		for _, rg := range regions {
			regionNames = append(regionNames, rg.name)
			if rg.forAI {
				aiRegionNames = append(aiRegionNames, rg.name)
			}
			g := &yamlMap{}
			g.put("name", rg.name)
			g.put("type", "url-test")
			g.put("url", "http://www.gstatic.com/generate_204")
			g.put("interval", 300)
			g.put("tolerance", 50)
			g.put("proxies", rg.nodes)
			groups = append(groups, g)
		}
		raw, err := yaml.Marshal(groups)
		if err != nil {
			return "", err
		}
		regionGroupsYAML = strings.TrimRight(string(raw), "\r\n")
	}

	lines := strings.Split(tmpl, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]

		switch trimmed {
		case "{{PROXIES}}":
			if proxiesYAML == "" {
				if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "proxies:" {
					out[len(out)-1] = "proxies: []"
				}
				continue
			}
			out = append(out, indentLines(proxiesYAML, indent))
		case "{{ALL_NODES}}":
			if s := yamlStringList(names, indent); s != "" {
				out = append(out, s)
			}
		case "{{AUTO_NODES}}":
			if s := yamlStringList(autoNodes, indent); s != "" {
				out = append(out, s)
			}
		case "{{AI_NODES}}":
			if s := yamlStringList(aiNodes, indent); s != "" {
				out = append(out, s)
			}
		case "{{REGION_GROUP_NAMES}}":
			if s := yamlStringList(regionNames, indent); s != "" {
				out = append(out, s)
			}
		case "{{AI_REGION_GROUP_NAMES}}":
			if s := yamlStringList(aiRegionNames, indent); s != "" {
				out = append(out, s)
			}
		case "{{REGION_GROUPS}}":
			if regionGroupsYAML != "" {
				out = append(out, indentLines(regionGroupsYAML, indent))
			}
		default:
			out = append(out, line)
		}
	}
	res := strings.Join(out, "\n")
	if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res, nil
}

func surgeCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = surgeValue(item)
	}
	return strings.Join(quoted, ", ")
}

func replaceSurgeInlinePlaceholder(line, placeholder, value string) string {
	if !strings.Contains(line, placeholder) {
		return line
	}
	if value != "" {
		return strings.ReplaceAll(line, placeholder, value)
	}
	line = strings.ReplaceAll(line, ", "+placeholder, "")
	line = strings.ReplaceAll(line, placeholder+", ", "")
	return strings.ReplaceAll(line, placeholder, "")
}

func renderSurgeTemplate(tmplName string, nb surgeNodesBuild, managedLine string) string {
	tmpl, err := loadTemplate("surge", tmplName)
	if err != nil {
		tmpl, _ = loadTemplate("surge", DefaultTemplate)
	}

	autoNodes := nb.exportedNames
	if len(autoNodes) == 0 {
		autoNodes = []string{"DIRECT"}
	}
	aiNodes := filterAINodes(nb.exportedNames)

	regions := matchRegions(nb.exportedNames)
	var regionNames, aiRegionNames []string
	var regionLines []string
	for _, rg := range regions {
		regionNames = append(regionNames, rg.name)
		if rg.forAI {
			aiRegionNames = append(aiRegionNames, rg.name)
		}
		regionLines = append(regionLines, fmt.Sprintf("%s = url-test, %s, url=http://www.gstatic.com/generate_204, interval=300, tolerance=50", rg.name, surgeCSV(rg.nodes)))
	}

	var auxBuf strings.Builder
	writeSurgeAuxSections(&auxBuf, nb)
	auxStr := strings.TrimRight(auxBuf.String(), "\r\n")

	allCSV := surgeCSV(nb.exportedNames)
	autoCSV := surgeCSV(autoNodes)
	aiCSV := surgeCSV(aiNodes)
	regionNamesCSV := strings.Join(regionNames, ", ")
	aiRegionNamesCSV := strings.Join(aiRegionNames, ", ")
	managed := strings.TrimSpace(managedLine)

	lines := strings.Split(tmpl, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		switch trimmed {
		case "{{MANAGED_CONFIG}}":
			if managed != "" {
				out = append(out, managed, "")
			}
			continue
		case "{{PROXIES}}":
			if len(nb.proxyLines) > 0 {
				out = append(out, nb.proxyLines...)
			}
			continue
		case "{{REGION_GROUPS}}":
			if len(regionLines) > 0 {
				out = append(out, regionLines...)
			}
			continue
		case "{{AUX_SECTIONS}}":
			if auxStr != "" {
				out = append(out, auxStr)
			}
			continue
		}

		line = replaceSurgeInlinePlaceholder(line, "{{ALL_NODES}}", allCSV)
		line = replaceSurgeInlinePlaceholder(line, "{{AUTO_NODES}}", autoCSV)
		line = replaceSurgeInlinePlaceholder(line, "{{AI_NODES}}", aiCSV)
		line = replaceSurgeInlinePlaceholder(line, "{{REGION_GROUP_NAMES}}", regionNamesCSV)
		line = replaceSurgeInlinePlaceholder(line, "{{AI_REGION_GROUP_NAMES}}", aiRegionNamesCSV)
		out = append(out, line)
	}

	res := strings.TrimLeft(strings.Join(out, "\n"), "\n")
	res = strings.TrimRight(res, "\n") + "\n"
	return res
}
