package emit

import (
	"embed"
	"fmt"
	"strings"

	"subconverter/internal/model"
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

const (
	phNone = iota
	phProxies
	phAllNodes
	phAutoNodes
	phAINodes
	phRegionGroupNames
	phAIRegionGroupNames
	phRegionGroups
	phManagedConfig
	phAuxSections
)

var placeholderIDs = map[string]int{
	"{{PROXIES}}": phProxies, "{{ALL_NODES}}": phAllNodes, "{{AUTO_NODES}}": phAutoNodes, "{{AI_NODES}}": phAINodes,
	"{{REGION_GROUP_NAMES}}": phRegionGroupNames, "{{AI_REGION_GROUP_NAMES}}": phAIRegionGroupNames,
	"{{REGION_GROUPS}}": phRegionGroups, "{{MANAGED_CONFIG}}": phManagedConfig, "{{AUX_SECTIONS}}": phAuxSections,
}

type tmplPart struct {
	text string
	ph   int
}

type tmplSeg struct {
	indent, prefix string
	parts          []tmplPart
	ph             int
	proxiesHeader  bool
}

type compiledTmpl struct {
	segs   []tmplSeg
	usedPH uint16
}

type regionSpec struct {
	name  string
	forAI bool
	ascii []string
	utf8  []string
}

var (
	regionSpecs = []regionSpec{
		{name: "HK", ascii: []string{"hk", "hongkong", "hong kong"}, utf8: []string{"港", "🇭🇰"}},
		{name: "TW", forAI: true, ascii: []string{"tw", "taiwan"}, utf8: []string{"台", "新北", "彰化", "🇹🇼"}},
		{name: "JP", forAI: true, ascii: []string{"jp", "japan"}, utf8: []string{"日", "东京", "大阪", "🇯🇵"}},
		{name: "SG", forAI: true, ascii: []string{"sg", "singapore"}, utf8: []string{"新", "坡", "狮城", "🇸🇬"}},
		{name: "US", forAI: true, ascii: []string{"us", "united states", "unitedstates", "america"}, utf8: []string{"美", "洛杉矶", "硅谷", "圣何塞", "🇺🇸"}},
	}
	aiExcludeASCII = []string{"hk", "hongkong", "hong kong", "mo", "macau"}
	aiExcludeUTF8  = []string{"港", "🇭🇰", "澳"}
	precompiled    = map[string]compiledTmpl{}
)

func init() {
	for _, name := range []string{TemplateBalanced, TemplateRegion, TemplateWhitelist, TemplateMinimal} {
		precompiled["mihomo/"+name] = compileTemplate(mustReadTemplate("mihomo", name), true)
		precompiled["surge/"+name] = compileTemplate(mustReadTemplate("surge", name), false)
	}
}

func mustReadTemplate(kind, name string) string {
	ext := ".yaml"
	if kind == "surge" {
		ext = ".conf"
	}
	raw, err := templateFS.ReadFile("templates/" + kind + "/" + name + ext)
	if err != nil {
		panic(err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

func compileTemplate(raw string, isMihomo bool) compiledTmpl {
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	ct := compiledTmpl{segs: make([]tmplSeg, 0, len(lines))}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if id, ok := placeholderIDs[trimmed]; ok {
			ct.usedPH |= 1 << uint(id)
			seg := tmplSeg{indent: line[:len(line)-len(strings.TrimLeft(line, " \t"))], ph: id}
			if id == phProxies && isMihomo && len(ct.segs) > 0 {
				if prev := &ct.segs[len(ct.segs)-1]; prev.ph == 0 && len(prev.parts) == 1 && strings.TrimSpace(prev.parts[0].text) == "proxies:" {
					seg.proxiesHeader, seg.prefix = true, strings.TrimSuffix(prev.parts[0].text, "proxies:")
					ct.segs = ct.segs[:len(ct.segs)-1]
				}
			}
			ct.segs = append(ct.segs, seg)
			continue
		}
		parts := splitInlineParts(line)
		for _, p := range parts {
			if p.ph != phNone {
				ct.usedPH |= 1 << uint(p.ph)
			}
		}
		ct.segs = append(ct.segs, tmplSeg{parts: parts})
	}
	return ct
}

func splitInlineParts(line string) []tmplPart {
	var parts []tmplPart
	for len(line) > 0 {
		nextIdx, nextLen, nextID := -1, 0, phNone
		for phStr, id := range placeholderIDs {
			if idx := strings.Index(line, phStr); idx >= 0 && (nextIdx < 0 || idx < nextIdx) {
				nextIdx, nextLen, nextID = idx, len(phStr), id
			}
		}
		if nextIdx < 0 {
			return append(parts, tmplPart{text: line})
		}
		if nextIdx > 0 {
			parts = append(parts, tmplPart{text: line[:nextIdx]})
		}
		parts, line = append(parts, tmplPart{ph: nextID}), line[nextIdx+nextLen:]
	}
	return parts
}

func writeInlineParts(b *strings.Builder, parts []tmplPart, vals *[10]string) {
	if len(parts) == 1 && parts[0].ph == phNone {
		b.WriteString(parts[0].text)
		b.WriteByte('\n')
		return
	}
	var stack [8]string
	strs := stack[:0]
	for _, p := range parts {
		if p.ph == phNone {
			strs = append(strs, p.text)
		} else {
			strs = append(strs, vals[p.ph])
		}
	}
	for i, p := range parts {
		if p.ph == phNone || strs[i] != "" {
			continue
		}
		if i > 0 && strings.HasSuffix(strs[i-1], ", ") {
			strs[i-1] = strs[i-1][:len(strs[i-1])-2]
		} else if i+1 < len(parts) && strings.HasPrefix(strs[i+1], ", ") {
			strs[i+1] = strs[i+1][2:]
		}
	}
	for _, s := range strs {
		b.WriteString(s)
	}
	b.WriteByte('\n')
}

func NormalizeTemplate(raw string) (string, bool) {
	switch k := strings.ToLower(strings.TrimSpace(raw)); k {
	case "", "default", TemplateBalanced:
		return TemplateBalanced, true
	case TemplateRegion, TemplateWhitelist, TemplateMinimal:
		return k, true
	default:
		return "", false
	}
}

func containsASCIIFold(s, sub string) bool {
	n := len(sub)
	if n > len(s) {
		return false
	}
	first := sub[0]
	firstUp := first
	if first >= 'a' && first <= 'z' {
		firstUp = first - 32
	}
	for i := 0; i <= len(s)-n; i++ {
		if c := s[i]; c != first && c != firstUp {
			continue
		}
		ok := true
		for j := 1; j < n; j++ {
			a, b := s[i+j], sub[j]
			if a != b && (a < 'A' || a > 'Z' || a+32 != b) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func matchSpec(s string, ascii, utf8 []string) bool {
	for _, k := range ascii {
		if containsASCIIFold(s, k) {
			return true
		}
	}
	for _, k := range utf8 {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

func filterAINodes(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if !matchSpec(n, aiExcludeASCII, aiExcludeUTF8) {
			out = append(out, n)
		}
	}
	return out
}

func matchRegions(names []string) (regionNames, aiRegionNames []string, grouped [][]string) {
	for _, r := range regionSpecs {
		var matched []string
		for _, n := range names {
			if matchSpec(n, r.ascii, r.utf8) {
				matched = append(matched, n)
			}
		}
		if len(matched) == 0 {
			continue
		}
		regionNames = append(regionNames, r.name)
		if r.forAI {
			aiRegionNames = append(aiRegionNames, r.name)
		}
		grouped = append(grouped, matched)
	}
	return
}

func writeYAMLStringList(b *strings.Builder, indent string, items []string) {
	for _, item := range items {
		b.WriteString(indent)
		b.WriteString("- ")
		writeYAMLScalar(b, item)
		b.WriteByte('\n')
	}
}

func writeYAMLCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(items) * 20)
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		writeYAMLScalar(&b, item)
	}
	return b.String()
}

func renderMihomoTemplate(tmplName string, cands []model.Proxy, names []string) (string, error) {
	norm, ok := NormalizeTemplate(tmplName)
	if !ok {
		return "", fmt.Errorf("unknown template %q", tmplName)
	}
	ct := precompiled["mihomo/"+norm]
	autoNodes := names
	if len(autoNodes) == 0 {
		autoNodes = []string{"DIRECT"}
	}
	var aiNodes, regionNames, aiRegionNames []string
	var grouped [][]string
	if ct.usedPH&(1<<phAINodes) != 0 {
		aiNodes = filterAINodes(names)
	}
	if ct.usedPH&((1<<phRegionGroups)|(1<<phRegionGroupNames)|(1<<phAIRegionGroupNames)) != 0 {
		regionNames, aiRegionNames, grouped = matchRegions(names)
	}
	var inlineVals [10]string
	if ct.usedPH&(1<<phAllNodes) != 0 {
		inlineVals[phAllNodes] = writeYAMLCSV(names)
	}
	if ct.usedPH&(1<<phAutoNodes) != 0 {
		if len(names) > 0 && inlineVals[phAllNodes] != "" {
			inlineVals[phAutoNodes] = inlineVals[phAllNodes]
		} else {
			inlineVals[phAutoNodes] = writeYAMLCSV(autoNodes)
		}
	}
	if ct.usedPH&(1<<phAINodes) != 0 {
		inlineVals[phAINodes] = writeYAMLCSV(aiNodes)
	}
	if ct.usedPH&(1<<phRegionGroupNames) != 0 {
		inlineVals[phRegionGroupNames] = writeYAMLCSV(regionNames)
	}
	if ct.usedPH&(1<<phAIRegionGroupNames) != 0 {
		inlineVals[phAIRegionGroupNames] = writeYAMLCSV(aiRegionNames)
	}

	var b strings.Builder
	b.Grow(len(cands)*260 + len(inlineVals[phAllNodes])*3 + 4096)
	for _, seg := range ct.segs {
		if seg.ph == phNone {
			writeInlineParts(&b, seg.parts, &inlineVals)
			continue
		}
		switch seg.ph {
		case phProxies:
			if seg.proxiesHeader {
				b.WriteString(seg.prefix)
				if len(cands) == 0 {
					b.WriteString("proxies: []\n")
					continue
				}
				b.WriteString("proxies:\n")
			}
			for _, n := range cands {
				writeMihomoProxy(&b, n)
			}
		case phAllNodes:
			writeYAMLStringList(&b, seg.indent, names)
		case phAutoNodes:
			writeYAMLStringList(&b, seg.indent, autoNodes)
		case phAINodes:
			writeYAMLStringList(&b, seg.indent, aiNodes)
		case phRegionGroupNames:
			writeYAMLStringList(&b, seg.indent, regionNames)
		case phAIRegionGroupNames:
			writeYAMLStringList(&b, seg.indent, aiRegionNames)
		case phRegionGroups:
			for i, rname := range regionNames {
				b.WriteString(seg.indent)
				b.WriteString("- name: ")
				writeYAMLScalar(&b, rname)
				b.WriteByte('\n')
				rw := yW{&b, len(seg.indent) + 2}
				rw.s("type", "url-test").s("url", "http://www.gstatic.com/generate_204").i("interval", 300).i("tolerance", 50).list("proxies", grouped[i])
			}
		}
	}
	return b.String(), nil
}

func writeSurgeCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(items) * 20)
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(surgeValue(item))
	}
	return b.String()
}

func renderSurgeTemplate(tmplName string, nb surgeNodesBuild, managedLine string) string {
	norm, ok := NormalizeTemplate(tmplName)
	if !ok {
		norm = DefaultTemplate
	}
	ct := precompiled["surge/"+norm]
	autoNodes := nb.exportedNames
	if len(autoNodes) == 0 {
		autoNodes = []string{"DIRECT"}
	}
	var vals [10]string
	vals[phAllNodes] = writeSurgeCSV(nb.exportedNames)
	vals[phAutoNodes] = writeSurgeCSV(autoNodes)
	if ct.usedPH&(1<<phAINodes) != 0 {
		vals[phAINodes] = writeSurgeCSV(filterAINodes(nb.exportedNames))
	}
	var regionNames []string
	var grouped [][]string
	if ct.usedPH&((1<<phRegionGroups)|(1<<phRegionGroupNames)|(1<<phAIRegionGroupNames)) != 0 {
		var aiRegionNames []string
		regionNames, aiRegionNames, grouped = matchRegions(nb.exportedNames)
		vals[phRegionGroupNames] = strings.Join(regionNames, ", ")
		vals[phAIRegionGroupNames] = strings.Join(aiRegionNames, ", ")
	}

	managed := strings.TrimSpace(managedLine)
	var b strings.Builder
	b.Grow(len(nb.proxyLines)*160 + len(vals[phAllNodes])*3 + 2048)
	for _, seg := range ct.segs {
		if seg.ph == phNone {
			writeInlineParts(&b, seg.parts, &vals)
			continue
		}
		switch seg.ph {
		case phManagedConfig:
			if managed != "" {
				b.WriteString(managed)
				b.WriteString("\n\n")
			}
		case phProxies:
			for _, l := range nb.proxyLines {
				b.WriteString(l)
				b.WriteByte('\n')
			}
		case phRegionGroups:
			for i, rname := range regionNames {
				b.WriteString(rname)
				b.WriteString(" = url-test, ")
				b.WriteString(writeSurgeCSV(grouped[i]))
				b.WriteString(", url=http://www.gstatic.com/generate_204, interval=300, tolerance=50\n")
			}
		case phAuxSections:
			writeSurgeAuxSections(&b, nb)
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}
