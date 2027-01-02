package emit

import (
	"embed"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

//go:embed templates/mihomo/*.yaml templates/surge/*.conf templates/loon/*.conf templates/quanx/*.conf templates/surfboard/*.conf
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
	aiExcludeASCII = []string{"hk", "hongkong", "hong kong", "mo", "macau"}
	aiExcludeUTF8  = []string{"\u6e2f", "\U0001f1ed\U0001f1f0", "\u6fb3"}
	regionSpecs    = defaultRegionSpecs()
)

func init() {
	initTemplateSystem()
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

func renderMihomoTemplate(tmplName string, cands []model.Proxy, names []string, rep *report.Report) (string, error) {
	norm, ok := NormalizeTemplateFor("mihomo", tmplName)
	if !ok {
		return "", fmt.Errorf("unknown template %q", tmplName)
	}
	ct, ok := getCompiledTemplate("mihomo", norm)
	if !ok {
		return "", fmt.Errorf("unknown template %q", tmplName)
	}
	return renderMihomoCompiled(ct, cands, names, rep), nil
}

func renderMihomoCompiled(ct compiledTmpl, cands []model.Proxy, names []string, rep *report.Report) string {
	rendered, hasChain := renderMihomoRaw(ct, cands, names)
	if hasChain {
		return sanitizeMihomoYAMLChains(rendered, rep)
	}
	return rendered
}

func renderMihomoRaw(ct compiledTmpl, cands []model.Proxy, names []string) (string, bool) {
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

	hasChain := false
	for _, n := range cands {
		if n.UnderlyingProxy != "" {
			hasChain = true
			break
		}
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
	return b.String(), hasChain
}

func yamlDeref(n *yaml.Node) *yaml.Node {
	for depth := 0; n != nil && n.Kind == yaml.AliasNode && n.Alias != nil && depth < 16; depth++ {
		n = n.Alias
	}
	return n
}

func yamlCloneNode(n *yaml.Node) *yaml.Node {
	return yamlCloneNodeDepth(n, 0)
}

func yamlCloneNodeDepth(n *yaml.Node, depth int) *yaml.Node {
	n = yamlDeref(n)
	if n == nil {
		return nil
	}
	cp := *n
	cp.Anchor = ""
	cp.Alias = nil
	if depth > 128 {
		cp.Content = nil
		return &cp
	}
	if len(n.Content) > 0 {
		cp.Content = make([]*yaml.Node, len(n.Content))
		for i, ch := range n.Content {
			cp.Content[i] = yamlCloneNodeDepth(ch, depth+1)
		}
	}
	return &cp
}

func yamlExpandMerges(m *yaml.Node) {
	yamlExpandMergesVisit(m, 0, map[*yaml.Node]bool{}, map[*yaml.Node]bool{})
}

// isYAMLMergeKey 只有未加引号的 <<（Tag 为 !!merge）才是合并键，带引号的 '<<' 是普通字符串键。
func isYAMLMergeKey(k *yaml.Node) bool {
	if k == nil || k.Kind != yaml.ScalarNode {
		return false
	}
	return k.Tag == "!!merge" || (k.Value == "<<" && k.Tag != "!!str")
}

// yamlExpandMergesVisit 带环检测与记忆化展开 << 合并，避免合并环死循环或菱形合并指数膨胀。
func yamlExpandMergesVisit(m *yaml.Node, depth int, done, visiting map[*yaml.Node]bool) {
	m = yamlDeref(m)
	if m == nil || m.Kind != yaml.MappingNode || depth > maxYAMLPrecheckDepth || done[m] || visiting[m] {
		return
	}
	visiting[m] = true
	defer delete(visiting, m)
	defer func() { done[m] = true }()
	hasMerge := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		if isYAMLMergeKey(m.Content[i]) {
			hasMerge = true
			break
		}
	}
	if !hasMerge {
		return
	}
	explicit := make(map[string]bool)
	out := make([]*yaml.Node, 0, len(m.Content))
	var mergeSources []*yaml.Node
	seenSrc := make(map[*yaml.Node]bool)
	addSrc := func(src *yaml.Node) {
		if src != nil && !seenSrc[src] {
			seenSrc[src] = true
			mergeSources = append(mergeSources, src)
		}
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if isYAMLMergeKey(k) {
			dv := yamlDeref(v)
			if dv == nil {
				continue
			}
			if dv.Kind == yaml.MappingNode {
				addSrc(dv)
			} else if dv.Kind == yaml.SequenceNode {
				for _, elem := range dv.Content {
					addSrc(yamlDeref(elem))
				}
			}
			continue
		}
		explicit[k.Value] = true
		out = append(out, k, v)
	}
	for _, src := range mergeSources {
		yamlExpandMergesVisit(src, depth+1, done, visiting)
		for i := 0; i+1 < len(src.Content); i += 2 {
			k, v := src.Content[i], src.Content[i+1]
			if isYAMLMergeKey(k) || explicit[k.Value] {
				continue
			}
			explicit[k.Value] = true
			out = append(out, yamlCloneNode(k), yamlCloneNode(v))
		}
	}
	m.Content = out
}

func yamlMapGet(m *yaml.Node, key string) *yaml.Node {
	m = yamlDeref(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if yamlDeref(m.Content[i]).Value == key {
			return yamlDeref(m.Content[i+1])
		}
	}
	return nil
}

func yamlMapDelete(m *yaml.Node, key string) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if yamlDeref(m.Content[i]).Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}

const maxMaterializeYAMLNodes = 200000

func yamlMaterializeNode(n *yaml.Node, visiting map[*yaml.Node]bool, budget *int) (*yaml.Node, bool) {
	return yamlMaterializeNodeDepth(n, visiting, budget, 0)
}

func yamlMaterializeNodeDepth(n *yaml.Node, visiting map[*yaml.Node]bool, budget *int, depth int) (*yaml.Node, bool) {
	if n == nil {
		return nil, true
	}
	if *budget <= 0 || depth > maxYAMLPrecheckDepth+16 {
		return n, false
	}
	*budget--
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		target := n.Alias
		if visiting[target] {
			return n, false
		}
		visiting[target] = true
		cloned := yamlCloneNode(target)
		res, ok := yamlMaterializeNodeDepth(cloned, visiting, budget, depth+1)
		delete(visiting, target)
		return res, ok
	}
	if n.Kind == yaml.MappingNode {
		yamlExpandMerges(n)
	}
	for i, ch := range n.Content {
		next, ok := yamlMaterializeNodeDepth(ch, visiting, budget, depth+1)
		if !ok {
			return n, false
		}
		n.Content[i] = next
	}
	return n, true
}

func yamlCollectAnchors(n *yaml.Node, out map[*yaml.Node]bool) {
	yamlCollectAnchorsDepth(n, out, 0)
}

func yamlCollectAnchorsDepth(n *yaml.Node, out map[*yaml.Node]bool, depth int) {
	if n == nil || depth > 128 {
		return
	}
	if n.Anchor != "" {
		out[n] = true
	}
	for _, ch := range n.Content {
		yamlCollectAnchorsDepth(ch, out, depth+1)
	}
}

func yamlMaterializeTargetingAnchors(n *yaml.Node, targets map[*yaml.Node]bool, visiting map[*yaml.Node]bool, budget *int) (*yaml.Node, bool) {
	if n == nil || len(targets) == 0 {
		return n, true
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil && targets[n.Alias] {
		return yamlMaterializeNode(n, visiting, budget)
	}
	return yamlMaterializeTargetingAnchorsDepth(n, targets, visiting, budget, 0)
}

func yamlMaterializeTargetingAnchorsDepth(n *yaml.Node, targets map[*yaml.Node]bool, visiting map[*yaml.Node]bool, budget *int, depth int) (*yaml.Node, bool) {
	if n == nil || len(targets) == 0 {
		return n, true
	}
	if depth > maxYAMLPrecheckDepth+16 {
		return n, false
	}
	if n.Kind == yaml.AliasNode && n.Alias != nil && targets[n.Alias] {
		return yamlMaterializeNode(n, visiting, budget)
	}
	for i, ch := range n.Content {
		next, ok := yamlMaterializeTargetingAnchorsDepth(ch, targets, visiting, budget, depth+1)
		if !ok {
			return n, false
		}
		n.Content[i] = next
	}
	return n, true
}

func yamlClearAnchors(n *yaml.Node) {
	yamlClearAnchorsDepth(n, 0)
}

func yamlClearAnchorsDepth(n *yaml.Node, depth int) {
	if n == nil || depth > 128 {
		return
	}
	n.Anchor = ""
	for _, ch := range n.Content {
		yamlClearAnchorsDepth(ch, depth+1)
	}
}

// After stripping fields, move a removed anchor to its first surviving alias.
// Each anchor is emitted once, even when another moved anchor contains it.
func yamlRestoreReferencedAnchors(root *yaml.Node, reserved map[string]bool) {
	emitted := make(map[*yaml.Node]bool)
	names := make(map[string]bool)
	nextID := 0
	var restore func(*yaml.Node, bool) *yaml.Node
	restore = func(n *yaml.Node, mappingKey bool) *yaml.Node {
		if n.Kind == yaml.AliasNode {
			if emitted[n.Alias] {
				n.Value = n.Alias.Anchor
				return n
			}
			n = n.Alias
			if mappingKey && n.ShortTag() == "!!merge" {
				// A scalar alias key is decoded as a string, even when its
				// target would be a merge key if inserted directly here.
				n.Tag = "!!str"
				n.Style = yaml.DoubleQuotedStyle
			}
		}
		if n.Anchor != "" {
			if emitted[n] {
				return &yaml.Node{Kind: yaml.AliasNode, Value: n.Anchor, Alias: n}
			}
			if names[n.Anchor] {
				// A relocated anchor must not shadow a different target.
				for {
					nextID++
					name := fmt.Sprintf("chain-anchor-%d", nextID)
					if !reserved[name] && !names[name] {
						n.Anchor = name
						break
					}
				}
			}
			emitted[n] = true
			names[n.Anchor] = true
		}
		for i, child := range n.Content {
			n.Content[i] = restore(child, n.Kind == yaml.MappingNode && i%2 == 0)
		}
		return n
	}
	restore(root, false)
}

func yamlStripAllDialerProxies(root *yaml.Node, rep *report.Report) bool {
	root = yamlDeref(root)
	if root == nil || root.Kind != yaml.MappingNode || yamlPrecheck(root) != nil {
		return false
	}
	originalAnchors := make(map[*yaml.Node]bool)
	yamlCollectAnchors(root, originalAnchors)
	yamlExpandMerges(root)
	proxiesSeq := yamlMapGet(root, "proxies")
	if proxiesSeq == nil || proxiesSeq.Kind != yaml.SequenceNode {
		return false
	}
	stripped := false
	for idx, item := range proxiesSeq.Content {
		if item != nil && item.Kind == yaml.AliasNode {
			item = yamlCloneNode(item)
			proxiesSeq.Content[idx] = item
		}
		m := yamlDeref(item)
		if m == nil || m.Kind != yaml.MappingNode {
			continue
		}
		yamlExpandMerges(m)
		if yamlMapDelete(m, "dialer-proxy") {
			stripped = true
			if rep != nil {
				rep.AddDegrade("underlying_proxy_omitted")
			}
		}
	}
	if stripped && len(originalAnchors) > 0 {
		reserved := make(map[string]bool, len(originalAnchors))
		for anchor := range originalAnchors {
			reserved[anchor.Anchor] = true
		}
		yamlRestoreReferencedAnchors(root, reserved)
	}
	return stripped
}

func sanitizeMihomoYAMLChains(rendered string, rep *report.Report) string {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return rendered
	}
	root := yamlDeref(doc.Content[0])
	if root == nil || root.Kind != yaml.MappingNode || yamlPrecheck(&doc) != nil {
		return rendered
	}
	yamlExpandMerges(root)

	// Materialize only proxies and proxy-groups (plus any external aliases pointing into them)
	// so large rules sections (100k+ entries) never exhaust the alias materialization budget.
	budget := maxMaterializeYAMLNodes
	visiting := make(map[*yaml.Node]bool)
	localAnchors := make(map[*yaml.Node]bool)
	matOK := true
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := yamlDeref(root.Content[i]).Value
		if k != "proxies" && k != "proxy-groups" {
			continue
		}
		yamlCollectAnchors(root.Content[i+1], localAnchors)
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := yamlDeref(root.Content[i]).Value
		if k == "proxies" || k == "proxy-groups" {
			next, ok := yamlMaterializeNode(root.Content[i+1], visiting, &budget)
			if !ok {
				matOK = false
				break
			}
			root.Content[i+1] = next
		} else if len(localAnchors) > 0 {
			next, ok := yamlMaterializeTargetingAnchors(root.Content[i+1], localAnchors, visiting, &budget)
			if !ok {
				matOK = false
				break
			}
			root.Content[i+1] = next
		}
	}
	if !matOK {
		// Fail closed: never return unverified cyclic chains when alias materialization exceeds budget.
		var rawDoc yaml.Node
		if err := yaml.Unmarshal([]byte(rendered), &rawDoc); err == nil && rawDoc.Kind == yaml.DocumentNode && len(rawDoc.Content) > 0 {
			if yamlStripAllDialerProxies(rawDoc.Content[0], rep) {
				var out strings.Builder
				enc := yaml.NewEncoder(&out)
				enc.SetIndent(2)
				if enc.Encode(&rawDoc) == nil {
					_ = enc.Close()
					return out.String()
				}
			}
		}
		return rendered
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := yamlDeref(root.Content[i]).Value
		if k == "proxies" || k == "proxy-groups" {
			yamlClearAnchors(root.Content[i+1])
		}
	}
	doc.Content[0] = root
	proxiesSeq := yamlMapGet(root, "proxies")
	groupsSeq := yamlMapGet(root, "proxy-groups")

	var nodeOrder []string
	proxyNodeByName := make(map[string]*yaml.Node)
	nodeUp := make(map[string]string)
	validTargets := make(map[string]bool)

	if proxiesSeq != nil && proxiesSeq.Kind == yaml.SequenceNode {
		for _, item := range proxiesSeq.Content {
			if item == nil || item.Kind != yaml.MappingNode {
				continue
			}
			nameNode := yamlMapGet(item, "name")
			if nameNode == nil || nameNode.Value == "" {
				continue
			}
			name := nameNode.Value
			if _, seen := proxyNodeByName[name]; !seen {
				nodeOrder = append(nodeOrder, name)
				proxyNodeByName[name] = item
				validTargets[name] = true
			}
			if dp := yamlMapGet(item, "dialer-proxy"); dp != nil && dp.Value != "" {
				nodeUp[name] = dp.Value
			}
		}
	}

	known := make(map[string]bool)
	direct := make(map[string][]string)
	rawRefs := make(map[string][]string)
	groupSeqs := make(map[string][]*yaml.Node)

	if groupsSeq != nil && groupsSeq.Kind == yaml.SequenceNode {
		for _, item := range groupsSeq.Content {
			if item == nil || item.Kind != yaml.MappingNode {
				continue
			}
			gNameNode := yamlMapGet(item, "name")
			if gNameNode == nil || gNameNode.Value == "" {
				continue
			}
			gName := gNameNode.Value
			known[gName] = true
			validTargets[gName] = true
			pSeq := yamlMapGet(item, "proxies")
			if pSeq != nil && pSeq.Kind == yaml.SequenceNode {
				groupSeqs[gName] = append(groupSeqs[gName], pSeq)
				for _, m := range pSeq.Content {
					if m != nil && m.Kind == yaml.ScalarNode && m.Value != "" {
						direct[gName] = append(direct[gName], m.Value)
						rawRefs[gName] = append(rawRefs[gName], m.Value)
					}
				}
			}
		}
	}

	mutated := false
	for _, n := range nodeOrder {
		up := nodeUp[n]
		if up == "" {
			continue
		}
		if up == n || !validTargets[up] {
			if yamlMapDelete(proxyNodeByName[n], "dialer-proxy") {
				mutated = true
			}
			delete(nodeUp, n)
			if rep != nil {
				rep.AddDegrade("underlying_proxy_omitted")
			}
		}
	}

	exByGroup, dropped := resolveGroupChainCycles(known, finalizeGroupEdges(rawRefs, known), direct, nodeOrder, nodeUp)
	for _, d := range dropped {
		if yamlMapDelete(proxyNodeByName[d], "dialer-proxy") {
			mutated = true
		}
		if rep != nil {
			rep.AddDegrade("underlying_proxy_omitted")
		}
	}
	for g, ex := range exByGroup {
		if len(ex) == 0 {
			continue
		}
		for _, pSeq := range groupSeqs[g] {
			kept := make([]*yaml.Node, 0, len(pSeq.Content))
			for _, m := range pSeq.Content {
				if m != nil && m.Kind == yaml.ScalarNode && ex[m.Value] {
					mutated = true
					continue
				}
				kept = append(kept, m)
			}
			pSeq.Content = kept
		}
	}

	if !mutated {
		return rendered
	}
	var out strings.Builder
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return rendered
	}
	_ = enc.Close()
	return out.String()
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

func defaultRegionSpecs() []regionSpec {
	return []regionSpec{
		{name: "HK", ascii: []string{"hk", "hongkong", "hong kong"}, utf8: []string{"\u6e2f", "\U0001f1ed\U0001f1f0"}},
		{name: "TW", forAI: true, ascii: []string{"tw", "taiwan"}, utf8: []string{"\u53f0", "\u65b0\u5317", "\u5f70\u5316", "\U0001f1f9\U0001f1fc"}},
		{name: "JP", forAI: true, ascii: []string{"jp", "japan"}, utf8: []string{"\u65e5", "\u4e1c\u4eac", "\u5927\u962a", "\U0001f1ef\U0001f1f5"}},
		{name: "SG", forAI: true, ascii: []string{"sg", "singapore"}, utf8: []string{"\u65b0", "\u5761", "\u72ee\u57ce", "\U0001f1f8\U0001f1ec"}},
		{name: "US", forAI: true, ascii: []string{"us", "united states", "unitedstates", "america"}, utf8: []string{"\u7f8e", "\u6d1b\u6749\u77f6", "\u7845\u8c37", "\u5723\u4f55\u585e", "\U0001f1fa\U0001f1f8"}},
	}
}

type confRenderOpts struct {
	csv           func([]string) string
	regionLn      func(name string, members []string) string
	auxBlocks     func(*strings.Builder, surgeNodesBuild)
	emptyFallback string
}

func writeConfGroupCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(items) * 20)
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(surgePolicyName(item))
	}
	return b.String()
}

func renderSurgeTemplate(tmplName string, nb surgeNodesBuild, managedLine string) string {
	norm, ok := NormalizeTemplateFor("surge", tmplName)
	if !ok {
		norm = DefaultTemplateName()
	}
	ct, ok := getCompiledTemplate("surge", norm)
	if !ok {
		norm = DefaultTemplate
		ct, _ = getCompiledTemplate("surge", norm)
	}
	return renderSurgeCompiled(ct, nb, managedLine)
}

func renderSurgeCompiled(ct compiledTmpl, nb surgeNodesBuild, managedLine string) string {
	surgeOpts := confRenderOpts{
		csv: writeSurgeCSV,
		regionLn: func(name string, members []string) string {
			return name + " = url-test, " + writeSurgeCSV(members) + ", url=http://www.gstatic.com/generate_204, interval=300, tolerance=50"
		},
		auxBlocks: writeSurgeAuxSections,
	}
	return renderConfCompiled(ct, nb, managedLine, surgeOpts)
}

func renderConfCompiled(ct compiledTmpl, nb surgeNodesBuild, managedLine string, opts confRenderOpts) string {
	autoNodes := nb.exportedNames
	if len(autoNodes) == 0 {
		fb := opts.emptyFallback
		if fb == "" {
			fb = "DIRECT"
		}
		autoNodes = []string{fb}
	}
	aiNodes := filterAINodes(nb.exportedNames)
	vals := [10]string{}
	vals[phAllNodes] = opts.csv(nb.exportedNames)
	vals[phAutoNodes] = opts.csv(autoNodes)
	if ct.usedPH&(1<<phAINodes) != 0 {
		vals[phAINodes] = opts.csv(aiNodes)
	}
	var regionNames []string
	var grouped [][]string
	if ct.usedPH&((1<<phRegionGroups)|(1<<phRegionGroupNames)|(1<<phAIRegionGroupNames)) != 0 {
		var aiRegionNames []string
		regionNames, aiRegionNames, grouped = matchRegions(nb.exportedNames)
		vals[phRegionGroupNames] = strings.Join(regionNames, ", ")
		vals[phAIRegionGroupNames] = strings.Join(aiRegionNames, ", ")
	}

	var exByGroup map[string]map[string]bool
	var segGroups []string
	if len(nb.underlyingByName) > 0 {
		known, edges, direct, sgs := buildConfGroupGraph(ct, nb.exportedNames, autoNodes, aiNodes, regionNames, grouped)
		exByGroup = computeGroupExclusions(known, edges, direct, nb.underlyingByName)
		segGroups = sgs
	}

	managed := strings.TrimSpace(managedLine)
	var b strings.Builder
	b.Grow(len(nb.proxyLines)*160 + len(vals[phAllNodes])*3 + 2048)
	for si, seg := range ct.segs {
		gname := ""
		if segGroups != nil {
			gname = segGroups[si]
		}
		ex := exByGroup[gname]
		segVals := vals
		if len(ex) > 0 {
			segVals[phAllNodes] = opts.csv(filterExcludedStrings(nb.exportedNames, ex))
			segVals[phAutoNodes] = opts.csv(filterExcludedStrings(autoNodes, ex))
			if ct.usedPH&(1<<phAINodes) != 0 {
				segVals[phAINodes] = opts.csv(filterExcludedStrings(aiNodes, ex))
			}
		}
		if seg.ph == phNone {
			writeInlineParts(&b, seg.parts, &segVals)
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
		case phAllNodes, phAutoNodes, phAINodes, phRegionGroupNames, phAIRegionGroupNames:
			b.WriteString(segVals[seg.ph])
			b.WriteByte('\n')
		case phRegionGroups:
			for i, rname := range regionNames {
				members := filterExcludedStrings(grouped[i], exByGroup[rname])
				b.WriteString(opts.regionLn(rname, members))
				b.WriteByte('\n')
			}
		case phAuxSections:
			if opts.auxBlocks != nil {
				opts.auxBlocks(&b, nb)
			}
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

var placeholderTokens = map[int]string{
	phProxies:            "{{PROXIES}}",
	phAllNodes:           "{{ALL_NODES}}",
	phAutoNodes:          "{{AUTO_NODES}}",
	phAINodes:            "{{AI_NODES}}",
	phRegionGroupNames:   "{{REGION_GROUP_NAMES}}",
	phAIRegionGroupNames: "{{AI_REGION_GROUP_NAMES}}",
	phRegionGroups:       "{{REGION_GROUPS}}",
	phManagedConfig:      "{{MANAGED_CONFIG}}",
	phAuxSections:        "{{AUX_SECTIONS}}",
}

func unquoteGroupToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var decoded string
		if err := yaml.Unmarshal([]byte(s), &decoded); err == nil {
			return decoded
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}

func segTemplateText(seg tmplSeg) string {
	if seg.ph != phNone {
		return placeholderTokens[seg.ph]
	}
	var b strings.Builder
	for _, p := range seg.parts {
		if p.ph == phNone {
			b.WriteString(p.text)
		} else {
			b.WriteString(placeholderTokens[p.ph])
		}
	}
	return b.String()
}

func segPlaceholderIDs(seg tmplSeg) []int {
	var ids []int
	if seg.ph != phNone {
		ids = append(ids, seg.ph)
	}
	for _, p := range seg.parts {
		if p.ph != phNone {
			ids = append(ids, p.ph)
		}
	}
	return ids
}

func filterExcludedStrings(in []string, ex map[string]bool) []string {
	if len(ex) == 0 || len(in) == 0 {
		return in
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !ex[s] {
			out = append(out, s)
		}
	}
	return out
}

func graphReaches(adj map[string][]string, start, target string) bool {
	if start == target {
		return true
	}
	seen := map[string]bool{start: true}
	queue := []string{start}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nx := range adj[cur] {
			if nx == target {
				return true
			}
			if !seen[nx] {
				seen[nx] = true
				queue = append(queue, nx)
			}
		}
	}
	return false
}

func resolveGroupChainCycles(known map[string]bool, edges map[string][]string, direct map[string][]string, nodeOrder []string, nodeUp map[string]string) (map[string]map[string]bool, []string) {
	if len(nodeUp) == 0 {
		return nil, nil
	}
	curUp := make(map[string]string, len(nodeUp))
	for k, v := range nodeUp {
		if v != "" {
			curUp[k] = v
		}
	}
	groupOrder := make([]string, 0, len(known))
	for g := range known {
		groupOrder = append(groupOrder, g)
	}
	sort.Strings(groupOrder)

	var dropped []string
	for iter := 0; iter <= len(nodeOrder); iter++ {
		adj := make(map[string][]string, len(known)+len(curUp))
		for _, g := range groupOrder {
			adj[g] = append(adj[g], edges[g]...)
			adj[g] = append(adj[g], direct[g]...)
		}
		for n, up := range curUp {
			if up != "" {
				adj[n] = append(adj[n], up)
			}
		}

		ex := make(map[string]map[string]bool)
		emptiedGroup := ""
		for _, g := range groupOrder {
			initCount := len(direct[g]) + len(edges[g])
			remCount := len(edges[g])
			for _, m := range direct[g] {
				if !known[m] && graphReaches(adj, m, g) {
					if ex[g] == nil {
						ex[g] = make(map[string]bool)
					}
					ex[g][m] = true
					continue
				}
				remCount++
			}
			if initCount > 0 && remCount == 0 {
				emptiedGroup = g
				break
			}
		}

		if emptiedGroup != "" {
			victim := ""
			for _, n := range nodeOrder {
				up := curUp[n]
				if up == "" {
					continue
				}
				if graphReaches(adj, n, emptiedGroup) && graphReaches(adj, emptiedGroup, n) {
					if known[up] {
						victim = n
						break
					}
					if victim == "" {
						victim = n
					}
				}
			}
			if victim == "" {
				return nil, dropped
			}
			delete(curUp, victim)
			dropped = append(dropped, victim)
			continue
		}

		prunedAdj := make(map[string][]string, len(known)+len(curUp))
		for _, g := range groupOrder {
			prunedAdj[g] = append(prunedAdj[g], edges[g]...)
			for _, m := range direct[g] {
				if !ex[g][m] {
					prunedAdj[g] = append(prunedAdj[g], m)
				}
			}
		}
		for n, up := range curUp {
			if up != "" {
				prunedAdj[n] = append(prunedAdj[n], up)
			}
		}

		victim := ""
		for _, n := range nodeOrder {
			up := curUp[n]
			if up == "" {
				continue
			}
			if graphReaches(prunedAdj, up, n) {
				if known[up] {
					victim = n
					break
				}
				if victim == "" {
					victim = n
				}
			}
		}
		if victim != "" {
			delete(curUp, victim)
			dropped = append(dropped, victim)
			continue
		}

		if len(ex) == 0 {
			return nil, dropped
		}
		return ex, dropped
	}
	return nil, dropped
}

func computeGroupExclusions(known map[string]bool, edges map[string][]string, direct map[string][]string, nodeUp map[string]string) map[string]map[string]bool {
	if len(nodeUp) == 0 {
		return nil
	}
	adj := make(map[string][]string, len(known)+len(nodeUp))
	for g, subs := range edges {
		adj[g] = append(adj[g], subs...)
	}
	for g, members := range direct {
		adj[g] = append(adj[g], members...)
	}
	for n, up := range nodeUp {
		if up != "" {
			adj[n] = append(adj[n], up)
		}
	}

	ex := make(map[string]map[string]bool)
	for g, members := range direct {
		if !known[g] {
			continue
		}
		for _, m := range members {
			if !known[m] && graphReaches(adj, m, g) {
				if ex[g] == nil {
					ex[g] = make(map[string]bool)
				}
				ex[g][m] = true
			}
		}
	}
	if len(ex) == 0 {
		return nil
	}
	return ex
}

func finalizeGroupEdges(rawRefs map[string][]string, known map[string]bool) map[string][]string {
	edges := make(map[string][]string, len(rawRefs))
	for g, refs := range rawRefs {
		seen := make(map[string]bool, len(refs))
		for _, r := range refs {
			if known[r] && r != g && !seen[r] {
				seen[r] = true
				edges[g] = append(edges[g], r)
			}
		}
	}
	return edges
}

func buildConfGroupGraph(ct compiledTmpl, exportedNames, autoNodes, aiNodes, regionNames []string, grouped [][]string) (map[string]bool, map[string][]string, map[string][]string, []string) {
	known := make(map[string]bool)
	direct := make(map[string][]string)
	rawRefs := make(map[string][]string)
	segGroups := make([]string, len(ct.segs))

	if ct.usedPH&(1<<phRegionGroups) != 0 {
		for i, rn := range regionNames {
			known[rn] = true
			if i < len(grouped) {
				direct[rn] = append(direct[rn], grouped[i]...)
			}
		}
	}

	inPG, curGroup := false, ""
	for i, seg := range ct.segs {
		line := segTemplateText(seg)
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inPG = strings.EqualFold(trimmed, "[Proxy Group]")
			curGroup = ""
			continue
		}
		if !inPG || seg.ph == phRegionGroups || trimmed == "{{REGION_GROUPS}}" {
			continue
		}
		eq := strings.Index(line, "=")
		if eq > 0 {
			lhs := unquoteGroupToken(strings.TrimSpace(line[:eq]))
			if lhs != "" && !strings.HasPrefix(lhs, "{{") {
				curGroup = lhs
				known[lhs] = true
			}
		}
		segGroups[i] = curGroup
		if curGroup == "" || eq < 0 {
			continue
		}
		for _, tok := range strings.Split(line[eq+1:], ",") {
			tok = unquoteGroupToken(tok)
			if tok == "" || strings.HasPrefix(tok, "{{") || strings.Contains(tok, "=") {
				continue
			}
			direct[curGroup] = append(direct[curGroup], tok)
			rawRefs[curGroup] = append(rawRefs[curGroup], tok)
		}
		for _, ph := range segPlaceholderIDs(seg) {
			switch ph {
			case phAllNodes:
				direct[curGroup] = append(direct[curGroup], exportedNames...)
			case phAutoNodes:
				direct[curGroup] = append(direct[curGroup], autoNodes...)
			case phAINodes:
				direct[curGroup] = append(direct[curGroup], aiNodes...)
			case phRegionGroupNames, phAIRegionGroupNames:
				rawRefs[curGroup] = append(rawRefs[curGroup], regionNames...)
			}
		}
	}
	return known, finalizeGroupEdges(rawRefs, known), direct, segGroups
}
