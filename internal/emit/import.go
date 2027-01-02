package emit

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"subconverter/internal/report"
)

const (
	memberFilterPrefix  = "{{FILTER:"
	memberExcludePrefix = "{{EXCLUDE:"
	importYAMLBudget    = 1_000_000
	groupExtraMaxBytes  = 16 << 10
)

var (
	ErrNotFullConfig      = errors.New("未识别到完整配置：需要同时包含节点组和分流规则")
	ErrImportUnsupported  = errors.New("暂不支持用 sing-box JSON 配置做模板")
	ErrImportPlaceholders = errors.New("文件包含 {{...}} 占位符，请上传完整配置，而不是模板文件")

	mihomoGroupsRe = regexp.MustCompile(`(?m)^["']?proxy-groups["']?\s*:`)
	mihomoRulesRe  = regexp.MustCompile(`(?m)^["']?rules["']?\s*:`)
	iniCommentRe   = regexp.MustCompile(`\s+//.*$`)
	// 常见的“排除”写法用到了否定前瞻，可等价改写为 EXCLUDE 时不改变语义。
	mihomoGroupManagedKeys = map[string]bool{
		"name": true, "type": true, "url": true, "interval": true, "tolerance": true,
		"proxies": true, "use": true, "include-all": true, "include-all-proxies": true,
		"include-all-providers": true, "filter": true, "exclude-filter": true,
	}
	iniGroupManagedKeys = map[string]bool{
		"type": true, "name": true, "url": true, "interval": true, "check-interval": true,
		"tolerance": true, "proxies": true, "members": true, "policy-path": true,
		"policy-regex-filter": true, "server-tag-regex": true, "resource-tag-regex": true,
		"include-all-proxies": true, "include-other-group": true, "include-all": true,
	}
	iniGroupDNSKeys = map[string]bool{
		"dns-server": true, "encrypted-dns-server": true, "doh-server": true, "doq-server": true,
		"doh3-server": true, "encrypted-dns-follow-outbound-mode": true, "doh-follow-outbound-mode": true,
		"encrypted-dns-skip-cert-verification": true, "doh-skip-cert-verification": true,
		"hijack-dns": true, "allow-dns-svcb": true, "use-local-host-item-for-proxy": true,
		"always-real-ip": true, "ip-mode": true, "real-ip": true, "ipv6": true, "read-etc-hosts": true,
	}
	iniNetParamKeys = map[string]bool{
		"url": true, "interval": true, "check-interval": true, "tolerance": true,
		"icon-url": true, "img-url": true, "img-bg-color": true, "hidden": true, "category": true,
		"no-alert": true, "timeout": true, "max-timeout": true, "evaluate-before-use": true,
		"persistent": true, "policy-path": true, "include-all-proxies": true, "include-other-group": true,
		"policy-regex-filter": true, "server-tag-regex": true, "resource-tag-regex": true,
	}
)

// ImportedConfig 是从用户的完整配置中拆出的结果。
// Settings 是节点、节点组、规则、DNS 之外的设置；组附加参数保存在各组自己的 Extra 字段。
type ImportedConfig struct {
	Target       string
	Settings     string
	Modules      TemplateModules
	ProviderURLs []string
	Kept         []string
	Warnings     []string
}

func (c *ImportedConfig) warn(format string, a ...any) {
	c.Warnings = append(c.Warnings, fmt.Sprintf(format, a...))
}

func (c *ImportedConfig) addProvider(u string) bool {
	if !isHTTPRuleURL(u) {
		return false
	}
	for _, old := range c.ProviderURLs {
		if old == u {
			return true
		}
	}
	c.ProviderURLs = append(c.ProviderURLs, u)
	return true
}

func normalizeConfigText(raw string) string {
	return strings.ReplaceAll(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\uFEFF")), "\r\n", "\n")
}

// DetectFullConfig 判断文本是否为含节点组与规则的完整配置，并返回所属客户端。
func DetectFullConfig(raw string) string {
	s := normalizeConfigText(raw)
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*") {
		if isSingBoxFullConfigJSON(s) {
			return "singbox"
		}
		return ""
	}
	if mihomoGroupsRe.MatchString(s) && mihomoRulesRe.MatchString(s) {
		return "mihomo"
	}
	sec := make(map[string]bool)
	for rest := s; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		if line = strings.TrimSpace(line); isINISectionHeader(line) {
			sec[strings.ToLower(line)] = true
		}
	}
	switch {
	case sec["[policy]"] && (sec["[filter_local]"] || sec["[filter_remote]"]):
		return "quanx"
	case !sec["[proxy group]"] || !(sec["[rule]"] || sec["[remote rule]"]):
		return ""
	case sec["[remote rule]"] || sec["[remote proxy]"] || sec["[remote filter]"] || sec["[proxy chain]"]:
		return "loon"
	}
	return "surge"
}

// ConfigHasProviders 判断完整配置是否引用了节点提供者（而非直接节点）。
func ConfigHasProviders(raw string) bool {
	s := normalizeConfigText(raw)
	if s == "" || len(s) > 16<<20 {
		return false
	}
	if mihomoGroupsRe.MatchString(s) && !strings.HasPrefix(s, "{") {
		var doc yaml.Node
		if yaml.Unmarshal([]byte(s), &doc) != nil || len(doc.Content) == 0 || yamlPrecheck(&doc) != nil {
			return false
		}
		root := yamlDeref(doc.Content[0])
		if root == nil || root.Kind != yaml.MappingNode {
			return false
		}
		pp := yamlMapGet(root, "proxy-providers")
		return pp != nil && pp.Kind == yaml.MappingNode && len(pp.Content) >= 2
	}
	section := ""
	for _, ln := range strings.Split(s, "\n") {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "//") {
			continue
		}
		if isINISectionHeader(t) {
			section = strings.ToLower(t)
			continue
		}
		switch section {
		case "[remote proxy]":
			return true
		case "[server_remote]":
			f := splitCSVFields(t)
			if !strings.EqualFold(iniParamValue(f[1:], "enabled"), "false") {
				return true
			}
		case "[proxy group]":
			_, right, ok := strings.Cut(t, "=")
			if !ok {
				continue
			}
			for _, field := range splitCSVFields(right) {
				k, _, isKV := strings.Cut(field, "=")
				if isKV && strings.EqualFold(strings.TrimSpace(k), "policy-path") && strings.TrimSpace(field[strings.IndexByte(field, '=')+1:]) != "" {
					return true
				}
			}
		}
	}
	return false
}

// ImportFullConfig 把完整配置拆成可编辑模块与其余设置。nodeNames 是同一份配置里解析出的节点名。
func ImportFullConfig(raw, hint string, nodeNames []string) (*ImportedConfig, error) {
	target := DetectFullConfig(raw)
	switch target {
	case "":
		return nil, ErrNotFullConfig
	case "surge":
		// Surge 与 Surfboard / Loon 基础段相同，无法从内容区分时按用户选择处理。
		switch strings.ToLower(strings.TrimSpace(hint)) {
		case "surfboard":
			target = "surfboard"
		case "loon":
			target = "loon"
		}
	}
	s := normalizeConfigText(raw)
	if modPlaceholderRe.MatchString(s) {
		return nil, ErrImportPlaceholders
	}
	out := &ImportedConfig{Target: target, Modules: TemplateModules{Target: target}, Warnings: []string{}, ProviderURLs: []string{}, Kept: []string{}}
	var err error
	if target == "mihomo" {
		err = importMihomo(s, nodeNames, out)
	} else if target == "singbox" {
		err = importSingBox(s, nodeNames, out)
	} else {
		err = importINI(s, nodeNames, out)
	}
	if err != nil {
		return nil, err
	}
	if target != "singbox" {
		if len(out.Modules.Groups) == 0 || len(out.Modules.Rules) == 0 {
			return nil, ErrNotFullConfig
		}
		if target != "mihomo" {
			out.Modules.Rules = finalRulesLast(out.Modules.Rules)
		}
	}
	// 导入的配置既没有可合并的节点也没有节点提供者链接时给出提示（不改变方案保存需有来源的现有规则）。
	if len(nodeNames) == 0 && len(out.ProviderURLs) == 0 {
		out.Warnings = append(out.Warnings, "这份配置里没有可合并的节点，保存前请至少添加一个订阅链接或自建节点")
	}
	return out, nil
}

func yamlStripComments(n *yaml.Node) {
	yamlStripCommentsDepth(n, 0)
}

func yamlStripCommentsDepth(n *yaml.Node, depth int) {
	if n == nil || depth > 128 {
		return
	}
	n.HeadComment, n.LineComment, n.FootComment = "", "", ""
	for _, c := range n.Content {
		yamlStripCommentsDepth(c, depth+1)
	}
}

func yamlStrings(n *yaml.Node) []string {
	n = yamlDeref(n)
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		if s := nodeScalarStr(n); s != "" {
			return []string{s}
		}
		return nil
	}
	var out []string
	if n.Kind == yaml.SequenceNode {
		for _, c := range n.Content {
			if s := nodeScalarStr(c); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func builtinAlias(typ string) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "direct":
		return "DIRECT"
	case "reject", "reject-drop", "reject-tinygif", "reject-no-drop":
		return strings.ToUpper(strings.TrimSpace(typ))
	}
	return ""
}

func clampInt(raw string, hi int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0
	}
	return min(n, hi)
}

// cleanWarnExpr 清理控制字符并把表达式截断到 200 字符内，供警告回显给用户找回原写法。
func cleanWarnExpr(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if rs := []rune(s); len(rs) > 200 {
		s = string(rs[:200])
	}
	return s
}

// nodeFilterMembers 把客户端的节点名筛选转换成动态成员。
func (c *ImportedConfig) nodeFilterMembers(group string, filters []string) []string {
	var out []string
	for _, f := range filters {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if compileModuleFilter(f) != nil {
			out = append(out, memberFilterPrefix+f+"}}")
			continue
		}
		c.warn("节点组「%s」的筛选正则「%s」使用了不支持的正则语法（如环视），无法等价表示，已改为包含全部节点，请务必手动调整", group, cleanWarnExpr(f))
		out = append(out, "{{ALL_NODES}}")
	}
	if len(out) == 0 {
		out = append(out, "{{ALL_NODES}}")
	}
	return out
}

// ImportMaxGroups 是 include-other-group 展开允许的导入组数上限，须与 profile.MaxGroups 保持一致。
// emit 不能反向引用 profile，超出时跳过展开交服务端按 profile.MaxGroups 拒绝。
const ImportMaxGroups = 100

const includeResolveWorkLimit = 500_000

var errIncludeExpandTooLarge = errors.New("include-other-group 展开后的成员过多，请精简节点组后再导入")

const maxModuleFilterPatternBytes = 4096

// moduleFilterMatcher 是 FILTER 成员的统一匹配器：Go 原生正则直接匹配；
// 对常见的否定前瞻写法（如 ^(?!.*(Expire)).*$）按“包含被排除内核即不匹配”取反，
// 使每个 FILTER 独立作用于节点集合（多 filter 求并集），既保留用户可见的原表达式，也不误删显式成员或其他筛选的成员。
type moduleFilterMatcher struct {
	neg         bool
	re          *regexp.Regexp
	startBefore bool // 仅用于 ^((?!X).)*$：原式只在还能消费字符的位置（起点 < len(s)）检查前瞻
}

func (m *moduleFilterMatcher) MatchString(s string) bool {
	if m == nil || m.re == nil {
		return false
	}
	if m.neg {
		if m.startBefore {
			// 取最左匹配；只有最左匹配起点 < len(s) 才说明循环中某个消费字符的位置匹配了 X。
			loc := m.re.FindStringIndex(s)
			return loc == nil || loc[0] >= len(s)
		}
		return !m.re.MatchString(s)
	}
	return m.re.MatchString(s)
}

// matchLookaheadParen 返回从 openIdx（必须是 '('）开始配平的右括号下标，正确跳过转义与字符类。
func matchLookaheadParen(s string, openIdx int) (int, bool) {
	if openIdx >= len(s) || s[openIdx] != '(' {
		return 0, false
	}
	depth := 0
	classDepth := 0
	for i := openIdx; i < len(s); i++ {
		c := s[i]
		if c == '\\' {
			i++
			continue
		}
		if c == '[' {
			classDepth++
			continue
		}
		if c == ']' && classDepth > 0 {
			classDepth--
			continue
		}
		if classDepth > 0 {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth == 0 {
				return i, true
			}
			if depth < 0 {
				return 0, false
			}
		}
	}
	return 0, false
}

func validFilterInnerPattern(x string) bool {
	if strings.TrimSpace(x) == "" || len(x) > maxModuleFilterPatternBytes {
		return false
	}
	if strings.ContainsAny(x, "\r\n\x00") {
		return false
	}
	// X 内再含环视/断言不转换
	for _, bad := range []string{"(?!", "(?=", "(?<"} {
		if strings.Contains(x, bad) {
			return false
		}
	}
	// 括号必须配平（跳过转义与字符类）
	depth := 0
	cls := 0
	for i := 0; i < len(x); i++ {
		c := x[i]
		if c == '\\' {
			i++
			continue
		}
		if c == '[' {
			cls++
			continue
		}
		if c == ']' && cls > 0 {
			cls--
			continue
		}
		if cls > 0 {
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && cls == 0
}

func compileModuleFilter(f string) *moduleFilterMatcher {
	if f == "" || len(f) > maxModuleFilterPatternBytes {
		return nil
	}
	if re, err := regexp.Compile(f); err == nil {
		return &moduleFilterMatcher{re: re}
	}
	ci := ""
	rest := f
	if strings.HasPrefix(rest, "(?i)") {
		ci = "(?i)"
		rest = rest[4:]
	}
	// 仅转换可证明等价的两种锚定否定前瞻：
	// 1) ^(?!X).*$（尾部 $ 可选）= 不匹配 ^(?:X)（X 原样交给 Go，保留 .* 与 | 优先级）
	// 2) ^((?!X).)*$（^ 与 $ 必须都有）= 任意位置都不匹配 X
	excludedPattern := ""
	if strings.HasPrefix(rest, "^(?!") {
		// openIdx=1 是 '(?!' 的 '('
		closeIdx, ok := matchLookaheadParen(rest, 1)
		if ok && closeIdx > 4 {
			x := rest[4:closeIdx]
			tail := rest[closeIdx+1:]
			if (tail == ".*$" || tail == ".*") && validFilterInnerPattern(x) {
				excludedPattern = "^(?:" + x + ")"
			}
		}
	} else if strings.HasPrefix(rest, "^((?!") {
		// openIdx=2 是内层 '(?!' 的 '('
		closeIdx, ok := matchLookaheadParen(rest, 2)
		if ok && closeIdx > 5 {
			x := rest[5:closeIdx]
			if rest[closeIdx+1:] == ".)*$" && validFilterInnerPattern(x) {
				if re, err := regexp.Compile(ci + "(?:" + x + ")"); err == nil {
					return &moduleFilterMatcher{neg: true, re: re, startBefore: true}
				}
			}
		}
	}
	if excludedPattern == "" {
		return nil
	}
	re, err := regexp.Compile(ci + excludedPattern)
	if err != nil {
		return nil
	}
	return &moduleFilterMatcher{neg: true, re: re}
}

func isNetworkGroupTypeName(t string) bool {
	return t == "subnet" || t == "ssid"
}

func normalizeGroupTypeForTarget(t, target string) (string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	switch target {
	case "mihomo":
		switch t {
		case "select", "url-test", "fallback", "load-balance":
			return t, true
		}
	case "surge":
		switch t {
		case "select", "url-test", "fallback", "load-balance", "smart", "subnet":
			return t, true
		case "ssid":
			return "subnet", true
		}
	case "surfboard":
		switch t {
		case "select", "url-test", "fallback", "load-balance", "subnet":
			return t, true
		case "smart":
			return "url-test", true
		case "ssid":
			return "subnet", true
		}
	case "loon":
		switch t {
		case "select", "url-test", "fallback", "load-balance", "ssid":
			return t, true
		}
	case "quanx":
		switch t {
		case "select", "static":
			return "select", true
		case "url-test", "url-latency-benchmark":
			return "url-test", true
		case "fallback", "available":
			return "fallback", true
		case "load-balance", "round-robin":
			return "load-balance", true
		case "dest-hash":
			return "dest-hash", true
		case "ssid":
			return "ssid", true
		}
	case "singbox":
		switch t {
		case "select":
			return "select", true
		case "url-test", "urltest":
			return "url-test", true
		}
	}
	return "select", false
}

// finishGroups 统一处理成员：还原内置策略别名，把顺序一致且连续的“全部/某地区全部节点”换成动态成员，去掉不存在的引用。
func (c *ImportedConfig) finishGroups(nodeNames []string, aliases map[string]string, dynamic map[string][]string, extraKnown map[string]bool) {
	nodes := make(map[string]bool, len(nodeNames))
	for _, n := range nodeNames {
		nodes[n] = true
	}
	groups := make(map[string]bool, len(c.Modules.Groups))
	for _, g := range c.Modules.Groups {
		groups[g.Name] = true
	}
	regionOf := make(map[string]string)
	regionNames, _, grouped := matchRegions(nodeNames)
	for i, rn := range regionNames {
		for _, n := range grouped[i] {
			regionOf[n] = rn
		}
	}
	dropped := make(map[string]bool)
	var fixed, collapsed []string
	for gi := range c.Modules.Groups {
		g := &c.Modules.Groups[gi]
		if isNetworkGroupTypeName(g.Type) {
			var conds []string
			for _, m := range g.Members {
				m = strings.TrimSpace(m)
				if m != "" && !hasBadInlineChars(m) {
					conds = append(conds, m)
				}
			}
			if len(conds) == 0 {
				if g.Type == "subnet" {
					conds = []string{"default = DIRECT"}
				} else if c.Target == "quanx" {
					conds = []string{"direct"}
				} else {
					conds = []string{"default=DIRECT"}
				}
				c.warn("网络节点组「%s」没有可用条件，已回退为 DIRECT", g.Name)
			}
			g.Members = conds
			continue
		}
		seen := make(map[string]bool, len(g.Members))
		var members []string
		push := func(s string) {
			if !seen[s] {
				seen[s] = true
				members = append(members, s)
			}
		}
		for _, m := range g.Members {
			switch {
			case groups[m] || nodes[m] || isDynamicMember(m) || extraKnown[m]:
				push(m)
			case aliases[m] != "":
				push(aliases[m])
			case dynamic[m] != nil:
				for _, d := range dynamic[m] {
					push(d)
				}
			case isBuiltinPolicy(m):
				push(m)
			default:
				dropped[m] = true
			}
		}

		// 只有全部显式节点成员连续且与 nodeNames 相对顺序完全一致时才收拢。
		firstIdx, lastIdx, count := -1, -1, 0
		for i, m := range members {
			if nodes[m] && !groups[m] {
				if firstIdx < 0 {
					firstIdx = i
				}
				lastIdx = i
				count++
			}
		}
		repl := ""
		if count > 0 && !g.noCollapse && lastIdx-firstIdx+1 == count {
			run := members[firstIdx : lastIdx+1]
			start := -1
			for s := 0; s+count <= len(nodeNames); s++ {
				if nodeNames[s] == run[0] {
					match := true
					for k := 0; k < count; k++ {
						if nodeNames[s+k] != run[k] {
							match = false
							break
						}
					}
					if match {
						start = s
						break
					}
				}
			}
			if start >= 0 {
				region := regionOf[run[0]]
				sameRegion := region != ""
				for _, n := range run {
					if regionOf[n] != region {
						sameRegion = false
						break
					}
				}
				switch {
				case start == 0 && count == len(nodeNames):
					repl = "{{ALL_NODES}}"
				case count > 1 && sameRegion:
					rnList := make([]string, 0, count)
					for _, n := range nodeNames {
						if regionOf[n] == region {
							rnList = append(rnList, n)
						}
					}
					if len(rnList) == count {
						repl = "{{REGION_NODES:" + region + "}}"
					}
				}
			}
		}
		if repl == "" && count > 0 {
			fixed = append(fixed, g.Name)
		}
		if repl != "" {
			kept := make([]string, 0, len(members)-count+1)
			kept = append(kept, members[:firstIdx]...)
			kept = append(kept, repl)
			kept = append(kept, members[firstIdx+count:]...)
			members = kept
			collapsed = append(collapsed, g.Name)
		}
		if len(members) == 0 {
			members = []string{"{{ALL_NODES}}"}
			c.warn("节点组「%s」没有可用成员，已改为包含全部节点", g.Name)
		}
		g.Members = members
	}
	if len(collapsed) > 0 {
		c.warn("以下节点组的成员顺序与原配置节点一致，已收拢为动态成员以便自动并入其他订阅节点：%s", strings.Join(collapsed, "、"))
	}
	if len(fixed) > 0 {
		c.warn("这些节点组固定列出了部分节点，不会自动加入其他订阅的节点，需要时请手动添加：%s", strings.Join(fixed, "、"))
	}
	if len(dropped) > 0 {
		c.warn("有 %d 个节点组成员在配置里找不到对应节点，已移除", len(dropped))
	}
	for i := range c.Modules.Rules {
		r := &c.Modules.Rules[i]
		if a := aliases[r.Policy]; a != "" && !groups[r.Policy] {
			r.Policy = a
		}
	}
}

func importMihomo(s string, nodeNames []string, out *ImportedConfig) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(s), &doc); err != nil {
		return yamlSafeError("YAML 解析失败", err)
	}
	if err := yamlPrecheck(&doc); err != nil {
		return yamlSafeError("YAML 配置超出安全限制", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return ErrNotFullConfig
	}
	budget := materializeBudgetAfterPrecheck
	root, ok := yamlMaterializeNode(doc.Content[0], map[*yaml.Node]bool{}, &budget)
	if !ok {
		return errors.New("配置嵌套或引用规模超出安全限制，无法导入")
	}
	yamlClearAnchors(root)
	yamlStripComments(root)
	yamlUseBlockStyle(root)

	if dns := yamlMapGet(root, "dns"); dns != nil && dns.Kind == yaml.MappingNode {
		out.Modules.DNS = encodeYAMLBlock(dns)
	}

	aliases := make(map[string]string)
	if seq := yamlMapGet(root, "proxies"); seq != nil {
		for _, p := range seq.Content {
			if a := builtinAlias(nodeScalarStr(yamlMapGet(p, "type"))); a != "" {
				aliases[nodeScalarStr(yamlMapGet(p, "name"))] = a
			}
		}
	}

	providers := 0
	if pp := yamlMapGet(root, "proxy-providers"); pp != nil && pp.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(pp.Content); i += 2 {
			providers++
			name, item := pp.Content[i].Value, pp.Content[i+1]
			if !out.addProvider(nodeScalarStr(yamlMapGet(item, "url"))) {
				out.warn("节点集合「%s」不是订阅链接，里面的节点无法带入", name)
			}
			if ov := yamlMapGet(item, "override"); ov != nil && len(ov.Content) > 0 {
				var keys []string
				for j := 0; j+1 < len(ov.Content); j += 2 {
					keys = append(keys, ov.Content[j].Value)
				}
				out.warn("节点集合「%s」的 override（%s）没有带入，跳过证书验证和 UDP 可在“更多选项”里开启", name, strings.Join(keys, "、"))
			}
		}
	}
	if providers > 1 {
		out.warn("配置引用了多个节点集合，合并后无法按集合区分，相关节点组会包含所有来源的节点")
	}

	pg := yamlMapGet(root, "proxy-groups")
	if pg == nil || pg.Kind != yaml.SequenceNode {
		return ErrNotFullConfig
	}
	for _, m := range pg.Content {
		if m.Kind != yaml.MappingNode {
			continue
		}
		get := func(k string) string { return nodeScalarStr(yamlMapGet(m, k)) }
		g := ModuleGroup{Name: get("name"), URL: get("url"), Interval: clampInt(get("interval"), 86400), Tolerance: clampInt(get("tolerance"), 60000)}
		if g.Name == "" {
			continue
		}
		var known bool
		if g.Type, known = normalizeGroupTypeForTarget(get("type"), "mihomo"); !known {
			out.warn("节点组「%s」的类型 %s 不受支持，已改为手动选择", g.Name, get("type"))
		}
		g.Members = yamlStrings(yamlMapGet(m, "proxies"))
		isTrue := func(k string) bool { return strings.EqualFold(get(k), "true") }
		// mihomo 源码语义：filter 只作用于 use/include-all 引入的节点，不作用于手写 proxies；
		// exclude-filter 作用于 GetProxies 的全部成员（含手写 proxies、成员组名与 DIRECT）。
		if len(yamlStrings(yamlMapGet(m, "use"))) > 0 || isTrue("include-all") || isTrue("include-all-proxies") || isTrue("include-all-providers") {
			g.Members = append(g.Members, out.nodeFilterMembers(g.Name, strings.Split(get("filter"), "`"))...)
		}
		for _, ex := range strings.Split(get("exclude-filter"), "`") {
			ex = strings.TrimSpace(ex)
			if ex == "" {
				continue
			}
			if _, err := regexp.Compile(ex); err != nil {
				out.warn("节点组「%s」的排除正则「%s」使用了不支持的正则语法，该排除条件未能应用，请手动调整", g.Name, cleanWarnExpr(ex))
				continue
			}
			g.Members = append(g.Members, memberExcludePrefix+ex+"}}")
		}
		extra := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for i := 0; i+1 < len(m.Content); i += 2 {
			if !isMihomoGroupManagedKey(m.Content[i].Value) {
				extra.Content = append(extra.Content, m.Content[i], m.Content[i+1])
			}
		}
		if len(extra.Content) > 0 {
			g.Extra = encodeYAMLBlock(extra)
		}
		out.Modules.Groups = append(out.Modules.Groups, g)
	}

	bad, droppedAfterMatch := 0, 0
	seenMatch := false
	for _, line := range yamlStrings(yamlMapGet(root, "rules")) {
		if seenMatch {
			droppedAfterMatch++
			continue
		}
		if r, ok := parseModuleRuleLine(line); ok {
			out.Modules.Rules = append(out.Modules.Rules, r)
			if r.Type == "MATCH" || r.Type == "FINAL" {
				seenMatch = true
			}
		} else {
			bad++
		}
	}
	if bad > 0 {
		out.warn("有 %d 条分流规则格式无法识别，已跳过", bad)
	}
	if droppedAfterMatch > 0 {
		out.warn("首个 MATCH 之后有 %d 条规则在客户端中不可达，已按原顺序丢弃，未把 MATCH 移到末尾", droppedAfterMatch)
	}
	out.finishGroups(nodeNames, aliases, nil, nil)

	for _, k := range []string{"authentication", "secret"} {
		if v := yamlMapGet(root, k); v != nil && (len(v.Content) > 0 || nodeScalarStr(v) != "") {
			out.warn("配置里的 %s 会随订阅一起输出，请不要公开分享订阅链接", k)
		}
	}
	for _, k := range []string{"proxies", "proxy-groups", "proxy-providers", "rules", "dns"} {
		yamlMapDelete(root, k)
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		out.Kept = append(out.Kept, root.Content[i].Value)
	}
	if len(root.Content) > 0 {
		out.Settings = encodeYAMLBlock(root)
	}
	return nil
}

func iniLineKey(line string) string {
	s := strings.TrimSpace(line)
	i := strings.IndexAny(s, "= \t")
	if i < 0 {
		return strings.ToLower(s)
	}
	return strings.ToLower(strings.TrimSpace(s[:i]))
}

func isINIDNSKey(line string) bool {
	return iniGroupDNSKeys[iniLineKey(line)]
}

// remoteRuleOptions 保留远程规则行里除策略与开关之外的参数。
func remoteRuleOptions(fields []string) string {
	var keep []string
	for _, f := range fields {
		k, _, _ := strings.Cut(f, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "policy", "force-policy", "enabled", "enable", "":
		default:
			keep = append(keep, strings.TrimSpace(f))
		}
	}
	return strings.Join(keep, ",")
}

func importINI(s string, nodeNames []string, out *ImportedConfig) error {
	type section struct {
		header string
		lines  []string
	}
	var secs []*section
	cur := &section{}
	for _, ln := range strings.Split(s, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(strings.ToLower(t), "#!include") {
			out.warn("配置用 #!include 引用了其他文件，引用的内容没有带入，请检查相关分流或设置是否完整")
		}
		if t == "" || t[0] == '#' || t[0] == ';' || strings.HasPrefix(t, "//") {
			continue
		}
		if isINISectionHeader(t) {
			cur = &section{header: t}
			secs = append(secs, cur)
			continue
		}
		cur.lines = append(cur.lines, t)
	}

	nodes := make(map[string]bool, len(nodeNames))
	for _, n := range nodeNames {
		nodes[n] = true
	}
	aliases, dynamic := make(map[string]string), make(map[string][]string)
	for _, sec := range secs {
		for _, l := range sec.lines {
			name, val, ok := strings.Cut(l, "=")
			name, val = strings.TrimSpace(name), strings.TrimSpace(val)
			switch strings.ToLower(sec.header) {
			case "[proxy]":
				if ok {
					if a := builtinAlias(splitCSVFields(val)[0]); a != "" {
						aliases[unquoteScalarToken(name)] = a
					}
				}
			case "[remote proxy]":
				if ok && out.addProvider(splitCSVFields(val)[0]) {
					dynamic[unquoteScalarToken(name)] = []string{"{{ALL_NODES}}"}
				}
			case "[remote filter]":
				if ok {
					out.importLoonRemoteFilter(unquoteScalarToken(name), val, dynamic)
				}
			case "[server_remote]":
				if f := splitCSVFields(l); !strings.EqualFold(iniParamValue(f[1:], "enabled"), "false") {
					if iniParamValue(f[1:], "as-policy") == "" {
						out.addProvider(f[0])
					}
				}
			}
		}
	}

	var b strings.Builder
	write := func(header string, lines []string) {
		b.WriteString(header + "\n")
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
		b.WriteByte('\n')
	}
	var dns []string
	bad := 0
	var ignoredNetParams []string
	for _, sec := range secs {
		switch low := strings.ToLower(sec.header); {
		case low == "[general]":
			var rest []string
			for _, l := range sec.lines {
				if out.Target != "quanx" && isINIDNSKey(l) {
					dns = append(dns, l)
				} else {
					rest = append(rest, l)
				}
			}
			if len(rest) > 0 {
				write(sec.header, rest)
			}
			out.Kept = append(out.Kept, "General")
		case low == "[dns]" && out.Target == "quanx":
			dns = append(dns, sec.lines...)
			out.Kept = append(out.Kept, "DNS")
		case low == "[proxy group]" || low == "[policy]":
			for _, l := range sec.lines {
				ignoredNetParams = append(ignoredNetParams, out.importINIGroup(l, out.Target == "quanx", nodes)...)
			}
		case low == "[rule]" || low == "[filter_local]":
			for _, l := range sec.lines {
				if r, ok := parseModuleRuleLine(iniCommentRe.ReplaceAllString(l, "")); ok {
					out.Modules.Rules = append(out.Modules.Rules, r)
				} else {
					bad++
				}
			}
		case low == "[remote rule]" || low == "[filter_remote]":
			for _, l := range sec.lines {
				f := splitCSVFields(l)
				if len(f) == 0 || f[0] == "" {
					bad++
					continue
				}
				pol := iniParamValue(f[1:], "force-policy", "policy")
				optFields := f[1:]
				// Loon 旧式远程规则写法：URL,PROXY[,选项...]。
				if pol == "" && len(f) >= 2 && !strings.Contains(f[1], "=") {
					pol = unquoteScalarToken(strings.TrimSpace(f[1]))
					optFields = f[2:]
				}
				en := iniParamValue(f[1:], "enabled", "enable")
				if strings.EqualFold(en, "false") || en == "0" {
					continue
				}
				if pol == "" {
					bad++
					continue
				}
				out.Modules.Rules = append(out.Modules.Rules, ModuleRule{Type: "RULE-SET", Value: unquoteScalarToken(strings.TrimSpace(f[0])), Policy: pol, Options: remoteRuleOptions(optFields)})
			}
		case low == "[server_remote]" && out.Target == "quanx":
			var keep []string
			for _, l := range sec.lines {
				f := splitCSVFields(l)
				if iniParamValue(f[1:], "as-policy") != "" {
					keep = append(keep, l)
				}
			}
			if len(keep) > 0 {
				write("[server_remote]", keep)
				out.Kept = append(out.Kept, "server_remote")
			}
		case isManagedINISection(low, out.Target):
			if low == "[proxy chain]" && len(sec.lines) > 0 {
				out.warn("原配置的代理链没有带入，请在“代理链”里重新设置")
			}
		default:
			if len(sec.lines) > 0 {
				write(sec.header, sec.lines)
				out.Kept = append(out.Kept, strings.Trim(sec.header, "[]"))
				if low == "[mitm]" && strings.Contains(strings.ToLower(strings.Join(sec.lines, "\n")), "ca-p12") {
					out.warn("配置里的 MITM 证书会随订阅一起输出，请不要公开分享订阅链接")
				}
			}
		}
	}
	if bad > 0 {
		out.warn("有 %d 条分流规则格式无法识别，已跳过", bad)
	}
	out.Modules.DNS = strings.Join(dns, "\n")
	out.Settings = strings.TrimSpace(b.String())
	var extraKnown map[string]bool
	if out.Target == "quanx" {
		extraKnown = quanXRemotePolicyTags(s)
	}
	if err := out.resolveIncludeOtherGroups(nodeNames); err != nil {
		return err
	}
	out.finishGroups(nodeNames, aliases, dynamic, extraKnown)
	if len(ignoredNetParams) > 0 {
		uniq := make([]string, 0, len(ignoredNetParams))
		seen := make(map[string]bool, len(ignoredNetParams))
		for _, nm := range ignoredNetParams {
			if !seen[nm] {
				seen[nm] = true
				uniq = append(uniq, nm)
			}
		}
		out.warn("以下手动选择/非测速类型节点组（%s）原配置写了 url/interval 参数，按所选客户端（%s）官方规则这些类型不使用该参数，生成配置时不会输出；如需要定期测速请改为 url-test/fallback 类型", strings.Join(uniq, "、"), out.Target)
	}
	return nil
}

// quanXRemotePolicyTags 提取 [server_remote] 中 as-policy 非空且未禁用行的 tag（这些行会在输出里成为同名策略）。
func quanXRemotePolicyTags(text string) map[string]bool {
	tags := make(map[string]bool)
	inSR := false
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "//") {
			continue
		}
		if strings.HasPrefix(t, "[") {
			inSR = strings.EqualFold(t, "[server_remote]")
			continue
		}
		if !inSR {
			continue
		}
		f := splitCSVFields(t)
		if len(f) < 2 {
			continue
		}
		tag := iniParamValue(f[1:], "tag")
		en := iniParamValue(f[1:], "enabled")
		if tag != "" && iniParamValue(f[1:], "as-policy") != "" && !strings.EqualFold(en, "false") && en != "0" {
			tags[tag] = true
		}
	}
	return tags
}

// importLoonRemoteFilter 解析 Loon [Remote Filter] 筛选器。官方三种类型为 NodeSelect、NameKeyword、NameRegex，
// SubscriptionSelect、URLRegex 等未在官方资料证实，按未知类型提醒而不静默当成正则筛选。
func (c *ImportedConfig) importLoonRemoteFilter(name, val string, dynamic map[string][]string) {
	f := splitCSVFields(val)
	if len(f) == 0 || strings.TrimSpace(f[0]) == "" {
		c.warn("节点筛选器「%s」的配置无法识别，未导入该筛选器，请手动调整引用它的节点组", name)
		return
	}
	ftype := strings.ToLower(strings.TrimSpace(f[0]))
	var subs []string
	for _, tok := range f[1:] {
		if tok = strings.TrimSpace(tok); tok != "" && !strings.Contains(tok, "=") {
			subs = append(subs, tok)
		}
	}
	key := iniParamValue(f[1:], "FilterKey")

	switch ftype {
	case "namekeyword":
		if key == "" {
			c.warn("节点筛选器「%s」（NameKeyword）缺少 FilterKey 关键词，已改为包含全部节点，请手动调整", name)
			dynamic[name] = []string{"{{ALL_NODES}}"}
		} else {
			// NameKeyword 按字面关键词匹配，QuoteMeta 防止 A.B 被当成正则匹配 AxB；不隐式加 (?i)。
			dynamic[name] = []string{memberFilterPrefix + regexp.QuoteMeta(key) + "}}"}
		}
	case "nameregex":
		switch {
		case key == "":
			c.warn("节点筛选器「%s」（NameRegex）缺少 FilterKey 正则，已改为包含全部节点，请手动调整", name)
			dynamic[name] = []string{"{{ALL_NODES}}"}
		default:
			if compileModuleFilter(key) != nil {
				dynamic[name] = []string{memberFilterPrefix + key + "}}"}
			} else {
				c.warn("节点筛选器「%s」（NameRegex）的正则「%s」无法等价转换，已改为包含全部节点，请手动调整", name, cleanWarnExpr(key))
				dynamic[name] = []string{"{{ALL_NODES}}"}
			}
		}
	case "nodeselect":
		c.warn("节点筛选器「%s」是 NodeSelect（App 内手动勾选），配置中无法得知已勾选节点，已改为包含全部节点，请手动调整", name)
		dynamic[name] = []string{"{{ALL_NODES}}"}
	default:
		c.warn("节点筛选器「%s」的类型 %s 未在官方资料确认且不支持转换，未导入该筛选器（引用它的节点组请手动调整）", name, f[0])
		return
	}

	if len(subs) > 0 {
		c.warn("节点筛选器「%s」限定了订阅范围（%d 个订阅来源），合并后无法区分节点来源，筛选将作用于全部来源节点", name, len(subs))
	}
}

// importINIGroup 解析一行节点组，先解析显式成员、自身 pull 动态成员与附加参数；
// include-other-group 记录到组内字段，由 resolveIncludeOtherGroups 在两遍解析的第二遍统一展开。
func (c *ImportedConfig) importINIGroup(line string, quanx bool, nodes map[string]bool) []string {
	left, right, ok := strings.Cut(line, "=")
	if !ok {
		return nil
	}
	rawFields := splitQuotedCSV(right)
	if len(rawFields) == 0 {
		return nil
	}
	fields := make([]string, len(rawFields))
	for i, rf := range rawFields {
		fields[i] = unquoteScalarToken(strings.TrimSpace(rf))
	}
	g := ModuleGroup{}
	rawType := ""
	if quanx {
		g.Name, rawType = fields[0], left
	} else {
		g.Name, rawType = unquoteScalarToken(strings.TrimSpace(left)), fields[0]
	}
	if g.Name = strings.TrimSpace(g.Name); g.Name == "" {
		return nil
	}
	var known bool
	if g.Type, known = normalizeGroupTypeForTarget(rawType, c.Target); !known {
		c.warn("节点组「%s」的类型 %s 不受支持，已改为手动选择", g.Name, strings.TrimSpace(rawType))
	}
	isNet := isNetworkGroupTypeName(g.Type)
	var extras, filters, filterParamNames, otherGroupNames, explicitMembers []string
	lastExtraIdx := -1
	lastExtraMulti := false
	pull := false
	sawNetParam := false
	for i := 1; i < len(rawFields); i++ {
		rawTok := strings.TrimSpace(rawFields[i])
		tok := fields[i]
		if rawTok == "" {
			continue
		}
		kRaw, vRaw, isKV := strings.Cut(rawTok, "=")
		k := strings.ToLower(strings.TrimSpace(kRaw))
		v := unquoteScalarToken(strings.TrimSpace(vRaw))
		if isNet {
			if isKV && iniNetParamKeys[k] {
				// 已知组参数，落入下方分支处理
			} else {
				explicitMembers = append(explicitMembers, rawTok)
				continue
			}
		}
		if !isKV || nodes[tok] {
			if lastExtraMulti && !isKV && !nodes[tok] && lastExtraIdx >= 0 {
				extras[lastExtraIdx] += ", " + tok
				lastExtraMulti = true
				continue
			}
			explicitMembers = append(explicitMembers, tok)
			lastExtraMulti = false
			continue
		}
		on := v == "1" || strings.EqualFold(v, "true")
		isExtraParam := false
		switch k {
		case "url":
			g.URL = v
			sawNetParam = true
		case "interval", "check-interval":
			g.Interval = clampInt(v, 86400)
			sawNetParam = true
		case "tolerance":
			g.Tolerance = clampInt(v, 60000)
		case "policy-path":
			pull = true
			if !c.addProvider(v) {
				c.warn("节点组「%s」引用的节点文件不是订阅链接，里面的节点无法带入", g.Name)
			}
		case "policy-regex-filter", "server-tag-regex":
			if strings.TrimSpace(v) == "" {
				c.warn("节点组「%s」的 %s 为空，筛选条件未生效", g.Name, k)
			} else {
				pull = pull || k == "server-tag-regex"
				filters = append(filters, v)
				if !containsFold(filterParamNames, k) {
					filterParamNames = append(filterParamNames, k)
				}
			}
		case "resource-tag-regex":
			if strings.TrimSpace(v) == "" {
				c.warn("节点组「%s」的 resource-tag-regex 为空，筛选条件未生效", g.Name)
			} else {
				c.warn("节点组「%s」的 resource-tag-regex「%s」作用于订阅资源标签而非节点名，合并后无法区分来源资源，该筛选未按原标签生效，请手动调整", g.Name, cleanWarnExpr(v))
			}
		case "include-all-proxies":
			pull = pull || on
		case "include-other-group":
			for _, o := range strings.Split(v, ",") {
				if o = strings.TrimSpace(o); o != "" {
					otherGroupNames = append(otherGroupNames, o)
				}
			}
		default:
			if !iniGroupManagedKeys[k] {
				extras = append(extras, k+"="+v)
				lastExtraIdx = len(extras) - 1
				isExtraParam = true
				lastExtraMulti = k == "require-devices" || k == "excluded_ssids" || k == "included_ssids"
			}
		}
		if !isExtraParam {
			lastExtraMulti = false
		}
	}

	// 组自身的显式成员先进入基础成员；pull 动态成员单独保存，在第二遍排在 include-other-group 展开结果之后（显式 → include-other-group → pull）。
	g.Members = append(explicitMembers, g.Members...)
	if pull {
		if len(filters) > 0 {
			g.pullMembers = append(g.pullMembers, c.nodeFilterMembers(g.Name, filters)...)
			g.pullFilterWarned = true
		} else {
			g.pullMembers = append(g.pullMembers, "{{ALL_NODES}}")
		}
	} else if len(filters) > 0 && len(otherGroupNames) == 0 {
		c.warn("节点组「%s」的 %s 筛选条件「%s」没有 policy-path/include-all-proxies/include-other-group 等动态来源，已保留为筛选成员作用于节点，请核对是否符合预期", g.Name, strings.Join(filterParamNames, "/"), cleanWarnExpr(strings.Join(filters, " / ")))
		g.pullMembers = append(g.pullMembers, c.nodeFilterMembers(g.Name, filters)...)
		g.pullFilterWarned = true
	}
	g.includeRefs = otherGroupNames
	g.includeFilters = filters
	g.includeFilterKey = filterParamNames
	// 经筛选或 include-other-group 得到的成员不收拢为 ALL_NODES/REGION_NODES（用户纯手写成员不受影响）。
	g.noCollapse = len(filters) > 0 || len(otherGroupNames) > 0
	g.Extra = strings.Join(extras, "\n")
	c.Modules.Groups = append(c.Modules.Groups, g)
	usesURLInterval := g.Type == "url-test" || g.Type == "fallback" || g.Type == "load-balance"
	if sawNetParam && !usesURLInterval && !isNet {
		return []string{g.Name}
	}
	return nil
}

// resolveIncludeOtherGroups 第二遍统一展开 include-other-group：直接取被引用组已解析的成员列表。
// includeRefs 保序去重后展开；组数超过 ImportMaxGroups 时跳过展开交服务端组数上限检查；
// 统一受 includeResolveWorkLimit 工作量预算约束，超限立即中止并返回明确中文错误，不静默截断。
func (c *ImportedConfig) resolveIncludeOtherGroups(nodeNames []string) error {
	groups := c.Modules.Groups
	if len(groups) == 0 || len(groups) > ImportMaxGroups {
		return nil
	}

	budget := int64(includeResolveWorkLimit)
	aborted := false
	useWork := func(n int64) bool {
		if aborted {
			return false
		}
		if n > budget {
			budget = 0
			aborted = true
			return false
		}
		budget -= n
		return true
	}

	dedupInOrder := func(in []string) []string {
		if len(in) <= 1 {
			return in
		}
		seenS := make(map[string]bool, len(in))
		outS := make([]string, 0, len(in))
		for _, s := range in {
			if !seenS[s] {
				seenS[s] = true
				outS = append(outS, s)
			}
		}
		return outS
	}

	nameToIdx := make(map[string]int, len(groups))
	for i, g := range groups {
		groups[i].includeRefs = dedupInOrder(g.includeRefs)
		if _, exists := nameToIdx[g.Name]; !exists {
			nameToIdx[g.Name] = i
		}
	}

	memo := make(map[int][]string, len(groups))
	done := make(map[int]bool, len(groups))
	visiting := make(map[int]bool, len(groups))

	// groupReaches 判断原始组依赖图（groups[from].Members 里的组名引用 + includeRefs）是否 from 可达 to。
	// 单次查询 seen 不回退删除，保证每次查询 O(组数+引用数)；遍历的成员与引用数计入统一工作量预算。
	var groupReaches func(from, to int, seen map[int]bool) bool
	groupReaches = func(from, to int, seen map[int]bool) bool {
		if from == to || aborted {
			return from == to
		}
		if seen[from] {
			return false
		}
		seen[from] = true
		if !useWork(int64(len(groups[from].Members)) + int64(len(groups[from].includeRefs))) {
			return false
		}
		for _, m := range groups[from].Members {
			if aborted {
				return false
			}
			if rIdx, ok := nameToIdx[m]; ok && groupReaches(rIdx, to, seen) {
				return true
			}
		}
		for _, refName := range groups[from].includeRefs {
			if aborted {
				return false
			}
			if rIdx, ok := nameToIdx[refName]; ok && groupReaches(rIdx, to, seen) {
				return true
			}
		}
		return false
	}
	reachesChecked := func(from, to int) bool {
		return groupReaches(from, to, map[int]bool{})
	}

	var resolve func(idx int) []string
	resolve = func(idx int) []string {
		if done[idx] {
			return memo[idx]
		}
		if aborted || visiting[idx] {
			return nil
		}
		visiting[idx] = true
		defer delete(visiting, idx)

		g := groups[idx]
		if !useWork(int64(len(g.Members))) {
			return nil
		}
		out := append([]string(nil), g.Members...)
		var includedOut []string
		var staticEmptyRefs []string
		type dynFallbackItem struct {
			refName  string
			exprPair string
		}
		var dynFallbacks []dynFallbackItem

		for _, refName := range g.includeRefs {
			if aborted {
				return nil
			}
			rIdx, exists := nameToIdx[refName]
			if !exists {
				c.warn("节点组「%s」的 include-other-group 引用了不存在的节点组「%s」，已忽略该引用", g.Name, refName)
				continue
			}
			if rIdx == idx || visiting[rIdx] {
				c.warn("节点组「%s」的 include-other-group 引用「%s」形成循环引用，已忽略该循环引用", g.Name, refName)
				continue
			}
			refMembers := resolve(rIdx)
			if aborted {
				return nil
			}
			if len(g.includeFilters) > 0 {
				fOut, fbExpr, fAbort := filterIncludedMembers(c, refMembers, g.includeFilters, nodeNames, g.Name, refName, !g.pullFilterWarned, useWork)
				if fAbort {
					return nil
				}
				if fbExpr != "" {
					dynFallbacks = append(dynFallbacks, dynFallbackItem{refName: refName, exprPair: fbExpr})
				}
				if len(fOut) == 0 && fbExpr == "" {
					staticEmptyRefs = append(staticEmptyRefs, refName)
				}
				if !useWork(int64(len(fOut))) {
					return nil
				}
				includedOut = append(includedOut, fOut...)
			} else {
				if !useWork(int64(len(refMembers))) {
					return nil
				}
				includedOut = append(includedOut, refMembers...)
			}
		}

		// 去掉从 include-other-group 展开后等于当前组自身名字的成员（手写显式成员不动）。
		if len(includedOut) > 0 {
			keptInc := make([]string, 0, len(includedOut))
			selfRemoved := false
			for _, m := range includedOut {
				if m == g.Name {
					selfRemoved = true
					continue
				}
				keptInc = append(keptInc, m)
			}
			if selfRemoved {
				c.warn("节点组「%s」通过 include-other-group 展开得到的成员中包含组自身名字，已移除该自引用成员（手写显式成员不受影响）", g.Name)
				includedOut = keptInc
			}
		}
		includedOut = dedupInOrder(includedOut)
		if !useWork(int64(len(includedOut)) + int64(len(g.pullMembers))) {
			return nil
		}
		out = append(out, includedOut...)
		out = append(out, g.pullMembers...)

		// 规则 b：动态成员交集在已知节点中为空 -> 引用组 A 本身并警告（G 有无显式 DIRECT 都一样），除非引用 A 会形成组循环。
		for _, fb := range dynFallbacks {
			if aborted {
				return nil
			}
			appendFallbackGroupRef(c, fb.refName, fb.exprPair, idx, groups, nameToIdx, reachesChecked, &out)
		}
		// 规则 c：静态成员筛选后一个不剩且 G 无其他成员时引用 A；G 已有其他成员时按筛选结果正常去掉。
		if len(out) == 0 && len(staticEmptyRefs) > 0 && !aborted {
			refName := staticEmptyRefs[0]
			exprText := cleanWarnExpr(strings.Join(g.includeFilters, " / "))
			appendFallbackGroupRef(c, refName, exprText, idx, groups, nameToIdx, reachesChecked, &out)
		}

		out = dedupInOrder(out)
		done[idx] = true
		memo[idx] = out
		return out
	}

	newGroups := make([]ModuleGroup, len(groups))
	for i, g := range groups {
		m := resolve(i)
		if aborted {
			return errIncludeExpandTooLarge
		}
		g.Members = m
		newGroups[i] = g
	}
	c.Modules.Groups = newGroups
	return nil
}

// appendFallbackGroupRef 把回退引用的组名写入 out（若引用对方会形成组循环则警告且不写，交给现有兜底），并给出警告。
func appendFallbackGroupRef(c *ImportedConfig, refName, detail string, targetIdx int, groups []ModuleGroup, nameToIdx map[string]int, reaches func(int, int) bool, out *[]string) {
	rIdx, exists := nameToIdx[refName]
	if !exists {
		return
	}
	if reaches(rIdx, targetIdx) {
		c.warn("节点组「%s」回退引用组「%s」会形成组循环引用，已忽略该引用，按现有兜底规则处理（筛选：%s）", groups[targetIdx].Name, refName, cleanWarnExpr(detail))
		return
	}
	*out = append(*out, refName)
	c.warn("节点组「%s」与引用组「%s」的筛选未能应用（%s），已改为引用组「%s」使成员范围仍限于该组，请手动核对筛选", groups[targetIdx].Name, refName, cleanWarnExpr(detail), refName)
}

// filterIncludedMembers 对引用组已解析的成员应用当前组的筛选：
// 显式成员逐个匹配；{{ALL_NODES}} 交集为 {{FILTER:re}}；其他动态成员用已知节点展开求交集为固定成员并警告（带两条原表达式），
// 若交集为空则记录 fallbackExpr 由调用方回退引用组本身（不扩大范围）。无法编译的筛选保留全部成员且不扩大范围。
// 匹配次数与动态成员在已知节点上的展开规模均计入 useWork 预算，超限立即中止（aborted=true）。
// includeFilterEmptySentinel 是求交集展开时传给 expandModuleMembers 的空结果兜底哨兵，
// 含 NUL 字符不可能是合法节点名（成员校验拒绝控制字符），便于与真实节点（包括真叫 DIRECT 的节点）区分。
const includeFilterEmptySentinel = "\x00__include_filter_empty__\x00"

func filterIncludedMembers(c *ImportedConfig, members, filters, nodeNames []string, targetGroup, refGroup string, warnUnsupported bool, useWork func(int64) bool) (out []string, fallbackExpr string, aborted bool) {
	var matchers []*moduleFilterMatcher
	var badExprs []string
	for _, f := range filters {
		if m := compileModuleFilter(f); m != nil {
			matchers = append(matchers, m)
		} else {
			badExprs = append(badExprs, cleanWarnExpr(f))
		}
	}
	if len(badExprs) > 0 {
		if !useWork(int64(len(members))) {
			return nil, "", true
		}
		if warnUnsupported {
			c.warn("节点组「%s」通过 include-other-group 引入「%s」时，筛选条件「%s」无法等价编译，已保留「%s」的全部成员（不扩大到该组之外），请手动核对筛选", targetGroup, refGroup, strings.Join(badExprs, " / "), refGroup)
		}
		return append([]string(nil), members...), "", false
	}

	out = make([]string, 0, len(members))
	warnedFixed := make(map[string]bool)
	matcherCount := int64(len(matchers))
	if matcherCount == 0 {
		matcherCount = 1
	}
	for _, m := range members {
		if m == "{{ALL_NODES}}" {
			if !useWork(int64(len(filters))) {
				return nil, "", true
			}
			for _, f := range filters {
				if compileModuleFilter(f) != nil {
					out = append(out, memberFilterPrefix+f+"}}")
				}
			}
			continue
		}
		if isDynamicMember(m) {
			// 动态展开（在 nodeNames 上匹配）与交集比较都按“成员数 × 筛选条数”计入工作量。
			if !useWork(int64(len(nodeNames))*matcherCount + int64(len(nodeNames))) {
				return nil, "", true
			}
			dynPat := m
			if pat, ok := extractFilterExpr(m); ok {
				dynPat = pat
			}
			exMembers := expandModuleMembers([]string{m}, nodeNames, includeFilterEmptySentinel)
			if !useWork(int64(len(exMembers))*matcherCount + int64(len(exMembers))) {
				return nil, "", true
			}
			var inter []string
			seenI := map[string]bool{}
			nodeSet := make(map[string]bool, len(nodeNames))
			for _, nn := range nodeNames {
				nodeSet[nn] = true
			}
			for _, n := range exMembers {
				// 候选只保留确实在已知节点里的名字，过滤掉 expandModuleMembers 空结果时合成的 DIRECT。
				if !nodeSet[n] {
					continue
				}
				hit := false
				for _, fm := range matchers {
					if fm.MatchString(n) {
						hit = true
						break
					}
				}
				if hit && !seenI[n] {
					seenI[n] = true
					inter = append(inter, n)
				}
			}
			if len(inter) == 0 {
				if fallbackExpr == "" {
					fallbackExpr = dynPat + " 与 " + strings.Join(filters, " / ")
				}
				continue
			}
			if !useWork(int64(len(inter))) {
				return nil, "", true
			}
			out = append(out, inter...)
			if !warnedFixed[dynPat] {
				warnedFixed[dynPat] = true
				c.warn("节点组与当前组筛选「%s」和「%s」的交集无法表示为动态成员，已展开为固定成员（只含当前已知节点，其他订阅的新节点不会自动加入），命中：%s", cleanWarnExpr(dynPat), cleanWarnExpr(strings.Join(filters, " / ")), strings.Join(inter, "、"))
			}
			continue
		}
		if !useWork(matcherCount) {
			return nil, "", true
		}
		hit := false
		for _, fm := range matchers {
			if fm.MatchString(m) {
				hit = true
				break
			}
		}
		if hit {
			out = append(out, m)
		}
	}
	return out, fallbackExpr, false
}

// isManagedINISection 判断该段是否由节点、节点组、规则或 DNS 编辑区生成。low 为小写段名。
func isManagedINISection(low, target string) bool {
	switch low {
	case "[proxy]", "[proxy group]", "[rule]", "[remote rule]", "[remote proxy]", "[remote filter]", "[proxy chain]", "[keystore]":
		return target != "quanx"
	case "[policy]", "[server_local]", "[filter_local]", "[filter_remote]", "[dns]":
		return target == "quanx"
	}
	return strings.HasPrefix(low, "[wireguard ")
}

func validINISectionHeader(t string) bool {
	if !isINISectionHeader(t) {
		return false
	}
	inner := strings.TrimSpace(t[1 : len(t)-1])
	return inner != "" && !strings.ContainsAny(inner, "[]")
}

// CleanImportedSettings 校验用户编辑过的其他设置，避免与其他编辑区生成的内容重复或注入配置段。
func CleanImportedSettings(target, text string) (string, error) {
	s := normalizeConfigText(text)
	if modPlaceholderRe.MatchString(s) {
		return "", errors.New("其他设置不能包含 {{...}} 占位符")
	}
	if s == "" {
		return "", nil
	}
	if target == "singbox" || target == "sing-box" {
		return cleanSingBoxImportedSettings(s)
	}
	if target != "mihomo" {
		if hasNonLineBreakControl(text) {
			return "", errors.New("其他设置包含控制字符或非法行分隔符")
		}
		inSection := false
		for i, ln := range strings.Split(s, "\n") {
			t := strings.TrimSpace(ln)
			if hasBadInlineChars(ln) {
				return "", fmt.Errorf("其他设置第 %d 行包含控制字符或非法行分隔符", i+1)
			}
			if strings.HasPrefix(t, "[") {
				if !validINISectionHeader(t) {
					return "", fmt.Errorf("其他设置第 %d 行以 [ 开头但不是完整的区段头", i+1)
				}
				inSection = true
				if isManagedINISection(strings.ToLower(t), target) {
					return "", fmt.Errorf("其他设置不能包含 %s，请在对应的编辑页调整", t)
				}
			} else if !inSection && !isBlankOrComment(t) {
				return "", errors.New("其他设置的内容必须写在 [段名] 下面")
			}
		}
		return s, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(s), &doc); err != nil {
		return "", yamlSafeError("其他设置的 YAML 格式有误", err)
	}
	if len(doc.Content) == 0 {
		return "", nil
	}
	if err := yamlPrecheck(&doc); err != nil {
		return "", yamlSafeError("其他设置的 YAML 超出安全限制", err)
	}
	budget := materializeBudgetAfterPrecheck
	root, ok := yamlMaterializeNode(doc.Content[0], map[*yaml.Node]bool{}, &budget)
	if !ok {
		return "", errors.New("其他设置的 YAML 结构超出安全限制")
	}
	if root.Kind != yaml.MappingNode {
		return "", errors.New("其他设置必须是“键: 值”形式的 YAML")
	}
	for _, k := range []string{"proxies", "proxy-groups", "proxy-providers", "rules", "dns"} {
		if yamlMapGet(root, k) != nil {
			return "", fmt.Errorf("其他设置不能包含 %s，请在对应的编辑页调整", k)
		}
	}
	yamlClearAnchors(root)
	return encodeYAMLBlock(root), nil
}

func importedSkeleton(target, settings string) string {
	if settings != "" {
		settings += "\n"
	}
	switch target {
	case "mihomo":
		return settings + "proxies:\n  {{PROXIES}}\n"
	case "quanx":
		return settings + "\n[policy]\n\n[server_local]\n{{PROXIES}}\n\n[filter_remote]\n\n[filter_local]\n"
	case "singbox":
		return importedSingBoxSkeleton(settings)
	}
	// DNS 编辑区的内容写入 [General]，该段必须存在。
	if !strings.Contains(strings.ToLower(settings), "[general]") {
		settings = "[General]\n\n" + settings
	}
	out := "{{MANAGED_CONFIG}}\n" + settings + "\n[Proxy]\n{{PROXIES}}\n\n[Proxy Group]\n\n[Rule]\n"
	if target == "loon" {
		out += "\n[Remote Rule]\n"
	}
	return out + "{{AUX_SECTIONS}}\n"
}

// CleanGroupExtra 校验并规范化节点组的附加参数文本：
// mihomo 为 YAML 映射文本，surge/surfboard/loon/quanx 为每行一个 参数=值，sing-box 为 JSON 对象。
func isMihomoGroupManagedKey(key string) bool {
	lk := strings.ToLower(key)
	return mihomoGroupManagedKeys[lk] || strings.HasPrefix(lk, "include-all")
}

func CleanGroupExtra(target, text string) (string, error) {
	if target != "singbox" && target != "sing-box" && hasNonLineBreakControl(text) {
		return "", errors.New("组附加参数包含控制字符或非法行分隔符")
	}
	s := strings.TrimSpace(text)
	if s == "" {
		return "", nil
	}
	switch target {
	case "singbox", "sing-box":
		return cleanSingBoxGroupExtra(s)
	}
	if len(s) > groupExtraMaxBytes {
		return "", errors.New("组附加参数超过 16 KiB 上限")
	}
	if modPlaceholderRe.MatchString(s) {
		return "", errors.New("组附加参数不能包含 {{...}} 占位符")
	}
	if target == "mihomo" || target == "clash" {
		return cleanMihomoGroupExtra(s)
	}
	return cleanINIGroupExtra(s)
}

func cleanMihomoGroupExtra(s string) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(s), &doc); err != nil {
		return "", yamlSafeError("组附加参数的 YAML 格式有误", err)
	}
	if err := yamlPrecheck(&doc); err != nil {
		return "", yamlSafeError("组附加参数的 YAML 超出安全限制", err)
	}
	budget := materializeBudgetAfterPrecheck
	root, ok := yamlMaterializeNode(doc.Content[0], map[*yaml.Node]bool{}, &budget)
	if !ok {
		return "", errors.New("组附加参数的 YAML 结构超出安全限制")
	}
	root = yamlDeref(root)
	if root == nil || root.Kind != yaml.MappingNode {
		return "", errors.New("组附加参数必须是 YAML 键值对（每行一个，如 icon: …）")
	}
	if len(root.Content) == 0 {
		return "", nil
	}
	seen := make(map[string]bool, len(root.Content)/2)
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(root.Content); i += 2 {
		keyNode := yamlDeref(root.Content[i])
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode {
			return "", errors.New("组附加参数的键必须是字符串")
		}
		key := keyNode.Value
		if strings.TrimSpace(key) == "" || hasBadInlineChars(key) {
			return "", errors.New("组附加参数包含非法键名")
		}
		lk := strings.ToLower(key)
		if isMihomoGroupManagedKey(lk) {
			return "", fmt.Errorf("组附加参数不能包含受管字段 %s", key)
		}
		if seen[lk] {
			return "", fmt.Errorf("组附加参数包含重复的键 %s", key)
		}
		seen[lk] = true
		v := yamlCloneNode(root.Content[i+1])
		yamlClearAnchors(v)
		yamlStripComments(v)
		kCopy := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
		out.Content = append(out.Content, kCopy, v)
	}
	return encodeYAMLBlock(out), nil
}

func validINIExtraKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func hasNonLineBreakControl(s string) bool {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if r < 32 || r == 127 || r == '\u0085' || r == '\u2028' || r == '\u2029' {
			return true
		}
	}
	return false
}

func cleanINIGroupExtra(s string) (string, error) {
	if hasNonLineBreakControl(s) {
		return "", errors.New("组附加参数包含控制字符或非法行分隔符")
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	out := make([]string, 0, len(lines))
	seen := make(map[string]bool, len(lines))
	for i, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" {
			continue
		}
		if hasBadInlineChars(t) {
			return "", fmt.Errorf("组附加参数第 %d 行包含控制字符或非法行分隔符", i+1)
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			return "", fmt.Errorf("组附加参数第 %d 行必须是 参数=值 格式", i+1)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !validINIExtraKey(k) {
			return "", fmt.Errorf("组附加参数第 %d 行的参数名无效", i+1)
		}
		lk := strings.ToLower(k)
		if iniGroupManagedKeys[lk] {
			return "", fmt.Errorf("组附加参数不能包含受管字段 %s", k)
		}
		if v == "" {
			return "", fmt.Errorf("组附加参数第 %d 行（%s）的值不能为空", i+1, k)
		}
		if seen[lk] {
			return "", fmt.Errorf("组附加参数包含重复的参数 %s", k)
		}
		seen[lk] = true
		out = append(out, lk+"="+v)
	}
	return strings.Join(out, "\n"), nil
}

// ResolveImportedTemplate 把导入配置的其他设置编译成一次性模板，不进入模板库。
func ResolveImportedTemplate(target, settings string) ResolvedTemplate {
	skeleton := importedSkeleton(target, settings)
	return ResolvedTemplate{target: target, name: "imported", entry: &templateEntry{raw: skeleton, compiled: compileForKind(target, skeleton)}}
}

func isDynamicMember(m string) bool {
	return strings.HasPrefix(m, "{{") && strings.HasSuffix(m, "}}")
}

// IsBackendFilterMember 判断是否为后端通过负向匹配逻辑等价处理的否定前瞻 FILTER 成员
// （表达式本身已在导入/解析时验证可等价匹配，Go regexp 不能直接编译）。
func IsBackendFilterMember(m string) bool {
	pat, ok := extractFilterExpr(m)
	if !ok {
		return false
	}
	if len(pat) == 0 || len(pat) > maxModuleFilterPatternBytes {
		return false
	}
	if _, err := regexp.Compile(pat); err == nil {
		return false
	}
	return compileModuleFilter(pat) != nil
}

// IsRegexMember 返回 FILTER / EXCLUDE 成员中的正则。
func IsRegexMember(m string) (string, bool) {
	for _, p := range []string{memberFilterPrefix, memberExcludePrefix} {
		if strings.HasPrefix(m, p) && strings.HasSuffix(m, "}}") {
			return m[len(p) : len(m)-2], true
		}
	}
	return "", false
}

func isBuiltinPolicy(p string) bool {
	switch up := strings.ToUpper(p); up {
	case "DIRECT", "REJECT", "PASS", "PASS-RULE", "COMPATIBLE", "GLOBAL", "PROXY", "CELLULAR", "CELLULAR-ONLY", "HYBRID", "NO-HYBRID":
		return true
	default:
		return strings.HasPrefix(up, "REJECT-") || strings.HasPrefix(up, "DEVICE:")
	}
}

// pruneModuleRefs 移除指向已消失节点的引用。上游改名后若原样输出，客户端会拒绝加载整份配置。
func pruneModuleRefs(mods TemplateModules, exportedNames []string, rep *report.Report, extraMaps ...map[string]bool) TemplateModules {
	if !mods.PruneRefs {
		return mods
	}
	known := make(map[string]bool, len(exportedNames)+len(mods.Groups))
	for _, n := range exportedNames {
		known[n] = true
	}
	for _, g := range mods.Groups {
		known[g.Name] = true
	}
	extra := make(map[string]bool)
	for _, m := range extraMaps {
		for k, v := range m {
			if v {
				extra[k] = true
			}
		}
	}
	ok := func(s string) bool { return known[s] || extra[s] || isDynamicMember(s) || isBuiltinPolicy(s) }
	degrade := func(reason string) {
		if rep != nil {
			rep.AddDegrade(reason)
		}
	}
	groups := make([]ModuleGroup, len(mods.Groups))
	for i, g := range mods.Groups {
		if isNetworkGroupTypeName(g.Type) {
			members := make([]string, 0, len(g.Members))
			for _, m := range g.Members {
				if m = strings.TrimSpace(m); m != "" && !hasBadInlineChars(m) {
					members = append(members, m)
				}
			}
			if len(members) == 0 {
				members = []string{networkGroupEmptyFallback(g.Type, mods.Target)}
				degrade("group_empty_direct")
			}
			g.Members = members
			groups[i] = g
			continue
		}
		members := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if ok(m) {
				members = append(members, m)
			} else {
				degrade("group_member_missing")
			}
		}
		if len(members) == 0 {
			members = []string{"DIRECT"}
			degrade("group_empty_direct")
		}
		g.Members = members
		groups[i] = g
	}
	fallback := "DIRECT"
	for _, r := range mods.Rules {
		if (r.Type == "MATCH" || r.Type == "FINAL") && ok(r.Policy) {
			fallback = r.Policy
		}
	}
	rules := make([]ModuleRule, len(mods.Rules))
	for i, r := range mods.Rules {
		if r.Type != "SUB-RULE" && !ok(r.Policy) {
			r.Policy = fallback
			degrade("rule_policy_missing")
		}
		rules[i] = r
	}
	mods.Groups, mods.Rules = groups, rules
	return mods
}

func networkGroupEmptyFallback(gtype, target string) string {
	if target == "quanx" {
		return "direct"
	}
	if gtype == "ssid" {
		return "default=DIRECT"
	}
	return "default = DIRECT"
}
