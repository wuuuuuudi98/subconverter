package emit

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"subconverter/internal/parser"
	"subconverter/internal/report"
)

const (
	singBoxRawRuleType        = "JSON"
	singBoxNoPolicy           = "-"
	singBoxRawRuleMaxBytes    = 16 << 10
	singBoxGroupExtraMaxBytes = 16 << 10
	singBoxImportMaxBytes     = 8 << 20
	singBoxImportMaxDepth     = 64
)

// SingBoxRawRuleType 是保留原始 JSON 的分流规则类型，Value 为规则 JSON，Policy 为出站名或 "-"。
const SingBoxRawRuleType = singBoxRawRuleType

var (
	singBoxGroupManagedKeys = map[string]bool{
		"type": true, "tag": true, "outbounds": true, "url": true, "interval": true, "tolerance": true,
	}
	singBoxGroupExtraKeys = map[string]bool{
		"default": true, "idle_timeout": true, "interrupt_exist_connections": true,
	}
	singBoxDurationRe        = regexp.MustCompile(`^\+?(((\d+(\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h|d))+|0)$`)
	singBoxNodeOutboundTypes = map[string]bool{
		"shadowsocks": true, "vmess": true, "vless": true, "trojan": true, "hysteria": true, "hysteria2": true,
		"tuic": true, "anytls": true, "shadowtls": true, "snell": true, "ssh": true, "socks": true, "http": true,
		"naive": true, "tor": true, "wireguard": true,
	}
)

func singBoxIntVal(v any) (int, bool) {
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(string(x), 10, 32)
		return int(n), err == nil
	case float64:
		if x != float64(int(x)) {
			return 0, false
		}
		return int(x), true
	default:
		return 0, false
	}
}

func singBoxStrings(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, true
	case []string:
		return append([]string(nil), x...), true
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func singBoxRefTag(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		s, _ := x["tag"].(string)
		return s
	default:
		return ""
	}
}

func singBoxJSONCompact(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func singBoxJSONIndent(v any) string {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

func isSingBoxFullConfigJSON(s string) bool {
	v, err := parser.ParseJSONCBounded(s, singBoxImportMaxBytes, singBoxImportMaxDepth, importYAMLBudget)
	if err != nil {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	routeObj, hasRoute := m["route"].(map[string]any)
	if !hasRoute || routeObj == nil {
		return false
	}
	var outLen, epLen int
	if rawOut, exists := m["outbounds"]; exists {
		arr, ok := rawOut.([]any)
		if !ok {
			return false
		}
		outLen = len(arr)
	}
	if rawEp, exists := m["endpoints"]; exists {
		arr, ok := rawEp.([]any)
		if !ok {
			return false
		}
		epLen = len(arr)
	}
	return outLen+epLen > 0
}

func cleanSingBoxImportedSettings(s string) (string, error) {
	v, err := parser.ParseJSONCBounded(s, 4<<20, singBoxImportMaxDepth, 500_000)
	if err != nil {
		return "", errors.New("其他设置的 JSON 格式有误或超出大小、嵌套限制")
	}
	root, ok := v.(map[string]any)
	if !ok || root == nil {
		return "", errors.New("其他设置必须是 JSON 对象")
	}
	if _, exists := root["dns"]; exists {
		return "", errors.New("其他设置不能包含 dns，请在 DNS 设置页调整")
	}
	if rawOut, exists := root["outbounds"]; exists {
		arr, ok := rawOut.([]any)
		if !ok {
			return "", errors.New("其他设置的 outbounds 必须是 JSON 数组")
		}
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				return "", errors.New("其他设置 outbounds 中的每项都必须是 JSON 对象")
			}
			typ, ok := m["type"].(string)
			if !ok || strings.TrimSpace(typ) == "" {
				return "", errors.New("其他设置 outbounds 中的每项都必须有非空字符串 type")
			}
			if typ == "selector" || typ == "urltest" || singBoxNodeOutboundTypes[typ] {
				return "", errors.New("其他设置的 outbounds 只能放 direct、block 等特殊出站，节点与节点组请在对应编辑页调整")
			}
			if tv, hasTag := m["tag"]; hasTag {
				if _, ok := tv.(string); !ok {
					return "", errors.New("其他设置 outbounds 的 tag 必须是字符串")
				}
			}
		}
	}
	if rawEP, exists := root["endpoints"]; exists {
		if _, ok := rawEP.([]any); !ok {
			return "", errors.New("其他设置的 endpoints 必须是 JSON 数组")
		}
	}
	if rawRoute, exists := root["route"]; exists {
		routeObj, ok := rawRoute.(map[string]any)
		if !ok {
			return "", errors.New("其他设置的 route 必须是 JSON 对象")
		}
		for _, k := range []string{"rules", "final"} {
			if _, exists := routeObj[k]; exists {
				return "", fmt.Errorf("其他设置的 route 不能包含 %s，请在分流规则页调整", k)
			}
		}
	}
	return singBoxJSONIndent(root), nil
}

func cleanSingBoxGroupExtra(text string) (string, error) {
	s := strings.TrimSpace(text)
	if s == "" {
		return "", nil
	}
	if modPlaceholderRe.MatchString(s) {
		return "", errors.New("组附加参数不能包含 {{...}} 占位符")
	}
	v, err := parser.ParseJSONCBounded(s, singBoxGroupExtraMaxBytes, 16, 2000)
	if err != nil {
		return "", errors.New("组附加参数必须是有效的 JSON 对象，且不超过 16 KiB")
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return "", errors.New("组附加参数必须是 JSON 对象")
	}
	for k := range m {
		if singBoxGroupManagedKeys[k] {
			return "", fmt.Errorf("组附加参数不能包含受管字段 %s", k)
		}
		if !singBoxGroupExtraKeys[k] {
			return "", errors.New("组附加参数仅支持 default、idle_timeout、interrupt_exist_connections")
		}
	}
	if val, ok := m["default"]; ok {
		if _, ok := val.(string); !ok {
			return "", errors.New("组附加参数的 default 必须是字符串")
		}
	}
	if val, ok := m["idle_timeout"]; ok {
		if s, ok := val.(string); !ok || !singBoxDurationRe.MatchString(s) {
			return "", errors.New("组附加参数的 idle_timeout 必须是有效的时长字符串（如 30m、300s）")
		}
	}
	if val, ok := m["interrupt_exist_connections"]; ok {
		if _, ok := val.(bool); !ok {
			return "", errors.New("组附加参数的 interrupt_exist_connections 必须是布尔值")
		}
	}
	return singBoxJSONCompact(m), nil
}

// CleanSingBoxRule 校验并压缩用户编辑过的 sing-box 原始 JSON 规则。
func CleanSingBoxRule(value string) (string, error) {
	s := strings.TrimSpace(value)
	if s == "" {
		return "", errors.New("JSON 规则不能为空")
	}
	if modPlaceholderRe.MatchString(s) {
		return "", errors.New("JSON 规则不能包含 {{...}} 占位符")
	}
	v, err := parser.ParseJSONCBounded(s, singBoxRawRuleMaxBytes, singBoxImportMaxDepth, 50_000)
	if err != nil {
		return "", errors.New("JSON 规则必须是有效的 JSON 对象，且不超过 16 KiB")
	}
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return "", errors.New("JSON 规则必须是 JSON 对象")
	}
	if av, exists := m["action"]; exists {
		if _, ok := av.(string); !ok {
			return "", errors.New("JSON 规则的 action 必须是字符串")
		}
	}
	out := singBoxJSONCompact(m)
	if len(out) > singBoxRawRuleMaxBytes {
		return "", errors.New("JSON 规则超过 16 KiB 上限，请精简后再保存")
	}
	return out, nil
}

func importedSingBoxSkeleton(settings string) string {
	root := map[string]any{}
	if strings.TrimSpace(settings) != "" {
		if v, err := parser.ParseJSONCBounded(settings, 4<<20, singBoxImportMaxDepth, 500_000); err == nil {
			if m, ok := v.(map[string]any); ok && m != nil {
				root = m
			}
		}
	}
	routeObj, _ := root["route"].(map[string]any)
	if routeObj == nil {
		routeObj = map[string]any{}
	} else {
		delete(routeObj, "rules")
		delete(routeObj, "final")
	}
	root["route"] = routeObj
	var obs []any
	if arr, ok := root["outbounds"].([]any); ok {
		obs = append(obs, arr...)
	}
	root["outbounds"] = append(obs, "{{OUTBOUNDS}}")
	if epRaw, exists := root["endpoints"]; exists {
		if arr, ok := epRaw.([]any); ok {
			root["endpoints"] = append(append([]any(nil), arr...), "{{ENDPOINTS}}")
		}
	} else {
		root["endpoints"] = []any{"{{ENDPOINTS}}"}
	}
	if out := singBoxJSONIndent(root); out != "" {
		return out
	}
	return `{"outbounds":["{{OUTBOUNDS}}"]}`
}

func singBoxIntervalSeconds(v any) int {
	if s, ok := v.(string); ok {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			return int(d / time.Second)
		}
		return 0
	}
	n, _ := singBoxIntVal(v)
	return n
}

func singBoxGroupExtraFromMap(m map[string]any) string {
	extra := map[string]any{}
	if v, ok := m["default"].(string); ok && v != "" {
		extra["default"] = v
	}
	if v, ok := m["idle_timeout"].(string); ok && v != "" {
		extra["idle_timeout"] = v
	}
	if v, ok := m["interrupt_exist_connections"].(bool); ok {
		extra["interrupt_exist_connections"] = v
	}
	if len(extra) == 0 {
		return ""
	}
	return singBoxJSONCompact(extra)
}

var singBoxSimpleRuleFields = map[string]string{
	"domain":         "DOMAIN",
	"domain_suffix":  "DOMAIN-SUFFIX",
	"domain_keyword": "DOMAIN-KEYWORD",
	"ip_cidr":        "IP-CIDR",
	"rule_set":       "RULE-SET",
}

func singBoxVisualRule(rm map[string]any) ([]ModuleRule, bool) {
	if tv, exists := rm["type"]; exists {
		s, ok := tv.(string)
		if !ok || (s != "" && s != "default") {
			return nil, false
		}
	}
	if _, exists := rm["invert"]; exists {
		return nil, false
	}
	action := "route"
	if av, exists := rm["action"]; exists {
		s, ok := av.(string)
		if !ok {
			return nil, false
		}
		if s != "" {
			action = s
		}
	}
	structural := map[string]bool{"type": true, "action": true}
	pol := "REJECT"
	switch action {
	case "route":
		structural["outbound"] = true
		out, ok := rm["outbound"].(string)
		if !ok || out == "" {
			return nil, false
		}
		pol = out
	case "reject":
	default:
		return nil, false
	}
	var matchKey string
	for k := range rm {
		if structural[k] {
			continue
		}
		if matchKey != "" {
			return nil, false
		}
		matchKey = k
	}
	rt := singBoxSimpleRuleFields[matchKey]
	if rt == "" {
		return nil, false
	}
	vals, ok := singBoxStrings(rm[matchKey])
	if !ok || len(vals) == 0 {
		return nil, false
	}
	out := make([]ModuleRule, 0, len(vals))
	for _, v := range vals {
		if v == "" || strings.ContainsAny(v, "\r\n") {
			return nil, false
		}
		out = append(out, ModuleRule{Type: rt, Value: v, Policy: pol})
	}
	return out, true
}

func singBoxRawModuleRule(rm map[string]any) ModuleRule {
	pol := singBoxRefTag(rm["outbound"])
	if pol == "" {
		pol = singBoxNoPolicy
	}
	return ModuleRule{Type: singBoxRawRuleType, Value: singBoxJSONCompact(rm), Policy: pol}
}

func singBoxHasLegacyRouteGeo(v any, budget *int) bool {
	stack := []any{v}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		*budget = *budget - 1
		if *budget < 0 {
			return false
		}
		switch x := cur.(type) {
		case map[string]any:
			for k, val := range x {
				if k == "geoip" || k == "geosite" || k == "source_geoip" {
					return true
				}
				stack = append(stack, val)
			}
		case []any:
			stack = append(stack, x...)
		}
	}
	return false
}

func singBoxLegacyWarnings(root map[string]any, out *ImportedConfig) {
	oldDNS := false
	if dnsObj, ok := root["dns"].(map[string]any); ok {
		if servers, ok := dnsObj["servers"].([]any); ok {
			for _, item := range servers {
				if m, ok := item.(map[string]any); ok {
					if _, exists := m["address"]; exists {
						oldDNS = true
					}
				}
			}
		}
	}
	if oldDNS {
		out.warn("检测到旧版 DNS address 写法（1.12 废弃、1.14 移除），未做自动迁移；新版 sing-box 核心可能拒绝启动，请改为带 type 的 DNS servers 格式")
	}

	dnsOut := false
	specialTypes, _ := root["outbounds"].([]any)
	for _, item := range specialTypes {
		if m, ok := item.(map[string]any); ok {
			if typ, _ := m["type"].(string); typ == "dns" {
				dnsOut = true
			}
		}
	}
	if dnsOut {
		out.warn("检测到 type=dns 的旧 DNS 出站（1.13 起移除），未做自动迁移；新版 sing-box 核心可能拒绝启动，建议改用 action=hijack-dns 规则")
	}

	inSniff := false
	if inbounds, ok := root["inbounds"].([]any); ok {
		for _, item := range inbounds {
			if m, ok := item.(map[string]any); ok {
				for _, k := range []string{"sniff", "sniff_override_destination", "sniff_timeout"} {
					if _, exists := m[k]; exists {
						inSniff = true
					}
				}
			}
		}
	}
	if inSniff {
		out.warn("检测到 inbound 的旧 sniff/sniff_timeout 字段（1.13 起移除），未做自动迁移；新版 sing-box 核心可能拒绝启动，请改用规则动作 sniff / resolve")
	}

	budget := 200_000
	legacyGeo := false
	if routeObj, ok := root["route"].(map[string]any); ok && singBoxHasLegacyRouteGeo(routeObj, &budget) {
		legacyGeo = true
	}
	if dnsObj, ok := root["dns"].(map[string]any); ok {
		if rules, exists := dnsObj["rules"]; exists && singBoxHasLegacyRouteGeo(rules, &budget) {
			legacyGeo = true
		}
	}
	if legacyGeo {
		out.warn("检测到旧版 geoip/geosite 字段（1.12 起已移除），未做自动迁移；新版 sing-box 核心会拒绝启动，请改用 route.rule_set 规则集")
	}
}

func importSingBox(s string, nodeNames []string, out *ImportedConfig) error {
	v, err := parser.ParseJSONCBounded(s, singBoxImportMaxBytes, singBoxImportMaxDepth, importYAMLBudget)
	if err != nil {
		return errors.New("sing-box 配置 JSON 解析失败或超出大小、嵌套与数量限制")
	}
	root, ok := v.(map[string]any)
	if !ok {
		return ErrNotFullConfig
	}
	outbounds, outOK := root["outbounds"].([]any)
	if _, hasOutKey := root["outbounds"]; hasOutKey && !outOK {
		return ErrNotFullConfig
	}
	routeObj, ok := root["route"].(map[string]any)
	if !ok {
		return ErrNotFullConfig
	}
	epsList, epOK := root["endpoints"].([]any)
	if _, hasEpKey := root["endpoints"]; hasEpKey && !epOK {
		return ErrNotFullConfig
	}
	if len(outbounds) == 0 && len(epsList) == 0 {
		return ErrNotFullConfig
	}

	singBoxLegacyWarnings(root, out)

	if dnsVal, exists := root["dns"]; exists && dnsVal != nil {
		dnsObj, ok := dnsVal.(map[string]any)
		if !ok {
			return errors.New("sing-box 配置的 dns 必须是 JSON 对象")
		}
		out.Modules.DNS = singBoxJSONIndent(dnsObj)
	}

	aliases := map[string]string{}
	seenGroup := map[string]bool{}
	var specialOuts []any
	badGroups, badOutItems := 0, 0
	var ignoredNetGroups []string

	for _, item := range outbounds {
		m, ok := item.(map[string]any)
		if !ok {
			badOutItems++
			continue
		}
		typ, _ := m["type"].(string)
		if typ == "selector" || typ == "urltest" {
			tag, _ := m["tag"].(string)
			if tag == "" || seenGroup[tag] {
				badGroups++
				continue
			}
			seenGroup[tag] = true
			g := ModuleGroup{Name: tag, Type: "select", Members: []string{}}
			if typ == "urltest" {
				g.Type = "url-test"
			}
			if u, ok := m["url"].(string); ok {
				g.URL = u
			}
			iv := singBoxIntervalSeconds(m["interval"])
			if iv > 0 {
				g.Interval = min(iv, 86400)
			}
			if tol, ok := singBoxIntVal(m["tolerance"]); ok && tol > 0 {
				g.Tolerance = min(tol, 60000)
			}
			if members, ok := m["outbounds"].([]any); ok {
				for _, mb := range members {
					if s := singBoxRefTag(mb); s != "" {
						g.Members = append(g.Members, s)
					}
				}
			}
			g.Extra = singBoxGroupExtraFromMap(m)
			out.Modules.Groups = append(out.Modules.Groups, g)
			// sing-box 官方资料中 selector 没有 url/interval/tolerance 字段（导入虽保留在字段里供切换类型使用，但输出 selector 时不写）。
			if g.Type == "select" {
				_, hasURL := m["url"]
				_, hasInterval := m["interval"]
				_, hasTol := m["tolerance"]
				if hasURL || hasInterval || hasTol {
					ignoredNetGroups = append(ignoredNetGroups, tag)
				}
			}
			continue
		}
		if singBoxNodeOutboundTypes[typ] {
			continue
		}
		specialOuts = append(specialOuts, m)
		if tag, ok := m["tag"].(string); ok && tag != "" {
			aliases[tag] = tag
		}
	}
	if eps, ok := root["endpoints"].([]any); ok {
		for _, item := range eps {
			if m, ok := item.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					aliases[tag] = tag
				}
			}
		}
	}
	if badGroups > 0 {
		out.warn("有 %d 个节点组缺少 tag 或 tag 重复，已跳过", badGroups)
	}
	if badOutItems > 0 {
		out.warn("outbounds 中有 %d 项不是 JSON 对象，已跳过", badOutItems)
	}
	if len(ignoredNetGroups) > 0 {
		out.warn("以下手动选择（selector）节点组（%s）原配置写了 url/interval/tolerance 参数，但 sing-box 的 selector 不使用这些参数（属于 urltest 字段），生成配置时不会输出", strings.Join(ignoredNetGroups, "、"))
	}

	// 存在与内置策略名 REJECT 冲突的出站/组 tag 时，reject 规则改存原始 JSON 以免被解释成 route。
	hasRejectTag := false
	for _, key := range []string{"outbounds", "endpoints"} {
		if arr, ok := root[key].([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					if tag, ok := m["tag"].(string); ok && strings.EqualFold(tag, "REJECT") {
						hasRejectTag = true
					}
				}
			}
		}
	}

	rulesCount := 0
	if arr, ok := routeObj["rules"].([]any); ok {
		for _, item := range arr {
			rm, ok := item.(map[string]any)
			if !ok {
				rulesCount++
				continue
			}
			vis, ok := singBoxVisualRule(rm)
			if ok && len(vis) > 0 && strings.EqualFold(vis[0].Policy, "REJECT") {
				// 出站引用 REJECT（或大小写近似）时也不能在输出端被误判为 action=reject。
				av, _ := rm["action"].(string)
				if av != "reject" || hasRejectTag {
					ok = false
				}
			}
			if ok {
				out.Modules.Rules = append(out.Modules.Rules, vis...)
			} else {
				rawRule := singBoxRawModuleRule(rm)
				if len(rawRule.Value) > singBoxRawRuleMaxBytes {
					out.warn("有 1 条原始 JSON 规则超过 16 KiB，保存前可能需要精简")
				}
				out.Modules.Rules = append(out.Modules.Rules, rawRule)
			}
		}
	}
	if rulesCount > 0 {
		out.warn("route.rules 中有 %d 项不是 JSON 对象，已跳过", rulesCount)
	}

	finalPol, _ := routeObj["final"].(string)
	if finalPol == "" {
		for _, item := range outbounds {
			if m, ok := item.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					finalPol = tag
					break
				}
			}
		}
	}
	if finalPol == "" && len(outbounds) == 0 {
		for _, item := range epsList {
			if m, ok := item.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					finalPol = tag
					break
				}
			}
		}
	}

	// 仅当兜底（route.final 或省略时取到的首个出站）解析为 tag 为 REJECT 的真实节点出站/端点时，用不重名的手动选择组承接该节点/端点，
	// 让兜底通过该组指向原节点；其他路由规则与组成员里对节点 tag 的引用保持指向节点 tag 本身。规则模型里大写 REJECT 仍固定表示拒绝动作。
	bridgeTag := ""
	if !seenGroup["REJECT"] && finalPol == "REJECT" {
		rejectIsTarget := false
		for _, item := range outbounds {
			if m, ok := item.(map[string]any); ok {
				typ, _ := m["type"].(string)
				tag, _ := m["tag"].(string)
				// direct 与普通节点都是非拒绝的真实出站；block 除外（block 语义即拒绝）。
				if tag == "REJECT" && (typ == "direct" || singBoxNodeOutboundTypes[typ]) {
					rejectIsTarget = true
					break
				}
			}
		}
		if !rejectIsTarget {
			if eps, ok := root["endpoints"].([]any); ok {
				for _, item := range eps {
					if m, ok := item.(map[string]any); ok {
						if tag, _ := m["tag"].(string); tag == "REJECT" {
							rejectIsTarget = true
							break
						}
					}
				}
			}
		}
		if rejectIsTarget {
			used := make(map[string]bool, len(outbounds))
			for name := range seenGroup {
				used[name] = true
			}
			for _, item := range outbounds {
				if m, ok := item.(map[string]any); ok {
					if t, _ := m["tag"].(string); t != "" {
						used[t] = true
					}
				}
			}
			if epsArr, ok := root["endpoints"].([]any); ok {
				for _, item := range epsArr {
					if m, ok := item.(map[string]any); ok {
						if t, _ := m["tag"].(string); t != "" {
							used[t] = true
						}
					}
				}
			}
			bridgeTag = "REJECT-node"
			for n := 2; used[bridgeTag]; n++ {
				bridgeTag = fmt.Sprintf("REJECT-node-%d", n)
			}
			used[bridgeTag] = true
			out.Modules.Groups = append(out.Modules.Groups, ModuleGroup{
				Name:       bridgeTag,
				Type:       "select",
				Members:    []string{"REJECT"},
				noCollapse: true,
			})
			if finalPol == "REJECT" {
				finalPol = bridgeTag
				out.warn("原配置的兜底出站（route.final 或首个出站）指向了一个 tag 为 REJECT 的真实节点/端点，为避免被当作拒绝动作，已新增手动选择组「%s」（只含该节点）并让兜底指向该组", bridgeTag)
			}
		}
	}
	if finalPol != "" {
		out.Modules.Rules = append(out.Modules.Rules, ModuleRule{Type: "MATCH", Policy: finalPol})
	}
	if len(out.Modules.Groups) == 0 && len(out.Modules.Rules) == 0 {
		return ErrNotFullConfig
	}

	out.finishGroups(nodeNames, aliases, nil, nil)

	settingsMap := map[string]any{}
	for k, val := range root {
		if k == "outbounds" || k == "dns" || k == "route" {
			continue
		}
		settingsMap[k] = val
	}
	if len(specialOuts) > 0 {
		settingsMap["outbounds"] = specialOuts
	}
	routeRest := map[string]any{}
	for k, val := range routeObj {
		if k != "rules" && k != "final" {
			routeRest[k] = val
		}
	}
	if len(routeRest) > 0 {
		settingsMap["route"] = routeRest
	}
	for k := range settingsMap {
		out.Kept = append(out.Kept, k)
	}
	sort.Strings(out.Kept)
	if len(settingsMap) > 0 {
		out.Settings = singBoxJSONIndent(settingsMap)
	}
	return nil
}

func singBoxPolicyTarget(pol string, valid map[string]bool, directTag string) (string, bool) {
	pol = strings.TrimSpace(pol)
	if pol != "" && valid[pol] {
		return pol, true
	}
	if strings.EqualFold(pol, "DIRECT") {
		return directTag, false
	}
	return "", false
}

func singBoxReachable(adj map[string][]string, from, to string) bool {
	if from == to {
		return true
	}
	seen := map[string]bool{from: true}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nx := range adj[cur] {
			if nx == to {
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

func filterSingBoxRuleSetRef(v any, known map[string]bool) (any, int) {
	switch x := v.(type) {
	case string:
		if x != "" && known[x] {
			return x, 1
		}
		return nil, 0
	case []any:
		kept := make([]any, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok && s != "" && known[s] {
				kept = append(kept, s)
			}
		}
		return kept, len(kept)
	default:
		return v, 1
	}
}

func cleanSingBoxDetourMap(m map[string]any, key string, valid map[string]bool, rep *report.Report) {
	if m == nil {
		return
	}
	if d, ok := m[key].(string); ok && !valid[d] {
		delete(m, key)
		if rep != nil {
			rep.AddDegrade("detour_missing")
		}
	}
}

func applyImportedSingBoxModules(rendered string, doc map[string]any, mods TemplateModules, exportedNames []string, rep *report.Report) string {
	degrade := func(reason string) {
		if rep != nil {
			rep.AddDegrade(reason)
		}
	}

	if dnsText := strings.TrimSpace(mods.DNS); dnsText != "" {
		if dnsObj, ok := singBoxModuleDNSValue(dnsText); ok {
			doc["dns"] = dnsObj
		} else {
			degrade("dns_invalid")
		}
	}

	groupNames := make(map[string]bool, len(mods.Groups))
	for _, g := range mods.Groups {
		if name := strings.TrimSpace(g.Name); name != "" {
			groupNames[name] = true
		}
	}

	usedTags := map[string]bool{}
	for name := range groupNames {
		usedTags[name] = true
	}
	var nonGroups []map[string]any
	if obs, ok := doc["outbounds"].([]any); ok {
		for _, item := range obs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if typ, _ := m["type"].(string); typ == "selector" || typ == "urltest" {
				continue
			}
			if tag, ok := m["tag"].(string); ok && tag != "" {
				if usedTags[tag] {
					degrade("duplicate_tag_omitted")
					continue
				}
				usedTags[tag] = true
			}
			nonGroups = append(nonGroups, m)
		}
	}

	var nonGroupItems []any
	directTag := ""
	for _, m := range nonGroups {
		nonGroupItems = append(nonGroupItems, m)
		if directTag == "" {
			if typ, _ := m["type"].(string); typ == "direct" {
				directTag, _ = m["tag"].(string)
			}
		}
	}

	var epItems []any
	epSeen := map[string]bool{}
	if eps, ok := doc["endpoints"].([]any); ok {
		for _, item := range eps {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if tag, ok := m["tag"].(string); ok && tag != "" {
				if usedTags[tag] || epSeen[tag] {
					degrade("duplicate_tag_omitted")
					continue
				}
				epSeen[tag] = true
				usedTags[tag] = true
			}
			epItems = append(epItems, m)
		}
	}

	if directTag == "" {
		// usedTags 已包含组、非组出站（节点）与 endpoint 的 tag，递增后缀保证有限步内分配唯一名。
		candidate := "direct"
		if usedTags[candidate] {
			for n := 1; ; n++ {
				candidate = fmt.Sprintf("direct-fallback-%d", n)
				if !usedTags[candidate] {
					break
				}
			}
		}
		d := map[string]any{"type": "direct", "tag": candidate}
		nonGroupItems = append(nonGroupItems, d)
		nonGroups = append(nonGroups, d)
		usedTags[candidate] = true
		directTag = candidate
	}

	validTags := map[string]bool{}
	for name := range groupNames {
		validTags[name] = true
	}
	for _, m := range nonGroups {
		if tag, ok := m["tag"].(string); ok && tag != "" {
			validTags[tag] = true
		}
	}
	for _, item := range epItems {
		if m, ok := item.(map[string]any); ok {
			if tag, ok := m["tag"].(string); ok && tag != "" {
				validTags[tag] = true
			}
		}
	}

	groupMembers := make(map[string][]string, len(mods.Groups))
	groupOrder := make([]string, 0, len(mods.Groups))
	groupType := make(map[string]string, len(mods.Groups))
	groupModel := make(map[string]ModuleGroup, len(mods.Groups))
	adj := map[string][]string{}
	for _, g := range mods.Groups {
		name := strings.TrimSpace(g.Name)
		if name == "" || groupType[name] != "" {
			continue
		}
		typ := "selector"
		if g.Type == "url-test" || g.Type == "fallback" || g.Type == "load-balance" {
			typ = "urltest"
		}
		groupType[name] = typ
		groupModel[name] = g
		groupOrder = append(groupOrder, name)
		members := expandModuleMembers(g.Members, exportedNames, directTag)
		next := make([]string, 0, len(members))
		seenM := map[string]bool{}
		for _, mb := range members {
			mb = strings.TrimSpace(mb)
			if strings.EqualFold(mb, "DIRECT") && !validTags[mb] {
				mb = directTag
			}
			if mb == "" || !validTags[mb] || strings.HasPrefix(mb, "{{") {
				degrade("group_member_missing")
				continue
			}
			if !seenM[mb] {
				seenM[mb] = true
				next = append(next, mb)
			}
		}
		groupMembers[name] = next
	}

	// 去掉组之间的自引用与循环引用，避免 sing-box 因循环依赖拒绝启动。
	refreshAdj := func() {
		for k := range adj {
			delete(adj, k)
		}
		for name, members := range groupMembers {
			for _, mb := range members {
				if groupType[mb] != "" {
					adj[name] = append(adj[name], mb)
				}
			}
		}
	}
	refreshAdj()
	for _, name := range groupOrder {
		members := groupMembers[name]
		kept := make([]string, 0, len(members))
		for _, mb := range members {
			if groupType[mb] != "" && (mb == name || singBoxReachable(adj, mb, name)) {
				degrade("group_cycle_removed")
				continue
			}
			kept = append(kept, mb)
		}
		groupMembers[name] = kept
		refreshAdj()
	}

	groupOutbounds := make([]any, 0, len(groupOrder))
	for _, name := range groupOrder {
		g := groupModel[name]
		members := groupMembers[name]
		if len(members) == 0 {
			members = []string{directTag}
			degrade("group_empty_direct")
		}
		gm := map[string]any{"type": groupType[name], "tag": name, "outbounds": members}
		if groupType[name] == "urltest" {
			// 导入的 urltest 未填写的 url/interval 保持省略，由 sing-box 使用自身默认值；用户填写才输出。
			if strings.TrimSpace(g.URL) != "" {
				gm["url"] = g.URL
			}
			if g.Interval > 0 {
				gm["interval"] = fmt.Sprintf("%ds", g.Interval)
			}
			if g.Tolerance > 0 {
				gm["tolerance"] = g.Tolerance
			}
		} else {
			gm["default"] = members[0]
		}

		if cleanExtra, err := cleanSingBoxGroupExtra(g.Extra); err == nil && cleanExtra != "" {
			if v, err := parser.ParseJSONCBounded(cleanExtra, singBoxGroupExtraMaxBytes, 16, 2000); err == nil {
				if extra, ok := v.(map[string]any); ok {
					if groupType[name] == "selector" {
						if d, ok := extra["default"].(string); ok && d != "" {
							gm["default"] = d
						}
					} else if idle, ok := extra["idle_timeout"].(string); ok && idle != "" {
						gm["idle_timeout"] = idle
					}
					if intr, ok := extra["interrupt_exist_connections"].(bool); ok {
						gm["interrupt_exist_connections"] = intr
					}
				}
			}
		} else if err != nil {
			degrade("group_extra_invalid")
		}

		if d, ok := gm["default"].(string); ok {
			found := false
			for _, mb := range members {
				if mb == d {
					found = true
					break
				}
			}
			if !found {
				gm["default"] = members[0]
			}
		}
		groupOutbounds = append(groupOutbounds, gm)
	}
	doc["outbounds"] = append(groupOutbounds, nonGroupItems...)
	if len(epItems) > 0 {
		doc["endpoints"] = epItems
	} else {
		delete(doc, "endpoints")
	}

	routeObj, _ := doc["route"].(map[string]any)
	if routeObj == nil {
		routeObj = map[string]any{}
		doc["route"] = routeObj
	}

	knownRuleSets := map[string]bool{}
	if sets, ok := routeObj["rule_set"].([]any); ok {
		for _, item := range sets {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			switch tagVal := m["tag"].(type) {
			case string:
				if tagVal != "" {
					knownRuleSets[tagVal] = true
				}
			case []any:
				for _, tv := range tagVal {
					if s, ok := tv.(string); ok && s != "" {
						knownRuleSets[s] = true
					}
				}
			}
			cleanSingBoxDetourMap(m, "download_detour", validTags, rep)
		}
	}

	dnsServerTags := map[string]bool{}
	if dnsObj, ok := doc["dns"].(map[string]any); ok {
		if servers, ok := dnsObj["servers"].([]any); ok {
			for _, item := range servers {
				if m, ok := item.(map[string]any); ok {
					if tag, ok := m["tag"].(string); ok && tag != "" {
						dnsServerTags[tag] = true
					}
					cleanSingBoxDetourMap(m, "detour", validTags, rep)
				}
			}
		}
	}
	cleanSingBoxDetourMap(asStringMap(doc["ntp"]), "detour", validTags, rep)
	if expObj, ok := doc["experimental"].(map[string]any); ok {
		cleanSingBoxDetourMap(asStringMap(expObj["clash_api"]), "external_ui_download_detour", validTags, rep)
	}
	if hcs, ok := doc["http_clients"].([]any); ok {
		for _, item := range hcs {
			if m, ok := item.(map[string]any); ok {
				cleanSingBoxDetourMap(m, "detour", validTags, rep)
			}
		}
	}
	if ddr, exists := routeObj["default_domain_resolver"]; exists {
		bad := false
		switch x := ddr.(type) {
		case string:
			bad = x == "" || !dnsServerTags[x]
		case map[string]any:
			srv, _ := x["server"].(string)
			bad = srv == "" || !dnsServerTags[srv]
		}
		if bad {
			delete(routeObj, "default_domain_resolver")
			degrade("domain_resolver_missing")
		}
	}

	rules := make([]any, 0, len(mods.Rules))
	for _, r := range mods.Rules {
		r = normalizeModuleRule(r)
		rt := r.Type
		pol := strings.TrimSpace(r.Policy)

		if rt == singBoxRawRuleType {
			v, err := parser.ParseJSONCBounded(r.Value, 256<<10, singBoxImportMaxDepth, 100_000)
			if err != nil {
				degrade("rule_json_invalid")
				continue
			}
			m, ok := v.(map[string]any)
			if !ok || m == nil {
				degrade("rule_json_invalid")
				continue
			}
			action := "route"
			if av, exists := m["action"]; exists {
				s, ok := av.(string)
				if !ok {
					degrade("rule_json_invalid")
					continue
				}
				if s != "" {
					action = s
				}
			}
			_, hadOutbound := m["outbound"]
			if pol == singBoxNoPolicy {
				delete(m, "outbound")
			} else if action == "route" || action == "bypass" || (hadOutbound && action != "reject") {
				target, okTarget := singBoxPolicyTarget(pol, validTags, directTag)
				if !okTarget || target == "" {
					target = directTag
					degrade("rule_policy_missing")
				}
				if existing, ok := m["outbound"].(map[string]any); ok {
					existing["tag"] = target
					m["outbound"] = existing
				} else {
					m["outbound"] = target
				}
			}
			if action == "bypass" && m["outbound"] == nil {
				// bypass 的 outbound 在 sing-box 中可选（Linux auto_redirect 场景），缺省不丢弃。
				delete(m, "outbound")
			} else if action == "route" && m["outbound"] == nil {
				degrade("rule_policy_missing")
				continue
			}
			if rs, hasRS := m["rule_set"]; hasRS {
				nextRS, kept := filterSingBoxRuleSetRef(rs, knownRuleSets)
				if kept == 0 {
					degrade("rule_set_missing")
					continue
				}
				m["rule_set"] = nextRS
			}
			rules = append(rules, m)
			continue
		}

		if rt == "MATCH" || rt == "FINAL" {
			if pol == "REJECT" && groupType["REJECT"] == "" {
				// 无同名策略组时不能把兜底写成可能命中订阅节点的出站 tag，用终结 reject 规则等价表达。
				rules = append(rules, map[string]any{"action": "reject"})
				continue
			}
			target, okTarget := singBoxPolicyTarget(pol, validTags, directTag)
			if !okTarget || target == "" {
				target = directTag
				degrade("rule_policy_missing")
			}
			routeObj["final"] = target
			continue
		}

		entry := map[string]any{}
		if pol == "REJECT" {
			// 可视规则里精确的 REJECT 始终是拒绝动作（route 到同名 tag 的导入规则已存为 JSON）。
			entry["action"] = "reject"
		} else {
			target, okTarget := singBoxPolicyTarget(pol, validTags, directTag)
			if !okTarget || target == "" {
				target = directTag
				degrade("rule_policy_missing")
			}
			entry["action"] = "route"
			entry["outbound"] = target
		}

		val := strings.TrimSpace(r.Value)
		switch rt {
		case "RULE-SET":
			if isHTTPRuleURL(r.Value) {
				tag, ok := addSingBoxRuleSet(routeObj, r)
				if !ok {
					degrade("rule_set_unsupported")
					continue
				}
				knownRuleSets[tag] = true
				r.Value = tag
			} else if val == "" || !knownRuleSets[val] {
				degrade("rule_set_missing")
				continue
			}
			entry["rule_set"] = r.Value
		case "DOMAIN":
			if val == "" {
				continue
			}
			entry["domain"] = []string{r.Value}
		case "DOMAIN-SUFFIX":
			if val == "" {
				continue
			}
			entry["domain_suffix"] = []string{r.Value}
		case "DOMAIN-KEYWORD":
			if val == "" {
				continue
			}
			entry["domain_keyword"] = []string{r.Value}
		case "IP-CIDR", "IP-CIDR6":
			if val == "" {
				continue
			}
			entry["ip_cidr"] = []string{r.Value}
		case "GEOIP":
			if val == "" {
				continue
			}
			entry["geoip"] = []string{strings.ToLower(r.Value)}
		default:
			degrade("rule_type_unsupported")
			continue
		}
		rules = append(rules, entry)
	}

	if fin, ok := routeObj["final"].(string); !ok || !validTags[fin] {
		routeObj["final"] = directTag
	}
	routeObj["rules"] = rules
	cleanSingBoxChains(doc, rep)

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return rendered
	}
	return string(b) + "\n"
}

func asStringMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
