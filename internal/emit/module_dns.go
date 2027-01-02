package emit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"subconverter/internal/parser"
)

// singBoxModuleDNSValue 是 sing-box DNS 校验与两条渲染路径共用的解析函数与限制，
// 接受 JSONC 注释，与渲染端一致地接受顶层 {"dns": {...}} 内嵌写法。
func singBoxModuleDNSValue(dnsText string) (map[string]any, bool) {
	v, err := parser.ParseJSONCBounded(dnsText, 4<<20, singBoxImportMaxDepth, 200_000)
	if err != nil {
		return nil, false
	}
	dnsObj, ok := v.(map[string]any)
	if !ok || dnsObj == nil {
		return nil, false
	}
	if innerRaw, exists := dnsObj["dns"]; exists {
		inner, ok := innerRaw.(map[string]any)
		if !ok || inner == nil {
			return nil, false
		}
		dnsObj = inner
	}
	return dnsObj, true
}

func ensureLineNumber(err error) error {
	if err == nil || strings.Contains(err.Error(), "（第 ") {
		return err
	}
	return errors.New(strings.TrimSuffix(err.Error(), "。") + "（第 1 行）")
}

// CheckModuleDNS 校验 DNS 编辑区文本：空串合法；mihomo 须为可解析且结构安全的 YAML 映射，
// singbox 须为 JSON 对象（同渲染端支持 JSONC 注释），INI 客户端沿用逐行规则。错误为固定中文说明加行号，不回显内容。
func CheckModuleDNS(target, dns string) error {
	if strings.TrimSpace(dns) == "" {
		return nil
	}
	switch target {
	case "mihomo", "clash", "clashr", "clash-verge", "flclash", "clash-party", "stash":
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(dns), &doc); err != nil {
			return ensureLineNumber(yamlSafeError("DNS 的 YAML 格式有误", err))
		}
		if err := yamlPrecheck(&doc); err != nil {
			return ensureLineNumber(yamlSafeError("DNS 的 YAML 超出安全限制", err))
		}
		if len(doc.Content) == 0 {
			return errors.New("DNS 的 YAML 必须是映射（第 1 行）")
		}
		root := yamlDeref(doc.Content[0])
		if root == nil || root.Kind != yaml.MappingNode {
			line := 1
			if root != nil && root.Line > 0 {
				line = root.Line
			}
			return fmt.Errorf("DNS 的 YAML 必须是映射（键: 值 形式）（第 %d 行）", line)
		}
		budget := materializeBudgetAfterPrecheck
		mat, ok := yamlMaterializeNode(root, map[*yaml.Node]bool{}, &budget)
		if !ok {
			return errors.New("DNS 的 YAML 展开后超出安全限制（第 1 行）")
		}
		if m := yamlDeref(mat); m == nil || m.Kind != yaml.MappingNode {
			return errors.New("DNS 的 YAML 必须是映射（键: 值 形式）（第 1 行）")
		}
		return nil
	case "singbox", "sing-box":
		if _, ok := singBoxModuleDNSValue(dns); ok {
			return nil
		}
		// 接受与否只由与渲染共用的 singBoxModuleDNSValue 决定；标准库仅用于尽可能推断错误行号。
		line := 1
		var anyVal any
		if err := json.Unmarshal([]byte(dns), &anyVal); err != nil {
			var se *json.SyntaxError
			if errors.As(err, &se) && se.Offset > 0 {
				n := int(se.Offset) - 1
				if n > len(dns) {
					n = len(dns)
				}
				line += strings.Count(dns[:n], "\n")
			}
		}
		return fmt.Errorf("DNS 的 JSON 必须是有效 JSON 对象（第 %d 行）", line)
	default:
		norm := strings.ReplaceAll(dns, "\r\n", "\n")
		for i, ln := range strings.Split(norm, "\n") {
			if ln == "" {
				continue
			}
			if hasBadInlineChars(ln) {
				return fmt.Errorf("DNS 第 %d 行包含控制字符或非法行分隔符", i+1)
			}
			if strings.HasPrefix(strings.TrimSpace(ln), "[") {
				return fmt.Errorf("DNS 第 %d 行不能以 [ 开头注入区段", i+1)
			}
		}
		return nil
	}
}
