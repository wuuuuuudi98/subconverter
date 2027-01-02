package emit

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"gopkg.in/yaml.v3"
)

const (
	maxYAMLPrecheckDepth = 64
	maxYAMLUniqueNodes   = 500_000
	// 预检限制展开节点数不超过 importYAMLBudget；物化预算取 2 倍以覆盖别名节点自身的计数开销。
	materializeBudgetAfterPrecheck = 2 * importYAMLBudget
)

var (
	errYAMLUnsafe = errors.New("YAML 嵌套过深、包含循环引用或别名展开规模过大")
	yamlLineNumRe = regexp.MustCompile(`\bline (\d+)\b`)
)

func yamlUnsafeAt(line int) error {
	if line > 0 {
		return fmt.Errorf("%w（第 %d 行）", errYAMLUnsafe, line)
	}
	return errYAMLUnsafe
}

// yamlPrecheck 在线性时间内检查 YAML 节点图：拒绝别名/合并循环、超深嵌套与超大规模展开。
// 深度按别名与合并完全展开后的高度计算并随 memo 一起缓存，命中 memo 也会核对当前展开位置深度，
// 保证预检通过的文本经清洗/物化再次校验仍能通过。
func yamlPrecheck(doc *yaml.Node) error {
	if doc == nil {
		return nil
	}
	memoSize := make(map[*yaml.Node]int64, 1024)
	memoHeight := make(map[*yaml.Node]int, 1024)
	state := make(map[*yaml.Node]uint8, 1024)
	limit := int64(importYAMLBudget)
	visited := 0

	var visit func(n *yaml.Node, posDepth int) (int64, int, error)
	visit = func(n *yaml.Node, posDepth int) (int64, int, error) {
		if n == nil {
			return 0, 0, nil
		}
		if n.Kind == yaml.AliasNode {
			// 物化时别名节点会被目标节点原位替换，不额外增加高度。
			if n.Alias == nil {
				return 0, 0, yamlUnsafeAt(n.Line)
			}
			return visit(n.Alias, posDepth)
		}
		if posDepth > maxYAMLPrecheckDepth {
			return 0, 0, yamlUnsafeAt(n.Line)
		}
		switch state[n] {
		case 1:
			return 0, 0, yamlUnsafeAt(n.Line)
		case 2:
			sz, h := memoSize[n], memoHeight[n]
			if posDepth+h-1 > maxYAMLPrecheckDepth {
				return 0, 0, yamlUnsafeAt(n.Line)
			}
			return sz, h, nil
		}
		visited++
		if visited > maxYAMLUniqueNodes {
			return 0, 0, yamlUnsafeAt(n.Line)
		}
		state[n] = 1
		total := int64(1)
		maxChildH := 0
		for _, ch := range n.Content {
			sz, chH, err := visit(ch, posDepth+1)
			if err != nil {
				return 0, 0, err
			}
			if chH > maxChildH {
				maxChildH = chH
			}
			total += sz
			if total > limit {
				total = limit + 1
			}
		}
		h := 1 + maxChildH
		if posDepth+h-1 > maxYAMLPrecheckDepth {
			return 0, 0, yamlUnsafeAt(n.Line)
		}
		state[n] = 2
		memoSize[n] = total
		memoHeight[n] = h
		if total > limit {
			return 0, 0, yamlUnsafeAt(n.Line)
		}
		return total, h, nil
	}

	var err error
	if doc.Kind == yaml.DocumentNode {
		for _, root := range doc.Content {
			if _, _, e := visit(root, 1); e != nil {
				err = e
				break
			}
		}
	} else {
		_, _, err = visit(doc, 1)
	}
	return err
}

// yamlSafeError 只返回固定中文说明与行号，绝不回显 YAML 库错误里的键名或文件内容。
func yamlSafeError(prefix string, err error) error {
	if err == nil {
		return errors.New(prefix)
	}
	if errors.Is(err, errYAMLUnsafe) {
		return fmt.Errorf("%s：%w", prefix, err)
	}
	line := ""
	if te, ok := err.(*yaml.TypeError); ok {
		for _, e := range te.Errors {
			if m := yamlLineNumRe.FindStringSubmatch(e); m != nil {
				line = m[1]
				break
			}
		}
	} else if m := yamlLineNumRe.FindStringSubmatch(err.Error()); m != nil {
		line = m[1]
	}
	if line != "" {
		if n, convErr := strconv.Atoi(line); convErr == nil && n > 0 {
			return fmt.Errorf("%s（第 %d 行）", prefix, n)
		}
	}
	return errors.New(prefix)
}

func hasBadInlineChars(s string) bool {
	return hasLineControlChar(s) || hasUnicodeLineBreak(s)
}

func cleanYAMLFragment(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	out := yamlCloneNode(n)
	yamlClearAnchors(out)
	yamlStripComments(out)
	yamlUseBlockStyle(out)
	return encodeYAMLBlock(out)
}
