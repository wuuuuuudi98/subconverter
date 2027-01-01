package parser

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestClashCyclicAliasDoesNotCrash(t *testing.T) {
	inputs := []string{
		"proxies: &a\n  - name: x\n    type: ss\n    loop: *a\n",
		"proxies:\n  - &n1\n    name: x\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-128-gcm\n    password: pw\n    self: *n1\n",
		"a: &x {b: *y}\nb: &y {a: *x}\nproxies:\n  - {name: n, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw, extra: *x}\n",
	}
	for i, raw := range inputs {
		start := time.Now()
		res := ParseSubscription(raw)
		if len(res.Nodes) != 0 {
			t.Fatalf("input %d: expected no nodes from cyclic document, got %d", i, len(res.Nodes))
		}
		if _, ok := parseClashDocYAML(raw); ok {
			t.Fatalf("input %d: parseClashDocYAML unexpectedly succeeded", i)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("input %d: cyclic alias handling took too long: %v", i, elapsed)
		}
	}
}

func TestClashBillionLaughsBudget(t *testing.T) {
	var doc strings.Builder
	doc.WriteString("s0: &s0 \"x\"\n")
	for level := 1; level <= 12; level++ {
		fmt.Fprintf(&doc, "s%d: &s%d [", level, level)
		for k := 0; k < 10; k++ {
			if k > 0 {
				doc.WriteByte(',')
			}
			fmt.Fprintf(&doc, "*s%d", level-1)
		}
		doc.WriteString("]\n")
	}
	doc.WriteString("proxies:\n  - {name: ok, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}\n")
	start := time.Now()
	if _, ok := parseClashDocYAML(doc.String()); ok {
		t.Fatal("billion-laughs document should exceed node budget and fail")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("billion-laughs budget check took too long: %v", elapsed)
	}
}

func TestClashDeepYAMLAndFlowNesting(t *testing.T) {
	deepYAML := "proxies:\n  - " + strings.Repeat("[", 300) + "x" + strings.Repeat("]", 300) + "\n"
	if _, ok := parseClashDocYAML(deepYAML); ok {
		t.Fatal("deeply nested YAML should exceed depth limit")
	}

	arena := make([]kv, 1024)
	cursor := 0
	var node kv
	deepFlow := strings.Repeat("{a: ", 200) + "1" + strings.Repeat("}", 200)
	if parseFlowNode(deepFlow, arena, &cursor, &node, 0) {
		t.Fatal("deeply nested flow node should exceed depth limit")
	}
}

func TestClashLegitAnchorsAndAliases(t *testing.T) {
	raw := `
tpl: &tpl {type: ss, cipher: aes-256-gcm, password: basepw, port: 8388, dialer-proxy: &hopName BaseNode}
hop: &hop BaseNode
proxies:
  - name: BaseNode
    type: ss
    server: 1.2.3.4
    port: 8388
    cipher: aes-128-gcm
    password: pw
    dialer-proxy: *hop
  - <<: *tpl
    name: MergedNode
    server: 5.6.7.8
    port: 8388
    type: ss
    cipher: aes-256-gcm
    password: basepw
`
	res, ok := parseClashDocYAML(raw)
	if !ok {
		t.Fatal("legit anchor/alias document failed to parse")
	}
	if len(res.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d (bad=%d)", len(res.Nodes), res.BadLines)
	}
	if res.Nodes[0].UnderlyingProxy != "BaseNode" {
		t.Fatalf("scalar alias not resolved: %+v", res.Nodes[0].UnderlyingProxy)
	}
}

func TestClashSpacedAndQuotedProxiesKey(t *testing.T) {
	cases := []string{
		"proxies :\n  - {name: n1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}\n",
		"'proxies':\n  - {name: n2, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}\n",
		"'proxies' :\n  - name: n3\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-128-gcm\n    password: pw\n",
		"\"proxies\" :\n  - {name: n4, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}\n",
	}
	for i, raw := range cases {
		res, ok := parseClashYAML(raw)
		if !ok || len(res.Nodes) != 1 {
			t.Fatalf("case %d: parseClashYAML failed (ok=%v, nodes=%d)", i, ok, len(res.Nodes))
		}
	}
	// Single-quoted key with anchors must fall back to the budgeted YAML path.
	anchored := "'proxies':\n  - &base {name: n, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: pw}\n  - *base\n"
	res, ok := parseClashYAML(anchored)
	if !ok || len(res.Nodes) != 2 {
		t.Fatalf("anchored single-quoted key should parse via YAML path: ok=%v nodes=%d", ok, len(res.Nodes))
	}
}
