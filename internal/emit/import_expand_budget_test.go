package emit

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestImportIncludeExpand100GroupsAccumulate(t *testing.T) {
	const nGroups = 100
	const perGroup = 20
	var sb strings.Builder
	sb.WriteString("[Proxy]\nN0 = ss, 1.1.1.1, 8388, encrypt-method=aes-128-gcm, password=x\n[Proxy Group]\n")
	var nodeNames []string
	for i := 0; i < nGroups; i++ {
		names := make([]string, 0, perGroup)
		for j := 0; j < perGroup; j++ {
			names = append(names, fmt.Sprintf("node_%d_%d", i, j))
		}
		nodeNames = append(nodeNames, names...)
		line := fmt.Sprintf("G%d = select, %s", i, strings.Join(names, ", "))
		if i+1 < nGroups {
			line += fmt.Sprintf(", include-other-group=G%d", i+1)
		}
		sb.WriteString(line + "\n")
	}
	sb.WriteString("[Rule]\nFINAL,G0\n")

	start := time.Now()
	imp, err := ImportFullConfig(sb.String(), "surge", nodeNames)
	if err != nil {
		t.Fatalf("100-group accumulate import failed: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("100-group accumulate import too slow: %v", d)
	}
	if len(imp.Modules.Groups) != nGroups {
		t.Fatalf("groups count = %d, want %d", len(imp.Modules.Groups), nGroups)
	}
	gm := groupMap(imp.Modules)
	wantLen := func(gi int) int { return (nGroups - gi) * perGroup }
	for _, gi := range []int{0, 1, 50, 98, 99} {
		g := gm[fmt.Sprintf("G%d", gi)]
		if len(g.Members) != wantLen(gi) {
			t.Errorf("G%d members len = %d, want %d", gi, len(g.Members), wantLen(gi))
		}
	}
	// 精确顺序与内容核对：G0 的前 perGroup 个是第 0 层节点，随后是 G1 的成员，无重复
	g0 := gm["G0"].Members
	seen := map[string]bool{}
	for _, m := range g0 {
		if seen[m] {
			t.Fatalf("duplicate member in G0: %s", m)
		}
		seen[m] = true
	}
	for j := 0; j < perGroup; j++ {
		if g0[j] != fmt.Sprintf("node_0_%d", j) {
			t.Errorf("G0[%d] = %s, expected node_0_%d", j, g0[j], j)
		}
		if g0[perGroup+j] != fmt.Sprintf("node_1_%d", j) {
			t.Errorf("G0[%d] = %s, expected node_1_%d (second layer after own explicit)", perGroup+j, g0[perGroup+j], j)
		}
	}
}

func TestImportIncludeRepeatedRefsDeduped(t *testing.T) {
	const nNodes = 2000
	const repeat = 100_000
	var names []string
	for i := 0; i < nNodes; i++ {
		names = append(names, fmt.Sprintf("node%d", i))
	}
	rawBase := func(refs string) string {
		return "[Proxy]\n[Proxy Group]\nA = select, " + strings.Join(names, ", ") + "\n" + refs + "\n[Rule]\nFINAL,G\n"
	}
	repeatedLine := `G = select, include-other-group="` + strings.TrimSuffix(strings.Repeat("A,", repeat), ",") + `"` + "\nGOnce = select, include-other-group=A"
	rawBoth := "[Proxy]\n[Proxy Group]\nA = select, " + strings.Join(names, ", ") + "\n" + repeatedLine + "\n[Rule]\nFINAL,G\n"
	_ = rawBase

	done := make(chan *ImportedConfig, 1)
	go func() {
		imp, err := ImportFullConfig(rawBoth, "surge", names)
		if err != nil {
			done <- nil
			return
		}
		done <- imp
	}()
	var imp *ImportedConfig
	select {
	case imp = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("100k duplicate include refs import exceeded 3s budget")
	}
	if imp == nil {
		t.Fatal("100k duplicate refs import failed")
	}
	gm := groupMap(imp.Modules)
	gRep, gOnce := gm["G"], gm["GOnce"]
	if !reflect.DeepEqual(gRep.Members, gOnce.Members) {
		t.Fatalf("repeated refs members differ from single ref: len(gRep)=%d len(gOnce)=%d", len(gRep.Members), len(gOnce.Members))
	}
	if len(gRep.Members) != nNodes {
		t.Errorf("expected %d members after dedup, got %d", nNodes, len(gRep.Members))
	}
}
