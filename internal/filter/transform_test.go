package filter

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"subconverter/internal/model"
)

func trSS(name string) model.Proxy {
	return model.Proxy{Type: model.ProxySS, Name: name, Server: "1.2.3.4", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}}
}

func TestParseRenameSpecContract(t *testing.T) {
	r, err := ParseRenameSpec(`^HK-(.*)@HK $1`)
	if err != nil || r.Pattern == nil || r.Replace != "HK $1" {
		t.Fatalf("valid rename failed: r=%+v err=%v", r, err)
	}
	r2, err := ParseRenameSpec(`foo@`)
	if err != nil || r2.Replace != "" || r2.Pattern.ReplaceAllString("foo", "") != "" {
		t.Fatalf("empty replacement must be allowed: r=%+v err=%v", r2, err)
	}
	r3, err := ParseRenameSpec(`a@b@c`)
	if err != nil || r3.Replace != "b@c" {
		t.Fatalf("must split on first @: r=%+v err=%v", r3, err)
	}
	for _, bad := range []string{"", "@repl", "[a@b", "noatsign"} {
		if _, err := ParseRenameSpec(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestApplyWithOptionsNamePipelineAndChainRemap(t *testing.T) {
	in := []model.Proxy{
		{Type: model.ProxySS, Name: "入口-10", Server: "s", Port: 1, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "p"}},
		{Type: model.ProxyTrojan, Name: "香港 02", Server: "t", Port: 443, TLS: model.TLSConfig{Enabled: true}, Trojan: &model.TrojanConfig{Password: "p"}, UnderlyingProxy: "入口-10"},
	}
	tr, err := ParseRenameSpec(`入口@Relay`)
	if err != nil {
		t.Fatal(err)
	}
	emojiOn := true
	out := ApplyWithOptions(in, TransformOptions{
		Renames:    []RenameRule{tr, {Pattern: regexp.MustCompile(`Relay`), Replace: "Front"}},
		Emoji:      &emojiOn,
		AppendType: true,
	})
	if len(out) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(out))
	}
	if out[0].Name != "Front-10 [SS]" && !(strings.Contains(out[0].Name, "Front") && strings.Contains(out[0].Name, "[SS]")) {
		t.Fatalf("front name processing wrong: %q", out[0].Name)
	}
	if !strings.Contains(out[1].Name, "🇭🇰") || !strings.Contains(out[1].Name, "[Trojan]") {
		t.Fatalf("HK emoji+type wrong: %q", out[1].Name)
	}
	if out[1].UnderlyingProxy != out[0].Name {
		t.Fatalf("UnderlyingProxy not remapped after rename: up=%q want=%q", out[1].UnderlyingProxy, out[0].Name)
	}

	in2 := []model.Proxy{trSS("🇯🇵 HK-1"), trSS("🇺🇸 US-1")}
	emojiOn = true
	out2 := ApplyWithOptions(in2, TransformOptions{Emoji: &emojiOn})
	if !strings.HasPrefix(out2[0].Name, "🇭🇰 ") || strings.Contains(out2[0].Name, "🇯🇵") {
		t.Fatalf("leading old flag must be replaced: %q", out2[0].Name)
	}
	if !strings.HasPrefix(out2[1].Name, "🇺🇸") {
		t.Fatalf("US flag expected: %q", out2[1].Name)
	}

	emojiOff := false
	in3 := []model.Proxy{trSS("🇭🇰 香港 [SS]节点"), trSS("JP Tokyo [SS] A")}
	out3 := ApplyWithOptions(in3, TransformOptions{Emoji: &emojiOff, AppendType: true})
	for _, n := range out3 {
		if strings.Contains(n.Name, "🇭🇰") || strings.Contains(n.Name, "🇺🇸") || strings.Count(n.Name, "[SS]") != 1 {
			t.Fatalf("emoji=false or dedup [SS] failed: %q", n.Name)
		}
	}
}

func TestApplyWithOptionsSecondaryDedupAndFilter(t *testing.T) {
	nodes := []model.Proxy{trSS("a"), trSS("b"), trSS("c"), trSS("keep")}
	r1 := RenameRule{Pattern: regexp.MustCompile(`^[abc]$`), Replace: "same"}
	r2 := RenameRule{Pattern: regexp.MustCompile(`keep`), Replace: "same-2"}
	out := ApplyWithOptions(nodes, TransformOptions{
		Includes: []*regexp.Regexp{regexp.MustCompile(`^(a|b|keep)$`)},
		Renames:  []RenameRule{r1, r2},
	})
	if len(out) != 3 {
		t.Fatalf("include filter not applied first: %v", namesOf(out))
	}
	seen := map[string]bool{}
	for _, n := range out {
		if seen[n.Name] {
			t.Fatalf("duplicate name after rename: %v", namesOf(out))
		}
		seen[n.Name] = true
	}
}

func TestApplyWithOptionsOverridesChainsAndSort(t *testing.T) {
	scvTrue, scvFalse := true, false
	pin := trSS("HK-10")
	pin.TLS.Fingerprint = "sha256:aa"
	pin.TLS.SkipCertVerify = model.BoolPtr(false)
	pin.UnderlyingDropped = true
	pin.UnderlyingAmbiguous = true

	p2 := trSS("HK-2")
	p2.Name = "HK-2"
	p3 := trSS("HK-1")
	udp := true
	tfo := true
	p3.UDP, p3.TFO = model.BoolPtr(false), model.BoolPtr(false)

	out := ApplyWithOptions([]model.Proxy{pin, p2, p3}, TransformOptions{
		Sort: true,
		SCV:  &scvTrue,
		UDP:  &udp,
		TFO:  &tfo,
		Chains: []ChainRule{
			{Match: regexp.MustCompile(`^HK`), Dialer: "FirstRelay"},
			{Match: regexp.MustCompile(`HK-2`), Dialer: "SecondRelay"},
			{Match: regexp.MustCompile(`^Front`), Dialer: ""},
		},
	})
	if got := namesOf(out); !equalStrings(got, []string{"HK-1", "HK-2", "HK-10"}) {
		t.Fatalf("natural sort order wrong: %v", got)
	}
	for _, n := range out {
		if n.Name == "HK-10" {
			if n.TLS.SkipCertVerify == nil || *n.TLS.SkipCertVerify {
				t.Fatalf("SCV must not relax cert-pinned node: %+v", n.TLS.SkipCertVerify)
			}
		} else if n.TLS.SkipCertVerify == nil || !*n.TLS.SkipCertVerify {
			t.Fatalf("SCV should apply to non-pinned node %q", n.Name)
		}
		if n.UDP == nil || !*n.UDP || n.TFO == nil || !*n.TFO {
			t.Fatalf("UDP/TFO override failed on %q", n.Name)
		}
		if n.UnderlyingProxy != "FirstRelay" || n.UnderlyingDropped || n.UnderlyingAmbiguous {
			t.Fatalf("chain rule first-match/flag reset failed: %+v", n)
		}
	}
	_ = scvFalse

	// Self or empty dialer: first match still consumes, does not write underlying.
	selfNode := trSS("Front-Self")
	selfNode.UnderlyingDropped = true
	out2 := ApplyWithOptions([]model.Proxy{selfNode}, TransformOptions{
		Chains: []ChainRule{
			{Match: regexp.MustCompile(`Self`), Dialer: "Front-Self"},
			{Match: regexp.MustCompile(`Self`), Dialer: "Other"},
		},
	})
	if len(out2) != 1 || out2[0].UnderlyingProxy != "" || !out2[0].UnderlyingDropped {
		t.Fatalf("self-dialer rule should not write underlying: %+v", out2[0])
	}

	// SCV=false always sets false.
	f := trSS("pin")
	f.TLS.Fingerprint = "sha256:bb"
	f.TLS.SkipCertVerify = model.BoolPtr(true)
	out3 := ApplyWithOptions([]model.Proxy{f}, TransformOptions{SCV: &scvFalse})
	if out3[0].TLS.SkipCertVerify == nil || *out3[0].TLS.SkipCertVerify {
		t.Fatalf("SCV=false must overwrite skip-cert-verify")
	}
}

func TestApplyWithOptionsChainLiteralMetaAndPostEmojiDialerRemap(t *testing.T) {
	// 1. Exact node name containing regex metacharacters ([IEPL], (1.5x), +GPT) must match via RawMatch.
	rawLanding := "🇺🇸 美国 01 [IEPL] (1.5x) +GPT"
	rawDialer := "🇭🇰 香港-01 (2x)"
	nodes := []model.Proxy{trSS(rawDialer), trSS(rawLanding)}
	out := ApplyWithOptions(nodes, TransformOptions{
		Chains: []ChainRule{
			{Match: regexp.MustCompile(rawLanding), RawMatch: rawLanding, Dialer: rawDialer},
		},
	})
	if out[1].UnderlyingProxy != rawDialer {
		t.Fatalf("literal node name with regex metacharacters failed to match chain: got %q want %q", out[1].UnderlyingProxy, rawDialer)
	}

	// 2. When Emoji/AppendType transform node names, pre-transform RawMatch and Dialer still resolve cleanly.
	emojiOn := true
	nodes2 := []model.Proxy{trSS("HK-Front"), trSS("US-Exit")}
	out2 := ApplyWithOptions(nodes2, TransformOptions{
		Emoji:      &emojiOn,
		AppendType: true,
		Chains: []ChainRule{
			{Match: regexp.MustCompile(`^US-Exit$`), RawMatch: "US-Exit", Dialer: "HK-Front"},
		},
	})
	if out2[1].UnderlyingProxy != out2[0].Name {
		t.Fatalf("dialer was not remapped after Emoji+AppendType: got %q want %q", out2[1].UnderlyingProxy, out2[0].Name)
	}
}

func TestApplyWithOptionsEmojiTrueUnmatchedFlagStripped(t *testing.T) {
	emojiOn := true
	in := []model.Proxy{trSS("🇨🇭 中转A"), trSS("🇭🇰 香港")}
	out := ApplyWithOptions(in, TransformOptions{Emoji: &emojiOn})
	if strings.Contains(out[0].Name, "🇨🇭") || out[0].Name != "中转A" {
		t.Fatalf("unmatched leading flag must be stripped and not restored: %q", out[0].Name)
	}
	if !strings.HasPrefix(out[1].Name, "🇭🇰") {
		t.Fatalf("HK flag expected: %q", out[1].Name)
	}
	// Name that is only a flag should not restore old flag either.
	out2 := ApplyWithOptions([]model.Proxy{trSS("🇨🇭")}, TransformOptions{Emoji: &emojiOn})
	if strings.Contains(out2[0].Name, "🇨🇭") || out2[0].Name == "" {
		t.Fatalf("flag-only name fallback wrong: %q", out2[0].Name)
	}
}

func TestRenameOutputSizeCapped(t *testing.T) {
	// Exponential doubling rules must stay strictly capped at <= 512 bytes per node.
	rules := make([]RenameRule, 0, 20)
	for i := 0; i < 20; i++ {
		r, err := ParseRenameSpec("a@aaaaaaaaaa")
		if err != nil {
			t.Fatal(err)
		}
		rules = append(rules, r)
	}
	out := ApplyWithOptions([]model.Proxy{trSS("aaaa")}, TransformOptions{Renames: rules})
	if len(out) != 1 || len(out[0].Name) > 512 {
		t.Fatalf("rename output exceeded cap: len=%d", len(out[0].Name))
	}

	// Backreference bomb ($0 repeated 200x) and post-dedup identical 512-byte names must stay <= 512 bytes.
	bomb, err := ParseRenameSpec("(.*)@" + strings.Repeat("$1", 200))
	if err != nil {
		t.Fatal(err)
	}
	dupOut := ApplyWithOptions([]model.Proxy{trSS("abcdefgh"), trSS("abcdefgh")}, TransformOptions{Renames: []RenameRule{bomb}})
	if len(dupOut) != 2 || dupOut[0].Name == dupOut[1].Name {
		t.Fatalf("expected 2 distinct deduped names: %q vs %q", dupOut[0].Name, dupOut[1].Name)
	}
	if len(dupOut[0].Name) > 512 || len(dupOut[1].Name) > 512 {
		t.Fatalf("deduped renamed names exceeded 512 bytes: %d and %d", len(dupOut[0].Name), len(dupOut[1].Name))
	}

	// Batch total renamed output must stay <= 4 MiB even with 9,000 duplicate nodes expanded to 512 bytes.
	many := make([]model.Proxy, 9000)
	for i := range many {
		many[i] = trSS("abcdefgh")
	}
	manyOut := ApplyWithOptions(many, TransformOptions{Renames: []RenameRule{bomb}})
	total := 0
	seen := make(map[string]bool, len(manyOut))
	for _, n := range manyOut {
		if len(n.Name) > 512 || !utf8.ValidString(n.Name) {
			t.Fatalf("node name invalid or exceeded 512 bytes: len=%d valid=%v", len(n.Name), utf8.ValidString(n.Name))
		}
		if seen[n.Name] {
			t.Fatalf("duplicate name after dedup: %q", n.Name)
		}
		seen[n.Name] = true
		total += len(n.Name)
	}
	if total > maxTotalRenameOutBytes {
		t.Fatalf("batch total rename output exceeded 4 MiB budget: %d > %d", total, maxTotalRenameOutBytes)
	}

	// Multi-byte UTF-8 truncation at 512-byte boundary must always remain valid UTF-8.
	cnRule, err := ParseRenameSpec("(.*)@" + strings.Repeat("香港", 100))
	if err != nil {
		t.Fatal(err)
	}
	cnOut := ApplyWithOptions([]model.Proxy{trSS("a"), trSS("a")}, TransformOptions{Renames: []RenameRule{cnRule}})
	for i, n := range cnOut {
		if len(n.Name) > 512 || !utf8.ValidString(n.Name) {
			t.Fatalf("utf8 rename[%d] invalid: len=%d valid=%v", i, len(n.Name), utf8.ValidString(n.Name))
		}
	}

	// Stdlib regexp.ReplaceAllString parity including huge group index, leading zeros, malformed braces, $$,
	// duplicate named capture groups across alternation branches, and >512 deletions.
	cases := []struct {
		pat, repl, src string
	}{
		{`(HK)-(\d+)`, `$1-$2-$$-$01-${2}-${bad-name}-${unclosed-$9223372036854775807`, `HK-01`},
		{`(?P<tag>US)-(\d+)`, `$tag:${tag}:$2`, `US-9`},
		{`(?P<r>US)|(?P<r>HK)`, `region-$r`, `HK`},
		{`(^HK)|(HK)`, `g1=$1,g2=$2`, `node-HK`},
		{`(\b)`, `|$1`, `HK`},
		{`\Ba\B`, `-$0-`, `bab`},
		{` `, ``, `HK` + strings.Repeat(" ", 600) + `01`},
		{` `, ``, `HK` + strings.Repeat(" ", 4800) + `01`},
		{`(a)|( )`, `$1`, `HK` + strings.Repeat(" ", 4800) + `01`},
	}
	for _, tc := range cases {
		re := regexp.MustCompile(tc.pat)
		want := re.ReplaceAllString(tc.src, tc.repl)
		got := safeRegexReplace(re, tc.src, tc.repl, 512)
		if got != want {
			t.Fatalf("safeRegexReplace(%q, %q, %q) = %q, want stdlib %q", tc.pat, tc.repl, tc.src, got, want)
		}
	}

	// Verify streaming deletion on 4,800 spaces stays O(1) allocation (well under 32 KiB, not ~591 KiB).
	reSpace := regexp.MustCompile(` `)
	longSpaces := `HK` + strings.Repeat(" ", 4800) + `01`
	allocs := testing.AllocsPerRun(50, func() {
		if got := safeRegexReplace(reSpace, longSpaces, "", 512); got != "HK01" {
			t.Fatalf("unexpected result: %q", got)
		}
	})
	if allocs > 20 {
		t.Fatalf("streaming deletion allocated too many objects: %.1f", allocs)
	}

	// Verify anchored pure-$var replacement on 200 vs 1,600 words saturating 512 bytes stays constant O(1) allocs.
	reWord := regexp.MustCompile(`\b(\w+)\b`)
	words200 := strings.Repeat("alpha ", 200)
	words1600 := strings.Repeat("alpha ", 1600)
	if safeRegexReplace(reWord, words1600, "$1", 512) != truncateUTF8(reWord.ReplaceAllString(words1600, "$1"), 512) {
		t.Fatalf("anchored pure-$var output mismatch")
	}
	// Verify anchored expansion crossing the 128-match probe boundary matches stdlib byte-for-byte.
	reA := regexp.MustCompile(`\b(a)\b`)
	manyA := strings.Repeat("a ", 300)
	if got, want := safeRegexReplace(reA, manyA, "$1$1", 512), truncateUTF8(reA.ReplaceAllString(manyA, "$1$1"), 512); got != want {
		t.Fatalf("anchored 128-match probe mismatch:\ngot =%q\nwant=%q", got, want)
	}
	a200 := testing.AllocsPerRun(50, func() { _ = safeRegexReplace(reWord, words200, "$1", 512) })
	a1600 := testing.AllocsPerRun(50, func() { _ = safeRegexReplace(reWord, words1600, "$1", 512) })
	if a1600 > a200*1.5+10 {
		t.Fatalf("anchored pure-$var allocs grew with input size: 200w=%.1f 1600w=%.1f", a200, a1600)
	}

	// Verify anchored 9-var low-output (8,000 spaces -> "HK01") streams via stdlib without FindAll [][]int blowup.
	reLow := regexp.MustCompile(`\b(z)|( )`)
	sp8000 := `HK` + strings.Repeat(" ", 8000) + `01`
	repl9 := strings.Repeat("$1", 9)
	if safeRegexReplace(reLow, sp8000, repl9, 512) != "HK01" {
		t.Fatalf("anchored 9-var low-output mismatch: %q", safeRegexReplace(reLow, sp8000, repl9, 512))
	}
	std8000 := testing.AllocsPerRun(5, func() { _ = reLow.ReplaceAllString(sp8000, "$1") })
	low8000 := testing.AllocsPerRun(5, func() { _ = safeRegexReplace(reLow, sp8000, repl9, 512) })
	if low8000 > std8000*1.25+200 {
		t.Fatalf("anchored 9-var low-output exceeded stdlib streaming budget: got=%.1f stdlib=%.1f", low8000, std8000)
	}

	// Verify delayed non-empty captures after >513 empty matches stop at 512 bytes regardless of trailing 200 vs 1,600 words.
	reDelay := regexp.MustCompile(`\b(alpha)\b|( )`)
	prefixEmpty := strings.Repeat(" ", 600)
	delay200 := prefixEmpty + strings.Repeat("alpha ", 200)
	delay1600 := prefixEmpty + strings.Repeat("alpha ", 1600)
	wantDelay := truncateUTF8(reDelay.ReplaceAllString(delay1600, "$1$1"), 512)
	if got := safeRegexReplace(reDelay, delay1600, "$1$1", 512); got != wantDelay {
		t.Fatalf("delayed capture output mismatch:\ngot =%q\nwant=%q", got, wantDelay)
	}
	d200 := testing.AllocsPerRun(20, func() { _ = safeRegexReplace(reDelay, delay200, "$1$1", 512) })
	d1600 := testing.AllocsPerRun(20, func() { _ = safeRegexReplace(reDelay, delay1600, "$1$1", 512) })
	if d1600 > d200*1.2+10 {
		t.Fatalf("delayed capture allocs grew with trailing words: 200=%.1f 1600=%.1f", d200, d1600)
	}

	reLongWord := regexp.MustCompile(`\b(HK)|([[:alnum:]])`)
	longWord := "HK" + strings.Repeat("x", 4800) + "01"
	const repeatedCapture = "$1$1"
	wantWord := reLongWord.ReplaceAllString(longWord, repeatedCapture)
	if wantWord != "HKHK" {
		t.Fatalf("invalid long-word fixture: %q", wantWord)
	}
	wordAllocs := testing.AllocsPerRun(10, func() {
		if got := safeRegexReplace(reLongWord, longWord, repeatedCapture, 512); got != wantWord {
			t.Fatalf("long-word replacement = %q, want %q", got, wantWord)
		}
	})
	if wordAllocs > float64(2*len(longWord)+256) {
		t.Fatalf("long-word replacement reallocated matches: %.0f allocations", wordAllocs)
	}

	const modeSource = "HKaa"
	const modeReplacement = "$1$2"
	modePattern := regexp.MustCompile(`\b(HK)|a|(aa)`)
	for _, want := range []string{"HK", "HKaa"} {
		rules := []RenameRule{{Pattern: modePattern, Replace: modeReplacement}}
		got := ApplyWithOptions([]model.Proxy{trSS(modeSource)}, TransformOptions{Renames: rules})
		if len(got) != 1 || got[0].Name != want || modePattern.ReplaceAllString(modeSource, modeReplacement) != want {
			t.Fatalf("rename changed the regexp match mode: got %v, want %q", got, want)
		}
		modePattern.Longest()
	}

	for _, pat := range []string{`\B(a)|(.)`, `(a*)\b|\B`, `(a)|()\b`, `(?m)(a$)|(.)`, `(\bHK)|\Qx`} {
		re := regexp.MustCompile(pat)
		src := "HKaaa é\naaa 中 " + strings.Repeat("a", 220)
		for _, repl := range []string{"$0$1", "$1$2"} {
			if got, want := safeRegexReplace(re, src, repl, 512), truncateUTF8(re.ReplaceAllString(src, repl), 512); got != want {
				t.Fatalf("replacement for %q with %q = %q, want %q", pat, repl, got, want)
			}
		}
	}
}

func TestApplyWithOptionsNamedChainClonesNewNode(t *testing.T) {
	front := trSS("HK-Front")
	landing := trSS("US-Landing [IEPL] (1.5x)")
	emojiOn := true

	out := ApplyWithOptions([]model.Proxy{front, landing}, TransformOptions{
		Emoji:      &emojiOn,
		AppendType: true,
		Chains: []ChainRule{
			// 1. Named chain clones landing node into a brand-new node, leaving original landing untouched.
			{Name: "美国住宅-经香港", Match: regexp.MustCompile("US-Landing"), RawMatch: "US-Landing [IEPL] (1.5x)", Dialer: "HK-Front"},
			// 2. Duplicate requested name must deduplicate rather than collide.
			{Name: "美国住宅-经香港", Match: regexp.MustCompile("US-Landing"), RawMatch: "US-Landing [IEPL] (1.5x)", Dialer: "HK-Front"},
			// 3. Multi-hop chain using the previously created chain node as dialer.
			{Name: "二级跳板-美国", Match: regexp.MustCompile("US-Landing"), RawMatch: "US-Landing [IEPL] (1.5x)", Dialer: "美国住宅-经香港"},
			// 4. Self-dialer named chain must be skipped (never emit self-loop).
			{Name: "自环测试", Match: regexp.MustCompile("HK-Front"), RawMatch: "HK-Front", Dialer: "自环测试"},
		},
	})

	if len(out) != 5 {
		t.Fatalf("expected 5 nodes (2 original + 3 new named chains), got %d: %v", len(out), namesOf(out))
	}
	// Original front and landing nodes must remain untouched without UnderlyingProxy.
	if out[0].UnderlyingProxy != "" || out[1].UnderlyingProxy != "" {
		t.Fatalf("original nodes must remain untouched: out[0]=%+v out[1]=%+v", out[0], out[1])
	}
	// First named chain node must have remapped dialer pointing to post-Emoji+AppendType HK-Front name.
	if out[2].Name != "美国住宅-经香港" || out[2].UnderlyingProxy != out[0].Name {
		t.Fatalf("first named chain node mismatch: name=%q dialer=%q wantDialer=%q", out[2].Name, out[2].UnderlyingProxy, out[0].Name)
	}
	// Second named chain with same requested name must be deduplicated cleanly.
	if out[3].Name == out[2].Name || !strings.HasPrefix(out[3].Name, "美国住宅-经香港") || out[3].UnderlyingProxy != out[0].Name {
		t.Fatalf("duplicate named chain dedup mismatch: name=%q dialer=%q", out[3].Name, out[3].UnderlyingProxy)
	}
	// Third named chain chains onto the first named chain node.
	if out[4].Name != "二级跳板-美国" || out[4].UnderlyingProxy != "美国住宅-经香港" {
		t.Fatalf("multi-hop named chain mismatch: name=%q dialer=%q", out[4].Name, out[4].UnderlyingProxy)
	}
}
