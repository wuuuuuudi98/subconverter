package filter

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"subconverter/internal/model"
)

const (
	maxNodeNameBytes       = 512
	maxTotalRenameOutBytes = 4 << 20
)

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) > maxBytes {
		i := maxBytes
		for i > 0 && !utf8.RuneStart(s[i]) {
			i--
		}
		s = s[:i]
	}
	for len(s) > 0 {
		r, size := utf8.DecodeLastRuneInString(s)
		if r == utf8.RuneError && size == 1 {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	return s
}

func writeBounded(b *strings.Builder, s string, maxBytes int) bool {
	rem := maxBytes - b.Len()
	if rem <= 0 {
		return true
	}
	if len(s) > rem {
		b.WriteString(truncateUTF8(s, rem))
		return true
	}
	b.WriteString(s)
	return b.Len() >= maxBytes
}

// extractRegexpVar mirrors Go stdlib regexp.extract semantics exactly.
func extractRegexpVar(str string) (name string, num int, rest string, ok bool) {
	if str == "" {
		return
	}
	brace := false
	if str[0] == '{' {
		brace = true
		str = str[1:]
	}
	i := 0
	for i < len(str) {
		r, size := utf8.DecodeRuneInString(str[i:])
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			break
		}
		i += size
	}
	if i == 0 {
		return
	}
	name = str[:i]
	if brace {
		if i >= len(str) || str[i] != '}' {
			return
		}
		i++
	}
	num = 0
	for j := 0; j < len(name); j++ {
		if name[j] < '0' || name[j] > '9' || num >= 1e8 {
			num = -1
			break
		}
		num = num*10 + int(name[j]-'0')
	}
	if name[0] == '0' && len(name) > 1 {
		num = -1
	}
	rest = str[i:]
	ok = true
	return
}

func expandBounded(b *strings.Builder, re *regexp.Regexp, repl, src string, loc []int, maxBytes int) bool {
	for len(repl) > 0 {
		j := strings.IndexByte(repl, '$')
		if j < 0 {
			return writeBounded(b, repl, maxBytes)
		}
		if j > 0 {
			if writeBounded(b, repl[:j], maxBytes) {
				return true
			}
		}
		repl = repl[j+1:]
		if repl == "" {
			return writeBounded(b, "$", maxBytes)
		}
		if repl[0] == '$' {
			repl = repl[1:]
			if writeBounded(b, "$", maxBytes) {
				return true
			}
			continue
		}
		name, num, rest, ok := extractRegexpVar(repl)
		if !ok {
			if writeBounded(b, "$", maxBytes) {
				return true
			}
			continue
		}
		repl = rest
		if num < 0 {
			for idx, sn := range re.SubexpNames() {
				if sn == name && idx < len(loc)/2 && loc[2*idx] >= 0 {
					num = idx
					break
				}
			}
		}
		if num >= 0 && num < len(loc)/2 && loc[2*num] >= 0 && loc[2*num+1] >= 0 {
			if writeBounded(b, src[loc[2*num]:loc[2*num+1]], maxBytes) {
				return true
			}
		}
	}
	return b.Len() >= maxBytes
}

func hasLiteralTextInRepl(repl string) bool {
	for len(repl) > 0 {
		j := strings.IndexByte(repl, '$')
		if j < 0 {
			return true
		}
		if j > 0 {
			return true
		}
		repl = repl[1:]
		if repl == "" {
			return true
		}
		if repl[0] == '$' {
			return true
		}
		_, _, rest, ok := extractRegexpVar(repl)
		if !ok {
			return true
		}
		repl = rest
	}
	return false
}

func hasRegexAnchor(pat string) bool {
	return strings.ContainsAny(pat, "^$") ||
		strings.Contains(pat, `\A`) ||
		strings.Contains(pat, `\z`) ||
		strings.Contains(pat, `\b`) ||
		strings.Contains(pat, `\B`)
}

func uniqueReplVars(repl string) string {
	seen := make(map[string]bool)
	var b strings.Builder
	for len(repl) > 0 {
		j := strings.IndexByte(repl, '$')
		if j < 0 {
			break
		}
		repl = repl[j+1:]
		if repl == "" {
			break
		}
		if repl[0] == '$' {
			repl = repl[1:]
			continue
		}
		name, _, rest, ok := extractRegexpVar(repl)
		if !ok {
			continue
		}
		if !seen[name] {
			seen[name] = true
			b.WriteString("${")
			b.WriteString(name)
			b.WriteByte('}')
		}
		repl = rest
	}
	return b.String()
}

func capReplVarRepeats(repl string, maxRepeats int) string {
	counts := make(map[string]int)
	var b strings.Builder
	for len(repl) > 0 {
		j := strings.IndexByte(repl, '$')
		if j < 0 {
			b.WriteString(repl)
			break
		}
		b.WriteString(repl[:j])
		repl = repl[j+1:]
		if repl == "" {
			b.WriteByte('$')
			break
		}
		if repl[0] == '$' {
			b.WriteString("$$")
			repl = repl[1:]
			continue
		}
		name, _, rest, ok := extractRegexpVar(repl)
		if !ok {
			b.WriteByte('$')
			continue
		}
		counts[name]++
		if counts[name] <= maxRepeats {
			b.WriteString("${")
			b.WriteString(name)
			b.WriteByte('}')
		}
		repl = rest
	}
	return b.String()
}

func runBoundedSubmatchLocs(re *regexp.Regexp, src, repl string, locs [][]int, maxBytes int, moreMatchesPossible bool) (string, bool) {
	var b strings.Builder
	b.Grow(min(len(src), maxBytes))
	last := 0
	for _, loc := range locs {
		if writeBounded(&b, src[last:loc[0]], maxBytes) {
			return b.String(), true
		}
		if expandBounded(&b, re, repl, src, loc, maxBytes) {
			return b.String(), true
		}
		last = loc[1]
	}
	if moreMatchesPossible {
		return b.String(), false
	}
	if writeBounded(&b, src[last:], maxBytes) {
		return b.String(), true
	}
	return b.String(), false
}

func hasStartAnchor(pat string) bool {
	return strings.Contains(pat, "^") || strings.Contains(pat, `\A`)
}

func isASCIIWordByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
}

func hasWordBoundary(expr *syntax.Regexp) bool {
	if expr.Op == syntax.OpWordBoundary || expr.Op == syntax.OpNoWordBoundary {
		return true
	}
	for _, child := range expr.Sub {
		if hasWordBoundary(child) {
			return true
		}
	}
	return false
}

// streamWordBoundarySafe retains the previous ASCII word character when a
// suffix search would otherwise change the meaning of \b or \B at its start.
func streamWordBoundarySafe(re *regexp.Regexp, src, repl string, maxBytes int) (string, bool) {
	var b strings.Builder
	b.Grow(min(len(src), maxBytes))
	var withContext, longestAtStart *regexp.Regexp
	checkBoundary := strings.Contains(re.String(), `\b`) || strings.Contains(re.String(), `\B`)
	lastEnd := 0
	for pos := 0; pos <= len(src); {
		base := pos
		search := re
		if checkBoundary && pos > 0 && isASCIIWordByte(src[pos-1]) {
			if withContext == nil {
				// Normalize patterns such as a trailing \Q before wrapping them.
				expr, err := syntax.Parse(re.String(), syntax.Perl)
				if err != nil {
					return "", false
				}
				checkBoundary = hasWordBoundary(expr)
				if checkBoundary {
					pattern := expr.String()
					withContext, err = regexp.Compile(`\A(?s:..*?)(` + pattern + `)`)
					if err != nil {
						return "", false
					}
					longestAtStart, err = regexp.Compile(`\A(?s:.)(?:` + pattern + `)`)
					if err != nil {
						return "", false
					}
					longestAtStart.Longest()
				}
			}
			if checkBoundary {
				base--
				search = withContext
			}
		}
		loc := search.FindStringSubmatchIndex(src[base:])
		if loc == nil {
			break
		}
		if search == withContext {
			// The first capture is the original match ($0).
			loc = loc[2:]
			// Regexp does not expose its matching mode. If first and longest
			// differ at this start, use the original regexp instead.
			matchStart := base + loc[0]
			_, width := utf8.DecodeLastRuneInString(src[:matchStart])
			startWithContext := matchStart - width
			longest := longestAtStart.FindStringIndex(src[startWithContext:])
			if longest == nil || startWithContext+longest[1] != base+loc[1] {
				return "", false
			}
		}
		start, end := base+loc[0], base+loc[1]
		if writeBounded(&b, src[lastEnd:start], maxBytes) {
			return b.String(), true
		}
		if (end > lastEnd || start == 0) && expandBounded(&b, re, repl, src[base:], loc, maxBytes) {
			return b.String(), true
		}
		lastEnd = end
		if end == pos {
			_, width := utf8.DecodeRuneInString(src[pos:])
			pos += max(1, width)
		} else {
			pos = end
		}
	}
	writeBounded(&b, src[lastEnd:], maxBytes)
	return b.String(), true
}

func safeRegexReplace(re *regexp.Regexp, src, repl string, maxBytes int) string {
	if re == nil || maxBytes <= 0 {
		return truncateUTF8(src, maxBytes)
	}
	// 1. Pure deletion: stdlib streaming O(1)-match-state replacement, exact Go semantics.
	if repl == "" {
		return truncateUTF8(re.ReplaceAllLiteralString(src, ""), maxBytes)
	}
	// 2. Non-empty literal replacement: every match writes >= 1 byte, so at most maxBytes matches can fit.
	if !strings.Contains(repl, "$") {
		locs := re.FindAllStringIndex(src, maxBytes+1)
		if len(locs) == 0 {
			return truncateUTF8(src, maxBytes)
		}
		var b strings.Builder
		b.Grow(min(len(src), maxBytes))
		last := 0
		for _, loc := range locs {
			if writeBounded(&b, src[last:loc[0]], maxBytes) {
				return b.String()
			}
			if writeBounded(&b, repl, maxBytes) {
				return b.String()
			}
			last = loc[1]
		}
		writeBounded(&b, src[last:], maxBytes)
		return b.String()
	}
	// 3. Template with non-empty literal text outside $vars (e.g. "|$1", "region-$r"):
	// every match writes >= 1 literal byte, so FindAllStringSubmatchIndex(src, maxBytes+1) on full src
	// preserves 100% stdlib anchor semantics (^, $, \b, \B) while capping match allocations to O(maxBytes).
	if hasLiteralTextInRepl(repl) {
		locs := re.FindAllStringSubmatchIndex(src, maxBytes+1)
		if len(locs) == 0 {
			return truncateUTF8(src, maxBytes)
		}
		out, _ := runBoundedSubmatchLocs(re, src, repl, locs, maxBytes, len(locs) == maxBytes+1)
		return out
	}
	// 4. Pure $var template (can expand to 0 bytes) without regex anchors:
	// stream match-by-match in O(1) memory without allocating a full [][]int slice.
	if !hasRegexAnchor(re.String()) {
		var b strings.Builder
		b.Grow(min(len(src), maxBytes))
		pos := 0
		lastMatchEnd := -1
		for pos <= len(src) {
			loc := re.FindStringSubmatchIndex(src[pos:])
			if loc == nil {
				break
			}
			mStart, mEnd := pos+loc[0], pos+loc[1]
			if mStart == mEnd && mStart == lastMatchEnd {
				if pos >= len(src) {
					break
				}
				_, sz := utf8.DecodeRuneInString(src[pos:])
				if writeBounded(&b, src[pos:pos+sz], maxBytes) {
					return b.String()
				}
				pos += sz
				continue
			}
			if writeBounded(&b, src[pos:mStart], maxBytes) {
				return b.String()
			}
			for k := range loc {
				if loc[k] >= 0 {
					loc[k] += pos
				}
			}
			if expandBounded(&b, re, repl, src, loc, maxBytes) {
				return b.String()
			}
			lastMatchEnd = mEnd
			pos = mEnd
		}
		writeBounded(&b, src[pos:], maxBytes)
		return b.String()
	}
	// 5. Word-boundary / end-anchored pattern without start-of-text anchors (^, \A):
	// Stream with left context and stop once the output reaches maxBytes.
	if !hasStartAnchor(re.String()) {
		if out, ok := streamWordBoundarySafe(re, src, repl, maxBytes); ok {
			return out
		}
	}
	// Probe the full input when a suffix search cannot preserve the original match semantics.
	for _, limit := range []int{128, maxBytes + 1} {
		locs := re.FindAllStringSubmatchIndex(src, limit)
		if len(locs) == 0 {
			return truncateUTF8(src, maxBytes)
		}
		out, hitCap := runBoundedSubmatchLocs(re, src, repl, locs, maxBytes, len(locs) == limit)
		if hitCap || len(locs) < limit {
			return out
		}
	}
	// Only reached if both bounded probes produced less than maxBytes of output.
	stripped := re.ReplaceAllLiteralString(src, "")
	uniqRepl := uniqueReplVars(repl)
	if uniqRepl == "" {
		return truncateUTF8(stripped, maxBytes)
	}
	uniqOut := re.ReplaceAllString(src, uniqRepl)
	if uniqOut == stripped {
		return truncateUTF8(stripped, maxBytes)
	}
	return truncateUTF8(re.ReplaceAllString(src, capReplVarRepeats(repl, maxBytes)), maxBytes)
}

type RenameRule struct {
	Pattern *regexp.Regexp
	Replace string
}

type ChainRule struct {
	Name     string
	Match    *regexp.Regexp
	RawMatch string
	Dialer   string
}

type TransformOptions struct {
	Includes   []*regexp.Regexp
	Excludes   []*regexp.Regexp
	Renames    []RenameRule
	Emoji      *bool
	AppendType bool
	Sort       bool
	SCV        *bool
	UDP        *bool
	TFO        *bool
	Chains     []ChainRule
}

func ParseRenameSpec(raw string) (RenameRule, error) {
	idx := strings.IndexByte(raw, '@')
	if idx < 0 {
		return RenameRule{}, fmt.Errorf("rename rule %q missing '@' separator", raw)
	}
	pat, repl := raw[:idx], raw[idx+1:]
	if pat == "" {
		return RenameRule{}, fmt.Errorf("rename rule %q has empty pattern", raw)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return RenameRule{}, fmt.Errorf("invalid rename pattern %q: %w", pat, err)
	}
	return RenameRule{Pattern: re, Replace: repl}, nil
}

func ApplyWithOptions(nodes []model.Proxy, opts TransformOptions) []model.Proxy {
	out := Apply(nodes, opts.Includes, opts.Excludes)
	if len(out) == 0 {
		return out
	}

	beforeNames := make([]string, len(out))
	desired := make([]string, len(out))
	renamedFlags := make([]bool, len(out))
	const perNodeDedupReserve = 16
	totalRenameBytes := 0
	for i := range out {
		beforeNames[i] = out[i].Name
		name := beforeNames[i]
		reserve := (len(out) - 1 - i) * perNodeDedupReserve
		avail := maxTotalRenameOutBytes - totalRenameBytes - reserve
		if len(opts.Renames) > 0 && avail >= perNodeDedupReserve {
			nodeCap := min(maxNodeNameBytes, avail)
			for _, rr := range opts.Renames {
				if rr.Pattern != nil {
					name = safeRegexReplace(rr.Pattern, name, rr.Replace, nodeCap)
				}
			}
			renamedFlags[i] = true
			totalRenameBytes += len(name)
		}
		emojiStrippedAll := false
		if opts.Emoji != nil {
			if *opts.Emoji {
				stripped := stripLeadingFlags(name)
				name = stripped
				if stripped == "" {
					emojiStrippedAll = true
				}
				for _, er := range flagEmojiRules {
					if er.re.MatchString(stripped) {
						if stripped == "" {
							name = er.flag
							emojiStrippedAll = false
						} else {
							name = er.flag + " " + stripped
						}
						break
					}
				}
			} else {
				name = stripAllFlags(name)
				emojiStrippedAll = name == ""
			}
		}
		if opts.AppendType {
			if tag := proxyTypeTag(out[i].Type); tag != "" && !strings.Contains(name, tag) {
				if name == "" {
					name = tag
				} else {
					name = tag + " " + name
				}
			}
		}
		if name == "" {
			if emojiStrippedAll {
				name = "node"
			} else {
				name = beforeNames[i]
			}
		}
		if name == "" {
			name = "node"
		}
		if renamedFlags[i] && len(name) > maxNodeNameBytes {
			name = truncateUTF8(name, maxNodeNameBytes)
			if name == "" {
				name = "node"
			}
		}
		desired[i] = name
	}

	reserved := make(map[string]struct{}, len(desired))
	for _, n := range desired {
		reserved[n] = struct{}{}
	}
	used := make(map[string]struct{}, len(desired))
	nextSuffix := make(map[string]int)
	finalRenameBytes := 0
	for i := range out {
		name := desired[i]
		nameLimit := 0
		if renamedFlags[i] {
			reserve := (len(out) - 1 - i) * perNodeDedupReserve
			rem := maxTotalRenameOutBytes - finalRenameBytes - reserve
			if rem < 0 {
				rem = 0
			}
			nameLimit = min(maxNodeNameBytes, rem)
			if len(name) > nameLimit {
				name = truncateUTF8(name, nameLimit)
			}
		}
		if _, exists := used[name]; exists {
			suffix := nextSuffix[name]
			if suffix < 2 {
				suffix = 2
			}
			for {
				suffixStr := "-" + strconv.Itoa(suffix)
				base := name
				if nameLimit > 0 && len(base)+len(suffixStr) > nameLimit {
					if nameLimit > len(suffixStr) {
						base = truncateUTF8(base, nameLimit-len(suffixStr))
					} else {
						base = ""
					}
				}
				cand := base + suffixStr
				suffix++
				if _, u := used[cand]; u {
					continue
				}
				if _, r := reserved[cand]; r {
					continue
				}
				name = cand
				break
			}
			nextSuffix[desired[i]] = suffix
		}
		if renamedFlags[i] {
			if finalRenameBytes+len(name) > maxTotalRenameOutBytes {
				// Strictly never allow renamed output to exceed batch budget.
				name = beforeNames[i]
				if _, exists := used[name]; exists {
					suffix := 2
					for {
						cand := name + "-" + strconv.Itoa(suffix)
						suffix++
						if _, u := used[cand]; !u {
							if _, r := reserved[cand]; !r {
								name = cand
								break
							}
						}
					}
				}
			} else {
				finalRenameBytes += len(name)
			}
		}
		used[name] = struct{}{}
		out[i].Name = name
	}

	oldToNew := make(map[string]string, len(out))
	for i := range out {
		if _, exists := oldToNew[beforeNames[i]]; !exists {
			oldToNew[beforeNames[i]] = out[i].Name
		}
	}
	for i := range out {
		up := out[i].UnderlyingProxy
		if up == "" {
			continue
		}
		if np, ok := oldToNew[up]; ok {
			out[i].UnderlyingProxy = np
		}
	}

	for i := range out {
		if opts.SCV != nil && !(*opts.SCV && out[i].TLS.Fingerprint != "") {
			v := *opts.SCV
			out[i].TLS.SkipCertVerify = &v
		}
		if opts.UDP != nil {
			v := *opts.UDP
			out[i].UDP = &v
		}
		if opts.TFO != nil {
			v := *opts.TFO
			out[i].TFO = &v
		}
	}

	// 1) Legacy in-place chain rules (Name == ""): keep backward compatibility.
	for i := range out {
		n := &out[i]
		for _, cr := range opts.Chains {
			if strings.TrimSpace(cr.Name) != "" {
				continue
			}
			matched := (cr.RawMatch != "" && (n.Name == cr.RawMatch || beforeNames[i] == cr.RawMatch)) ||
				(cr.Match != nil && cr.Match.MatchString(n.Name))
			if !matched {
				continue
			}
			dialer := cr.Dialer
			if dialer != "" {
				if _, exists := used[dialer]; !exists {
					if np, ok := oldToNew[dialer]; ok {
						dialer = np
					}
				}
			}
			if dialer != "" && dialer != n.Name {
				n.UnderlyingProxy = dialer
				n.UnderlyingDropped = false
				n.UnderlyingAmbiguous = false
			}
			break
		}
	}

	// 2) Named chain rules (Name != ""): clone matching landing node and append as a brand-new node,
	// preserving the original landing node untouched so both can coexist and be selected in proxy groups.
	baseLen := len(out)
	for _, cr := range opts.Chains {
		newName := strings.TrimSpace(cr.Name)
		if newName == "" {
			continue
		}
		landingIdx := -1
		// Prefer exact match (final name or pre-transform name) across existing nodes (including earlier chain nodes).
		if cr.RawMatch != "" {
			for i := range out {
				if out[i].Name == cr.RawMatch || (i < baseLen && beforeNames[i] == cr.RawMatch) {
					landingIdx = i
					break
				}
			}
		}
		if landingIdx < 0 && cr.Match != nil {
			for i := range out {
				if cr.Match.MatchString(out[i].Name) {
					landingIdx = i
					break
				}
			}
		}
		if landingIdx < 0 {
			continue
		}
		dialer := strings.TrimSpace(cr.Dialer)
		if dialer != "" {
			if _, exists := used[dialer]; !exists {
				if np, ok := oldToNew[dialer]; ok {
					dialer = np
				}
			}
		}
		if dialer == "" {
			continue
		}
		finalName := newName
		if _, exists := used[finalName]; exists {
			suffix := 2
			for {
				cand := newName + "-" + strconv.Itoa(suffix)
				suffix++
				if _, u := used[cand]; !u {
					finalName = cand
					break
				}
			}
		}
		if dialer == finalName {
			continue
		}
		cloned := out[landingIdx]
		cloned.Name = finalName
		cloned.UnderlyingProxy = dialer
		cloned.UnderlyingDropped = false
		cloned.UnderlyingAmbiguous = false
		used[finalName] = struct{}{}
		out = append(out, cloned)
	}

	if opts.Sort {
		sort.SliceStable(out, func(i, j int) bool {
			return naturalLess(out[i].Name, out[j].Name)
		})
	}
	return out
}

func proxyTypeTag(t model.ProxyType) string {
	switch t {
	case model.ProxySS:
		return "[SS]"
	case model.ProxySSR:
		return "[SSR]"
	case model.ProxyVMess:
		return "[VMess]"
	case model.ProxyVLESS:
		return "[VLESS]"
	case model.ProxyTrojan:
		return "[Trojan]"
	case model.ProxyHysteria2:
		return "[HY2]"
	case model.ProxyTUIC:
		return "[TUIC]"
	case model.ProxyAnyTLS:
		return "[AnyTLS]"
	case model.ProxySnell:
		return "[Snell]"
	case model.ProxyWireGuard:
		return "[WG]"
	case model.ProxySSH:
		return "[SSH]"
	case model.ProxyHTTP:
		return "[HTTP]"
	case model.ProxySOCKS5:
		return "[SOCKS5]"
	default:
		return ""
	}
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func naturalLess(a, b string) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		ca, cb := a[i], b[j]
		if isDigit(ca) && isDigit(cb) {
			si, sj := i, j
			for i < len(a) && isDigit(a[i]) {
				i++
			}
			for j < len(b) && isDigit(b[j]) {
				j++
			}
			da := strings.TrimLeft(a[si:i], "0")
			db := strings.TrimLeft(b[sj:j], "0")
			if len(da) != len(db) {
				return len(da) < len(db)
			}
			if da != db {
				return da < db
			}
			continue
		}
		if ca != cb {
			return ca < cb
		}
		i++
		j++
	}
	return i == len(a) && j < len(b)
}
