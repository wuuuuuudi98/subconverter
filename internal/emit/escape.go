package emit

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func hasLineControlChar(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

func anyControlChar(vals ...string) bool {
	for _, s := range vals {
		if hasLineControlChar(s) {
			return true
		}
	}
	return false
}

func anyControlCharMap(m map[string]string) bool {
	for k, v := range m {
		if hasLineControlChar(k) || hasLineControlChar(v) {
			return true
		}
	}
	return false
}

// hasSurgeDelimiter checks for control chars or Surge INI field delimiters
// that cannot safely appear in hostnames, IPs, or endpoints.
func hasSurgeDelimiter(s string) bool {
	return hasLineControlChar(s) || strings.ContainsAny(s, ",=\"() \t;")
}

// hasSurgeWGKeyDelimiter validates WireGuard keys (allowing trailing Base64 '=' padding
// while rejecting Surge INI delimiters or embedded key=val syntax).
func hasSurgeWGKeyDelimiter(s string) bool {
	if hasLineControlChar(s) || strings.ContainsAny(s, ",\"() \t;") {
		return true
	}
	return strings.Contains(strings.TrimRight(s, "="), "=")
}

func cleanInline(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}

func escapeQuoted(s string) string {
	s = cleanInline(s)
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func needsSurgeQuote(s string) bool {
	if s == "" || strings.TrimSpace(s) != s {
		return true
	}
	return strings.ContainsAny(s, ",=\"\\| \t\r\n")
}

func surgeValue(s string) string {
	if needsSurgeQuote(s) {
		return escapeQuoted(s)
	}
	return s
}

func surgePolicyName(s string) string {
	s = cleanInline(s)
	if s == "" {
		s = "unnamed"
	}
	if strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") || strings.ContainsAny(s, `,="\|`+" \t") {
		return escapeQuoted(s)
	}
	return s
}

func surgeParam(key, val string) string {
	return key + "=" + surgeValue(val)
}

func surgeWSHeaders(host string, headers map[string]string) string {
	keys := make([]string, 0, len(headers))
	hasHost := false
	for k := range headers {
		if strings.EqualFold(k, "Host") {
			hasHost = true
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	parts := make([]string, 0, len(keys)+1)
	if host != "" && !hasHost {
		parts = append(parts, "Host:"+cleanInline(host))
	}
	for _, k := range keys {
		parts = append(parts, cleanInline(k)+":"+cleanInline(headers[k]))
	}
	if len(parts) == 0 {
		return ""
	}
	return escapeQuoted(strings.Join(parts, "|"))
}

func surgeHeaderList(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, cleanInline(k)+":"+cleanInline(headers[k]))
	}
	return escapeQuoted(strings.Join(parts, ";"))
}

func surgePortHopping(ports string) string {
	items := strings.Split(ports, ",")
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it = strings.TrimSpace(it); it != "" {
			out = append(out, it)
		}
	}
	return strings.Join(out, ";")
}

func surgeIPVersion(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "ipv4", "v4-only":
		return "v4-only"
	case "ipv6", "v6-only":
		return "v6-only"
	case "ipv4-prefer", "prefer-v4":
		return "prefer-v4"
	case "ipv6-prefer", "prefer-v6":
		return "prefer-v6"
	case "dual":
		return "dual"
	default:
		return ""
	}
}

func surgeClientFingerprint(fp string) string {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "chrome", "edge", "android", "chromium-155":
		return "chromium-155"
	case "safari", "ios", "apple-26":
		return "apple-26"
	case "none":
		return "none"
	default:
		return "auto"
	}
}

func stripCIDR(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}

func joinHostPort(host string, port int) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func joinIntsSlash(vals []int) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, "/")
}

func sanitizeToken(s, fallback string) string {
	s = cleanInline(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return fallback
	}
	return out
}

func dedupName(base string, used map[string]bool) string {
	if base == "" {
		base = "unnamed"
	}
	if !used[base] {
		used[base] = true
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if !used[cand] {
			used[cand] = true
			return cand
		}
	}
}

func defaultNodeName(p model.Proxy, idx int) string {
	if name := cleanInline(p.Name); name != "" {
		return name
	}
	return fmt.Sprintf("node-%d", idx+1)
}

func isSSOBFSPlugin(plugin string) bool {
	switch strings.ToLower(strings.TrimSpace(plugin)) {
	case "obfs", "obfs-local", "simple-obfs":
		return true
	default:
		return false
	}
}

func extractSSOBFS(opts map[string]string) (mode, host, uri string) {
	mode = strings.ToLower(strings.TrimSpace(firstNonEmpty(opts["mode"], opts["obfs"])))
	host = firstNonEmpty(opts["host"], opts["obfs-host"])
	uri = firstNonEmpty(opts["uri"], opts["obfs-uri"], opts["path"])
	return mode, host, uri
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// resolveProxyChains validates and rewrites intra-batch UnderlyingProxy references to a fixed point.
func resolveProxyChains[T any](
	cands []T,
	inputNames map[string]int,
	origName func(T) string,
	finalName func(T) string,
	underlying func(T) string,
	rewrite func(*T, string),
	rep *report.Report,
) []T {
	for {
		exportedByOrig := make(map[string][]string, len(cands))
		exportedFinal := make(map[string]bool, len(cands))
		for _, c := range cands {
			exportedByOrig[origName(c)] = append(exportedByOrig[origName(c)], finalName(c))
			exportedFinal[finalName(c)] = true
		}
		changed := false
		kept := make([]T, 0, len(cands))
		for _, c := range cands {
			up := underlying(c)
			if up == "" || inputNames[up] == 0 {
				kept = append(kept, c)
				continue
			}
			finals := exportedByOrig[up]
			switch {
			case len(finals) == 1:
				if finals[0] != up {
					rewrite(&c, finals[0])
				}
				kept = append(kept, c)
			case len(finals) > 1:
				rep.AddSkip("underlying_proxy_ambiguous")
				changed = true
			case exportedFinal[up]:
				kept = append(kept, c)
			default:
				rep.AddSkip("underlying_proxy_missing")
				changed = true
			}
		}
		cands = kept
		if !changed {
			return cands
		}
	}
}
