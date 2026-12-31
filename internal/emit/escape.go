package emit

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

func hasLineControlChar(s string) bool {
	for _, r := range s {
		if r < 32 || r == 127 {
			return true
		}
	}
	return false
}

// hasSurgeDelimiter checks for control chars or Surge INI field delimiters
// that cannot safely appear in hostnames, IPs, or endpoints.
func hasSurgeDelimiter(s string) bool {
	if hasLineControlChar(s) {
		return true
	}
	return strings.ContainsAny(s, ",=\"() \t;")
}

// hasSurgeWGKeyDelimiter validates WireGuard keys (allowing standard trailing Base64 '=' padding
// while rejecting Surge INI delimiters or embedded key=val syntax).
func hasSurgeWGKeyDelimiter(s string) bool {
	if hasLineControlChar(s) {
		return true
	}
	if strings.ContainsAny(s, ",\"() \t;") {
		return true
	}
	return strings.Contains(strings.TrimRight(s, "="), "=")
}

// normalizeWGKeyBase64 converts 64-char hex WireGuard keys into standard 44-char base64.
func normalizeWGKeyBase64(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) == 64 {
		if b, err := hex.DecodeString(trimmed); err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	return trimmed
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
		it = strings.TrimSpace(it)
		if it != "" {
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

func surgeEndpoint(host string, port int) string {
	host = strings.TrimSpace(host)
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return netJoinHostPort(host, port)
}

func netJoinHostPort(host string, port int) string {
	return host + ":" + strconv.Itoa(port)
}

func formatBool(b bool) string {
	return strconv.FormatBool(b)
}

func joinIntsSlash(vals []int) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, "/")
}

func sanitizeToken(s string, fallback string) string {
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
	name := cleanInline(p.Name)
	if name == "" {
		return fmt.Sprintf("node-%d", idx+1)
	}
	return name
}
