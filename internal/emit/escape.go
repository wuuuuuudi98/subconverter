package emit

import (
	"fmt"
	"math"
	"net"
	"sort"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

type condReason struct {
	bad    bool
	reason string
}

func checkReason(checks ...condReason) string {
	for _, c := range checks {
		if c.bad {
			return c.reason
		}
	}
	return ""
}

func orDefault[T any](p *T) *T {
	if p != nil {
		return p
	}
	return new(T)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func hasUnicodeLineBreak(s string) bool {
	return strings.ContainsAny(s, "\u0085\u2028\u2029")
}

func hasLineControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] == 127 {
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

func hasSurgeDelimiter(s string) bool {
	return hasLineControlChar(s) || strings.ContainsAny(s, ",=\"() \t;")
}

func hasSurgeWGKeyDelimiter(s string) bool {
	return hasLineControlChar(s) || strings.ContainsAny(s, ",\"() \t;") || strings.Contains(strings.TrimRight(s, "="), "=")
}

func splitCSVFields(s string) []string {
	var out []string
	var cur strings.Builder
	inQ := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQ {
			if c == '"' {
				if i+1 < len(s) && s[i+1] == '"' {
					cur.WriteByte('"')
					i++
					continue
				}
				inQ = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"':
			if strings.TrimSpace(cur.String()) == "" {
				inQ = true
				continue
			}
			cur.WriteByte(c)
		case ',':
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, strings.TrimSpace(cur.String()))
	return out
}

var inlineLineBreakReplacer = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "\u0085", " ", "\u2028", " ", "\u2029", " ")

func cleanInline(s string) string {
	if strings.IndexAny(s, "\r\n") >= 0 || hasUnicodeLineBreak(s) {
		s = inlineLineBreakReplacer.Replace(s)
	}
	return strings.TrimSpace(s)
}

func escapeQuoted(s string) string {
	if strings.IndexAny(s, `\"\r`+"\n") < 0 && !hasUnicodeLineBreak(s) {
		return `"` + s + `"`
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\r', '\n', '\u0085', '\u2028', '\u2029':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func surgeValue(s string) string {
	if s == "" || s[0] <= ' ' || s[len(s)-1] <= ' ' || strings.ContainsAny(s, ",=\"\\| \t\r\n") || hasUnicodeLineBreak(s) {
		return escapeQuoted(s)
	}
	return s
}

func surgePolicyName(s string) string {
	if s = cleanInline(s); s == "" {
		return "unnamed"
	}
	if s[0] == '#' || s[0] == ';' || strings.ContainsAny(s, ",=\"\\| \t") {
		return escapeQuoted(s)
	}
	return s
}

func surgeParam(key, val string) string { return key + "=" + surgeValue(val) }

func surgeHeadersString(headers map[string]string, sep string) string {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(headers[k])
	}
	return b.String()
}

func surgeWSHeaders(host string, headers map[string]string) string {
	if len(headers) == 0 {
		if host == "" {
			return ""
		}
		return escapeQuoted("Host:" + cleanInline(host))
	}
	s := surgeHeadersString(headers, "|")
	if host != "" {
		hasHost := false
		for k := range headers {
			if strings.EqualFold(k, "Host") {
				hasHost = true
				break
			}
		}
		if !hasHost {
			s = "Host:" + cleanInline(host) + "|" + s
		}
	}
	return escapeQuoted(s)
}

func hasPipeHeader(headers map[string]string) bool {
	for k, v := range headers {
		if strings.Contains(k, "|") || strings.Contains(v, "|") {
			return true
		}
	}
	return false
}

func surgePortHopping(ports string) string {
	if ports == "" {
		return ""
	}
	items := strings.Split(ports, ",")
	out := items[:0]
	for _, it := range items {
		if it = strings.TrimSpace(it); it != "" {
			out = append(out, it)
		}
	}
	return strings.Join(out, ";")
}

type stringMap map[string]string

func (m stringMap) get(v string) string { return m[strings.ToLower(strings.TrimSpace(v))] }

var surgeIPVersions = stringMap{
	"ipv4": "v4-only", "v4-only": "v4-only", "ipv6": "v6-only", "v6-only": "v6-only",
	"ipv4-prefer": "prefer-v4", "prefer-v4": "prefer-v4", "ipv6-prefer": "prefer-v6", "prefer-v6": "prefer-v6", "dual": "dual",
}

var surgeFingerprints = stringMap{
	"chrome": "chromium-155", "edge": "chromium-155", "android": "chromium-155", "chromium-155": "chromium-155",
	"safari": "apple-26", "ios": "apple-26", "apple-26": "apple-26", "none": "none",
}

func stripCIDR(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i >= 0 {
		return s[:i]
	}
	return s
}

func joinHostPort(host string, port int) string {
	return net.JoinHostPort(strings.Trim(strings.TrimSpace(host), "[]"), strconv.Itoa(port))
}

func joinIntsSlash(vals []int) string {
	var b strings.Builder
	for i, v := range vals {
		if i > 0 {
			b.WriteByte('/')
		}
		b.WriteString(strconv.Itoa(v))
	}
	return b.String()
}

func sanitizeToken(s, fallback string) string {
	var b strings.Builder
	for _, r := range cleanInline(s) {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return firstNonEmpty(strings.Trim(b.String(), "-."), fallback)
}

type nameDeduper struct {
	used map[string]struct{}
	next map[string]int
}

func newNameDeduper(n int) *nameDeduper {
	return &nameDeduper{make(map[string]struct{}, n), make(map[string]int)}
}

func (d *nameDeduper) dedup(base string) string {
	if base == "" {
		base = "unnamed"
	}
	if _, ok := d.used[base]; !ok {
		d.used[base] = struct{}{}
		return base
	}
	for suffix := max(d.next[base], 2); ; suffix++ {
		if cand := base + "-" + strconv.Itoa(suffix); func() bool { _, ok := d.used[cand]; return !ok }() {
			d.used[cand], d.next[base] = struct{}{}, suffix+1
			return cand
		}
	}
}

func defaultNodeName(p model.Proxy, idx int) string {
	if name := cleanInline(p.Name); name != "" {
		return name
	}
	return "node-" + strconv.Itoa(idx+1)
}

func isSSOBFSPlugin(plugin string) bool {
	switch strings.ToLower(strings.TrimSpace(plugin)) {
	case "obfs", "obfs-local", "simple-obfs":
		return true
	}
	return false
}

func extractSSOBFS(opts map[string]string) (mode, host, uri string) {
	return strings.ToLower(strings.TrimSpace(firstNonEmpty(opts["mode"], opts["obfs"]))),
		firstNonEmpty(opts["host"], opts["obfs-host"]), firstNonEmpty(opts["uri"], opts["obfs-uri"], opts["path"])
}

func checkServerPort(n model.Proxy, allowMultiWG bool) string {
	if allowMultiWG && n.Type == model.ProxyWireGuard && n.WireGuard != nil && len(n.WireGuard.Peers) > 0 {
		for _, p := range n.WireGuard.Peers {
			if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
				return "invalid_port"
			}
		}
		return ""
	}
	if strings.TrimSpace(n.Server) == "" {
		return "missing_server"
	}
	if !n.ValidPort() {
		return "invalid_port"
	}
	return ""
}

func checkCredentials(n model.Proxy) string {
	switch n.Type {
	case model.ProxySS:
		if n.SS == nil || n.SS.Cipher == "" {
			return "missing_cipher"
		}
	case model.ProxySSR:
		if n.SSR == nil || strings.TrimSpace(n.SSR.Cipher) == "" {
			return "missing_cipher"
		}
	case model.ProxyVMess:
		if n.VMess == nil || strings.TrimSpace(n.VMess.UUID) == "" {
			return "missing_uuid"
		}
	case model.ProxyVLESS:
		if n.VLESS == nil || strings.TrimSpace(n.VLESS.UUID) == "" {
			return "missing_uuid"
		}
	case model.ProxyTrojan:
		if n.Trojan == nil || n.Trojan.Password == "" {
			return "missing_password"
		}
	case model.ProxySnell:
		if n.Snell == nil || n.Snell.PSK == "" {
			return "missing_psk"
		}
	case model.ProxyHysteria2:
		if n.Hysteria2 == nil || n.Hysteria2.Password == "" {
			return "missing_password"
		}
	case model.ProxyAnyTLS:
		if n.AnyTLS == nil || n.AnyTLS.Password == "" {
			return "missing_password"
		}
	case model.ProxyWireGuard:
		if n.WireGuard == nil || n.WireGuard.PrivateKey == "" {
			return "missing_private_key"
		}
	case model.ProxySSH:
		if n.SSH == nil || n.SSH.Username == "" {
			return "missing_username"
		}
	}
	return ""
}

type sArgs struct {
	args []string
	deg  []string
}

func (s *sArgs) raw(vals ...string) *sArgs  { s.args = append(s.args, vals...); return s }
func (s *sArgs) d(reasons ...string) *sArgs { s.deg = append(s.deg, reasons...); return s }
func (s *sArgs) param(k, v string) *sArgs   { s.args = append(s.args, surgeParam(k, v)); return s }
func (s *sArgs) optParam(k, v string) *sArgs {
	if v != "" {
		s.param(k, v)
	}
	return s
}
func (s *sArgs) opt(kvs ...string) *sArgs {
	for i := 0; i+1 < len(kvs); i += 2 {
		s.optParam(kvs[i], kvs[i+1])
	}
	return s
}
func (s *sArgs) flag(k string, v *bool) *sArgs {
	if v != nil {
		s.raw(k + "=" + strconv.FormatBool(*v))
	}
	return s
}
func (s *sArgs) dOpt(checks ...condReason) *sArgs {
	for _, c := range checks {
		if c.bad {
			s.deg = append(s.deg, c.reason)
		}
	}
	return s
}

const yamlSpaces = "                        "

type yW struct {
	out *strings.Builder
	ind int
}

func writeYAMLScalar(b *strings.Builder, s string) {
	if !needsYAMLQuotes(s) {
		b.WriteString(s)
		return
	}
	const hexDigits = "0123456789ABCDEF"
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			switch {
			case r < 0x20 || (r >= 0x7f && r <= 0x9f):
				b.WriteString(`\x`)
				b.WriteByte(hexDigits[byte(r)>>4])
				b.WriteByte(hexDigits[byte(r)&15])
			case r == 0x2028 || r == 0x2029 || r == 0xfeff || r == 0xfffe || r == 0xffff:
				b.WriteString(`\u`)
				b.WriteByte(hexDigits[byte(r>>12)&15])
				b.WriteByte(hexDigits[byte(r>>8)&15])
				b.WriteByte(hexDigits[byte(r>>4)&15])
				b.WriteByte(hexDigits[byte(r)&15])
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

func hasYAMLNonPrintableRune(s string) bool {
	for _, r := range s {
		if (r >= 0x80 && r <= 0x9f) || r == 0x2028 || r == 0x2029 || r == 0xfeff || r == 0xfffe || r == 0xffff {
			return true
		}
	}
	return false
}

func needsYAMLQuotes(s string) bool {
	if s == "" || s[0] <= ' ' || s[len(s)-1] <= ' ' {
		return true
	}
	switch s[0] {
	case '-', '?', ':', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`':
		return true
	}
	if hasYAMLNonPrintableRune(s) {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 32 || c == 127 || c == ',' || c == '[' || c == ']' || c == '{' || c == '}' {
			return true
		}
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			return true
		}
		if c == '#' && i > 0 && s[i-1] == ' ' {
			return true
		}
	}
	if len(s) <= 5 {
		for _, kw := range [...]string{"null", "~", "true", "false", "yes", "no", "on", "off", "y", "n", ".nan", ".inf", "+.inf", "-.inf"} {
			if len(s) == len(kw) && strings.EqualFold(s, kw) {
				return true
			}
		}
	}
	if len(s) >= 10 && s[4] == '-' && s[7] == '-' && s[0] >= '0' && s[0] <= '9' {
		return true
	}
	if c := s[0]; (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.' {
		return looksNumeric(s)
	}
	return false
}

func looksNumeric(s string) bool {
	t := s
	if s[0] == '+' || s[0] == '-' {
		t = s[1:]
	}
	if t == "" {
		return false
	}
	if len(t) > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X') {
		_, err := strconv.ParseUint(t, 0, 64)
		return err == nil
	}
	digits, dot, exp := 0, false, false
	for i := 0; i < len(t); i++ {
		switch c := t[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c == '.' && !dot && !exp:
			dot = true
		case (c == 'e' || c == 'E') && digits > 0 && !exp:
			exp, digits = true, 0
			if i+1 < len(t) && (t[i+1] == '+' || t[i+1] == '-') {
				i++
			}
		default:
			return false
		}
	}
	return digits > 0
}

func (w yW) key(k string) {
	if w.ind <= len(yamlSpaces) {
		w.out.WriteString(yamlSpaces[:w.ind])
	} else {
		w.out.WriteString(strings.Repeat(" ", w.ind))
	}
	writeYAMLScalar(w.out, k)
	w.out.WriteByte(':')
}

func (w yW) s(k, v string) yW {
	w.key(k)
	w.out.WriteByte(' ')
	writeYAMLScalar(w.out, v)
	w.out.WriteByte('\n')
	return w
}
func (w yW) i(k string, v int) yW {
	w.key(k)
	w.out.WriteByte(' ')
	var buf [20]byte
	w.out.Write(strconv.AppendInt(buf[:0], int64(v), 10))
	w.out.WriteByte('\n')
	return w
}
func (w yW) b(k string, v bool) yW {
	w.key(k)
	if v {
		w.out.WriteString(" true\n")
	} else {
		w.out.WriteString(" false\n")
	}
	return w
}
func (w yW) kv(kvs ...string) yW {
	for i := 0; i+1 < len(kvs); i += 2 {
		w.s(kvs[i], kvs[i+1])
	}
	return w
}
func (w yW) opt(kvs ...string) yW {
	for i := 0; i+1 < len(kvs); i += 2 {
		if kvs[i+1] != "" {
			w.s(kvs[i], kvs[i+1])
		}
	}
	return w
}
func (w yW) iOpt(k string, v int) yW {
	if v != 0 {
		w.i(k, v)
	}
	return w
}
func (w yW) bp(k string, v *bool) yW {
	if v != nil {
		w.b(k, *v)
	}
	return w
}
func (w yW) list(k string, items []string) yW {
	if len(items) == 0 {
		return w
	}
	w.key(k)
	w.out.WriteString(" [")
	for i, s := range items {
		if i > 0 {
			w.out.WriteString(", ")
		}
		writeYAMLScalar(w.out, s)
	}
	w.out.WriteString("]\n")
	return w
}
func (w yW) intList(k string, items []int) yW {
	if len(items) == 0 {
		return w
	}
	w.key(k)
	w.out.WriteString(" [")
	var buf [20]byte
	for i, v := range items {
		if i > 0 {
			w.out.WriteString(", ")
		}
		w.out.Write(strconv.AppendInt(buf[:0], int64(v), 10))
	}
	w.out.WriteString("]\n")
	return w
}
func (w yW) smap(k string, m map[string]string) yW {
	if len(m) == 0 {
		return w
	}
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	w.key(k)
	w.out.WriteString(" {")
	for i, key := range keys {
		if i > 0 {
			w.out.WriteString(", ")
		}
		writeYAMLScalar(w.out, key)
		w.out.WriteString(": ")
		writeYAMLScalar(w.out, m[key])
	}
	w.out.WriteString("}\n")
	return w
}
func (w yW) amap(k string, m map[string]any) yW {
	w.key(k)
	if len(m) == 0 {
		w.out.WriteString(" {}\n")
		return w
	}
	w.out.WriteByte('\n')
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	cw := yW{w.out, w.ind + 2}
	for _, key := range keys {
		switch x := m[key].(type) {
		case map[string]any:
			cw.amap(key, x)
		case string:
			cw.s(key, x)
		case []string:
			cw.list(key, x)
		case bool:
			cw.b(key, x)
		case int:
			cw.i(key, x)
		case float64:
			cw.s(key, strconv.FormatFloat(x, 'g', -1, 64))
		case float32:
			cw.s(key, strconv.FormatFloat(float64(x), 'g', -1, 32))
		case nil:
			cw.s(key, "null")
		default:
			cw.s(key, fmt.Sprint(x))
		}
	}
	return w
}

func validAWGValue(v any) bool {
	switch x := v.(type) {
	case nil, bool, string, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, []string:
		return true
	case float32:
		return !math.IsInf(float64(x), 0) && !math.IsNaN(float64(x))
	case float64:
		return !math.IsInf(x, 0) && !math.IsNaN(x)
	case []any:
		for _, item := range x {
			if !validAWGValue(item) {
				return false
			}
		}
		return true
	case map[string]any:
		seen := make(map[string]struct{}, len(x))
		for k, item := range x {
			nk := k
			if n, err := strconv.ParseInt(k, 0, 64); err == nil {
				nk = strconv.FormatInt(n, 10)
			} else if u, err := strconv.ParseUint(k, 0, 64); err == nil {
				nk = strconv.FormatUint(u, 10)
			}
			if _, dup := seen[nk]; dup || !validAWGValue(item) {
				return false
			}
			seen[nk] = struct{}{}
		}
		return true
	}
	return false
}

type chainKey struct {
	src  int
	name string
}
type chainEntry struct {
	idx, src   int
	orig, name string
	up         string
}

func buildInputKeys(nodes []model.Proxy) map[chainKey]bool {
	m := make(map[chainKey]bool, len(nodes))
	for i, p := range nodes {
		m[chainKey{p.SourceID, defaultNodeName(p, i)}] = true
	}
	return m
}

func hasChainFlag(p model.Proxy) bool {
	return p.UnderlyingProxy != "" || p.UnderlyingDropped || p.UnderlyingAmbiguous
}

func chainFlagReason(p model.Proxy) string {
	return checkReason(condReason{p.UnderlyingAmbiguous, "underlying_proxy_ambiguous"}, condReason{p.UnderlyingDropped, "underlying_proxy_missing"})
}

func resolveChains(entries []chainEntry, inputKeys map[chainKey]bool, reasonsIn []string, rep *report.Report) []chainEntry {
	n := len(entries)
	if n == 0 {
		return entries
	}
	nextIdx, head, nextRev := make([]int, n), make([]int, n), make([]int, n)
	alive, reasons := make([]bool, n), make([]string, n)
	byOrig := make(map[chainKey][]int, n)
	for i, e := range entries {
		nextIdx[i], head[i], nextRev[i], alive[i] = -1, -1, -1, true
		k := chainKey{e.src, e.orig}
		byOrig[k] = append(byOrig[k], i)
	}
	queue := make([]int, 0, n)
	drop := func(i int, r string) {
		if alive[i] {
			alive[i], reasons[i] = false, r
			queue = append(queue, i)
		}
	}
	for i, e := range entries {
		if reasonsIn[i] != "" {
			drop(i, reasonsIn[i])
			continue
		}
		if e.up == "" || !inputKeys[chainKey{e.src, e.up}] {
			continue
		}
		switch targets := byOrig[chainKey{e.src, e.up}]; len(targets) {
		case 1:
			nextIdx[i] = targets[0]
		case 0:
			drop(i, "underlying_proxy_missing")
		default:
			drop(i, "underlying_proxy_ambiguous")
		}
	}
	for i, t := range nextIdx {
		if t >= 0 {
			nextRev[i], head[t] = head[t], i
		}
	}
	for qh := 0; qh < len(queue); qh++ {
		for d := head[queue[qh]]; d >= 0; d = nextRev[d] {
			drop(d, "underlying_proxy_missing")
		}
	}
	memo := make([]uint8, n)
	path := make([]int, 0, 64)
	for i := 0; i < n; i++ {
		if !alive[i] || memo[i] != 0 {
			continue
		}
		path = path[:0]
		v := i
		for v >= 0 && alive[v] && memo[v] == 0 {
			memo[v] = 3
			path = append(path, v)
			v = nextIdx[v]
		}
		res := uint8(1)
		if v >= 0 && alive[v] && (memo[v] == 3 || memo[v] == 2) {
			res = 2
		}
		for _, u := range path {
			memo[u] = res
		}
	}
	out := make([]chainEntry, 0, n)
	for i := range entries {
		if alive[i] && memo[i] == 1 {
			if up := nextIdx[i]; up >= 0 && alive[up] {
				entries[i].up = entries[up].name
			}
			out = append(out, entries[i])
			continue
		}
		rep.AddSkip(firstNonEmpty(reasons[i], "underlying_proxy_cycle"))
	}
	return out
}
