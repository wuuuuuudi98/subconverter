package parser

import (
	"encoding/base64"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"subconverter/internal/model"
)

type ParseResult struct {
	Nodes    []model.Proxy
	BadLines int
}

type kv struct {
	k, v string
	m    kvs
}
type kvs []kv

func (r *ParseResult) add(p model.Proxy, valid bool) {
	if !valid {
		r.BadLines++
	} else if p.Type != "" {
		r.Nodes = append(r.Nodes, p)
	}
}

func (s kvs) find(keys ...string) *kv {
	for _, key := range keys {
		for i := range s {
			if s[i].k == key {
				return &s[i]
			}
		}
	}
	return nil
}

func (s kvs) str(keys ...string) string {
	if e := s.find(keys...); e != nil {
		return e.v
	}
	return ""
}

func (s kvs) sub(keys ...string) kvs {
	if e := s.find(keys...); e != nil {
		return e.m
	}
	return nil
}

func (s kvs) intVal(keys ...string) int {
	for _, key := range keys {
		if value := s.str(key); value != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
				return n
			}
		}
	}
	return 0
}

func (s kvs) boolVal(keys ...string) (bool, bool) {
	for _, key := range keys {
		if b, ok := parseBool(s.str(key)); ok {
			return b, true
		}
	}
	return false, false
}

func (s kvs) boolean(keys ...string) bool {
	b, _ := s.boolVal(keys...)
	return b
}

func (s kvs) boolPtr(keys ...string) *bool {
	if b, ok := s.boolVal(keys...); ok {
		return model.BoolPtr(b)
	}
	return nil
}

func (s kvs) strMap() map[string]string {
	if len(s) == 0 {
		return nil
	}
	out := make(map[string]string, len(s))
	for _, e := range s {
		out[e.k] = e.v
	}
	return out
}

func (s kvs) strs(key string) []string {
	var out []string
	if e := s.find(key); e != nil {
		if e.m == nil {
			if v := strings.TrimSpace(e.v); v != "" {
				return []string{v}
			}
		}
		for _, item := range e.m {
			if v := strings.TrimSpace(item.v); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

func (s kvs) ints(key string) []int {
	var out []int
	for _, it := range s.sub(key) {
		if n, err := strconv.Atoi(strings.TrimSpace(it.v)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

var knownSchemes = map[string]bool{
	"ss": true, "ssr": true, "vmess": true, "vless": true, "trojan": true, "anytls": true, "hysteria2": true, "hy2": true,
	"tuic": true, "socks": true, "socks5": true, "socks5-tls": true, "http": true, "https": true, "snell": true, "wireguard": true, "wg": true,
}

func nextLine(s string) (line, rest string) { return nextSep(s, '\n') }

func nextSep(s string, sep byte) (part, rest string) {
	if i := strings.IndexByte(s, sep); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

func linkScheme(line string) (string, bool) {
	idx := strings.Index(line, "://")
	if idx <= 0 {
		return "", false
	}
	s := strings.ToLower(strings.TrimSpace(line[:idx]))
	return s, knownSchemes[s]
}

func isKnownLink(line string) bool { _, ok := linkScheme(line); return ok }

func ParseLink(link string) (model.Proxy, bool) {
	link = strings.TrimSpace(link)
	s, ok := linkScheme(link)
	if !ok {
		return model.Proxy{}, false
	}
	return parseKnownLink(link, s)
}

func parseKnownLink(link, scheme string) (model.Proxy, bool) {
	switch scheme {
	case "ss":
		return parseSS(link)
	case "ssr":
		return parseSSR(link)
	case "vmess":
		return parseVMess(link)
	default:
		return parseOtherURI(link, scheme)
	}
}

func trimSubscription(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(s), "\uFEFF"))
}

func ParseSubscription(raw string) ParseResult {
	s := trimSubscription(raw)
	if res, ok := parseSubscriptionText(s); ok {
		return res
	}
	if decoded, ok := decodeBase64(s); ok {
		decoded = trimSubscription(decoded)
		if res, ok := parseSubscriptionText(decoded); ok {
			return res
		}
		if res, found := parseLines(decoded); found {
			return res
		}
	}
	res, _ := parseLines(s)
	return res
}

func parseSubscriptionText(s string) (ParseResult, bool) {
	if !strings.ContainsAny(s, "\r\n") {
		if len(s) >= 6 && strings.EqualFold(s[:6], "ssd://") {
			return parseSSD(s)
		}
		if scheme, ok := linkScheme(s); ok {
			var res ParseResult
			res.add(parseKnownLink(s, scheme))
			return res, true
		}
	}
	for _, fn := range []func(string) (ParseResult, bool){parseSingBox, parseSIP008, parseClashYAML, parseQuanX, parseLoon, parseSurge} {
		if res, ok := fn(s); ok {
			return res, true
		}
	}
	return ParseResult{}, false
}

func parseLines(text string) (ParseResult, bool) {
	var res ParseResult
	found := false
	for rest := text; rest != ""; {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "STATUS=") || strings.HasPrefix(line, "REMARKS=") {
			continue
		}
		if scheme, ok := linkScheme(line); ok {
			found = true
			res.add(parseKnownLink(line, scheme))
		} else {
			res.BadLines++
		}
	}
	return res, found
}

func decodeBase64(s string) (string, bool) {
	b, ok := decodeBase64Bytes(s)
	return string(b), ok && utf8.Valid(b)
}

func decodeBase64Bytes(s string) ([]byte, bool) {
	if strings.ContainsAny(s, " \t\r\n") {
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if c := s[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				b.WriteByte(c)
			}
		}
		s = b.String()
	}
	compact := strings.TrimRight(s, "=")
	if compact == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if out, err := enc.DecodeString(compact); err == nil {
			return out, true
		}
	}
	return nil, false
}

func parseBool(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true, true
	case "0", "false", "no":
		return false, true
	}
	return false, false
}

func parsePort(s string) (int, bool) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	return p, err == nil && validPort(p)
}

func parseHostPort(hostport string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(hostport))
	if err != nil || host == "" {
		return "", 0, false
	}
	port, ok := parsePort(portStr)
	return host, port, ok
}

func splitCSV(s string) []string {
	var out []string
	for rest := s; rest != ""; {
		var part string
		part, rest = nextSep(rest, ',')
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func setStr(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

func atoiDef(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
		return n
	}
	return def
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func boolValue(s string) *bool {
	if b, ok := parseBool(s); ok {
		return model.BoolPtr(b)
	}
	return nil
}

type delimiterMode uint8

const (
	surgeAssignment delimiterMode = iota
	surgeList
	yamlKey
	yamlFlow
	sipPlugin
)

// delimiterIndex scans one field and reports whether its quotes and brackets close.
func delimiterIndex(s string, sep byte, mode delimiterMode) (int, bool) {
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (mode == sipPlugin || quote == '"' || (mode == yamlFlow && quote != 0)) {
			i++
			if i == len(s) {
				return -1, false
			}
			continue
		}
		if quote != 0 {
			if c == quote {
				if mode == yamlFlow && c == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
				} else {
					quote = 0
				}
			}
			continue
		}
		if c == sep && depth == 0 {
			return i, true
		}
		switch c {
		case '"', '\'':
			if mode != sipPlugin && (c == '"' || mode == yamlFlow || mode == yamlKey) {
				quote = c
			}
		case '(', '{', '[':
			if (mode == surgeList && c == '(') || (mode == yamlFlow && c != '(') {
				depth++
			}
		case ')', '}', ']':
			if (mode == surgeList && c == ')') || (mode == yamlFlow && c != ')') {
				depth--
				if depth < 0 {
					return -1, false
				}
			}
		}
	}
	return -1, quote == 0 && depth == 0
}

func cutQuoted(s string, sep byte, mode delimiterMode) (string, string, bool) {
	if i, _ := delimiterIndex(s, sep, mode); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

func splitDelim(s string, sep byte, mode delimiterMode, out []string) (int, bool) {
	n := 0
	for s != "" {
		i, ok := delimiterIndex(s, sep, mode)
		if !ok {
			return 0, false
		}
		part := s
		s = ""
		if i >= 0 {
			part, s = part[:i], part[i+1:]
		}
		if mode != sipPlugin {
			part = strings.TrimSpace(part)
		}
		if part != "" {
			if n == len(out) {
				return 0, false
			}
			out[n] = part
			n++
		}
	}
	return n, true
}

func unquote(s string, mode delimiterMode) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != s[len(s)-1] {
		return s
	}
	inner := s[1 : len(s)-1]
	switch {
	case s[0] == '\'' && mode == yamlFlow:
		return strings.ReplaceAll(inner, "''", "'")
	case s[0] == '"' && mode != yamlFlow:
		return strings.ReplaceAll(strings.ReplaceAll(inner, "\\\"", "\""), "\\\\", "\\")
	case s[0] == '"':
		return unescapeField(inner, true)
	}
	return s
}

func unescapeField(s string, yamlEscapes bool) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			i++
			c = s[i]
			if yamlEscapes {
				switch c {
				case 'n':
					c = '\n'
				case 't':
					c = '\t'
				case 'r':
					c = '\r'
				}
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}
