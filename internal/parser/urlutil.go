package parser

import (
	"encoding/base64"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"subconverter/internal/model"
)

func decodeBase64(s string) (string, bool) {
	b, ok := decodeBase64Bytes(s)
	if !ok || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func decodeBase64Bytes(s string) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if compact == "" {
		return nil, false
	}
	compact = strings.TrimRight(compact, "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(compact); err == nil {
			return b, true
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
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func parseHostPort(hostport string) (string, int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(hostport))
	if err != nil || host == "" {
		return "", 0, false
	}
	port, ok := parsePort(portStr)
	if !ok {
		return "", 0, false
	}
	return host, port, true
}

func unescapeOnce(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeOBFSOpts(opts map[string]string) map[string]string {
	out := make(map[string]string, len(opts))
	for k, v := range opts {
		out[k] = v
	}
	for oldKey, newKey := range map[string]string{"obfs": "mode", "obfs-host": "host", "obfs-uri": "uri"} {
		if v, ok := out[oldKey]; ok {
			if _, has := out[newKey]; !has {
				out[newKey] = v
			}
			delete(out, oldKey)
		}
	}
	return out
}

func firstQuery(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := q.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func setBoolPtr(q url.Values, keys []string, dst **bool) {
	v := firstQuery(q, keys...)
	if v == "" {
		return
	}
	if b, ok := parseBool(v); ok {
		*dst = model.BoolPtr(b)
	}
}

func applyCommonQuery(p *model.Proxy, q url.Values) {
	setBoolPtr(q, []string{"udp"}, &p.UDP)
	setBoolPtr(q, []string{"tfo"}, &p.TFO)
}

func applyTransportQuery(t *model.TransportConfig, q url.Values) {
	if n := q.Get("type"); n != "" {
		t.Network = strings.ToLower(n)
	}
	if p := q.Get("path"); p != "" {
		t.Path = p
	}
	if h := q.Get("host"); h != "" {
		t.Host = h
		if t.Headers == nil {
			t.Headers = map[string]string{}
		}
		if _, exists := t.Headers["Host"]; !exists {
			t.Headers["Host"] = h
		}
	}
}

func applyTLSQuery(t *model.TLSConfig, q url.Values, insecureKeys ...string) {
	if sni := firstQuery(q, "sni", "servername"); sni != "" {
		t.SNI = sni
	}
	for _, k := range insecureKeys {
		if v := q.Get(k); v != "" {
			if b, ok := parseBool(v); ok {
				t.SkipCertVerify = model.BoolPtr(b)
			}
		}
	}
	if alpn := q.Get("alpn"); alpn != "" {
		t.ALPN = splitCSV(alpn)
	}
	if fp := q.Get("fp"); fp != "" {
		t.ClientFingerprint = fp
	}
	if pin := firstQuery(q, "pinSHA256", "pcs"); pin != "" {
		t.Fingerprint = pin
	}
	if ech := q.Get("ech"); ech != "" {
		t.ECH = &model.ECHConfig{Enable: true, Config: ech}
	}
}

func fragmentName(raw string) string {
	idx := strings.IndexByte(raw, '#')
	if idx < 0 {
		return ""
	}
	return unescapeOnce(raw[idx+1:])
}
