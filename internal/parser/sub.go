package parser

import (
	"strings"

	"subconverter/internal/model"
)

type ParseResult struct {
	Nodes    []model.Proxy
	BadLines int
}

var knownSchemes = map[string]bool{
	"ss":         true,
	"ssr":        true,
	"vmess":      true,
	"vless":      true,
	"trojan":     true,
	"anytls":     true,
	"hysteria2":  true,
	"hy2":        true,
	"tuic":       true,
	"socks":      true,
	"socks5":     true,
	"socks5-tls": true,
	"http":       true,
	"https":      true,
	"snell":      true,
	"wireguard":  true,
	"wg":         true,
}

func linkScheme(line string) (string, bool) {
	idx := strings.Index(line, "://")
	if idx <= 0 {
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(line[:idx])), true
}

func isKnownLink(line string) bool {
	scheme, ok := linkScheme(line)
	return ok && knownSchemes[scheme]
}

func ParseLink(link string) (model.Proxy, bool) {
	link = strings.TrimSpace(link)
	scheme, ok := linkScheme(link)
	if !ok || !knownSchemes[scheme] {
		return model.Proxy{}, false
	}
	switch scheme {
	case "ss":
		return parseSS(link)
	case "ssr":
		return parseSSR(link)
	case "vmess":
		return parseVMess(link)
	case "vless":
		return parseVLESS(link)
	case "trojan":
		return parseTrojan(link)
	case "anytls":
		return parseAnyTLS(link)
	case "hysteria2", "hy2":
		return parseHysteria2(link)
	case "tuic":
		return parseTUIC(link)
	case "socks", "socks5", "socks5-tls":
		return parseSOCKS(link)
	case "http", "https":
		return parseHTTPProxy(link)
	case "snell":
		return parseSnell(link)
	case "wireguard", "wg":
		return parseWireGuard(link)
	}
	return model.Proxy{}, false
}

func ParseSubscription(raw string) ParseResult {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "\uFEFF"))
	if s == "" {
		return ParseResult{}
	}

	if res, ok := parseSubscriptionText(s, true); ok {
		return res
	}
	return parseLines(s)
}

func parseSubscriptionText(s string, allowBase64 bool) (ParseResult, bool) {
	if !strings.ContainsAny(s, "\r\n") {
		if strings.HasPrefix(strings.ToLower(s), "ssd://") {
			return parseSSD(s)
		}
		if isKnownLink(s) {
			if p, ok := ParseLink(s); ok {
				return ParseResult{Nodes: []model.Proxy{p}}, true
			}
			return ParseResult{BadLines: 1}, true
		}
	}

	if res, ok := parseSIP008(s); ok {
		return res, true
	}

	if res, ok := parseClashYAML(s); ok {
		return res, true
	}

	if res, ok := parseSurge(s); ok {
		return res, true
	}

	if allowBase64 {
		if decoded, ok := decodeSubscriptionBase64(s); ok {
			decoded = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(decoded), "\uFEFF"))
			if decoded != "" {
				if res, ok := parseSubscriptionText(decoded, false); ok {
					return res, true
				}
				if containsKnownLink(decoded) {
					return parseLines(decoded), true
				}
			}
		}
	}

	return ParseResult{}, false
}

func decodeSubscriptionBase64(s string) (string, bool) {
	decoded, ok := decodeBase64(s)
	if !ok {
		return "", false
	}
	return decoded, true
}

func containsKnownLink(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if isKnownLink(line) {
			return true
		}
	}
	return false
}

func parseLines(text string) ParseResult {
	var res ParseResult
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if p, ok := ParseLink(line); ok {
			res.Nodes = append(res.Nodes, p)
		} else {
			res.BadLines++
		}
	}
	return res
}
