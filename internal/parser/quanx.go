package parser

import (
	"encoding/hex"
	"strings"

	"subconverter/internal/model"
)

var qxLocalProtos = map[string]bool{
	"shadowsocks": true, "vmess": true, "vless": true, "trojan": true,
	"http": true, "socks5": true, "hysteria2": true, "anytls": true,
}

func parseQuanX(raw string) (ParseResult, bool) {
	section := ""
	hasSection, hasServerLocal := false, false
	var localLines []string
	for rest := raw; rest != ""; {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		if line != "" && line[0] == '[' && strings.HasSuffix(line, "]") {
			section = lowerTrim(line)
			hasSection = true
			if section == "[server_local]" {
				hasServerLocal = true
			}
			continue
		}
		if section == "[server_local]" && !surgeCommentLine(line) {
			localLines = append(localLines, line)
		}
	}

	if hasServerLocal {
		var res ParseResult
		for _, line := range localLines {
			res.add(parseQuanXLine(line))
		}
		return res, true
	}
	if hasSection {
		return ParseResult{}, false
	}

	var bareLines []string
	qxCount, surgeCount := 0, 0
	for rest := raw; rest != ""; {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		if surgeCommentLine(line) {
			continue
		}
		if isKnownLink(line) {
			return ParseResult{}, false
		}
		bareLines = append(bareLines, line)
		if looksLikeQuanXLine(line) {
			qxCount++
		} else if confClassifyLine(line) == confLineSurge {
			surgeCount++
		}
	}
	if qxCount == 0 || surgeCount > 0 {
		return ParseResult{}, false
	}
	var res ParseResult
	for _, line := range bareLines {
		res.add(parseQuanXLine(line))
	}
	return res, true
}

// splitQuanXFields QX 原生值不加引号（值内可出现单个 "），仅当整段恰好由一对引号包裹时才合并逗号；线性复杂度。
func splitQuanXFields(s string, out []string) (int, bool) {
	if strings.TrimSpace(s) == "" {
		return 0, true
	}
	raw := strings.Split(s, ",")
	const maxRawTokens = 4096
	if len(raw) > maxRawTokens {
		return 0, false
	}
	pref := make([]int, len(raw)+1)
	lastEnd := -1
	for i, t := range raw {
		pref[i+1] = pref[i] + strings.Count(t, `"`)
		if strings.HasSuffix(strings.TrimSpace(t), `"`) {
			lastEnd = i
		}
	}
	n := 0
	for k := 0; k < len(raw); k++ {
		part := strings.TrimSpace(raw[k])
		startQ := strings.HasPrefix(part, `"`)
		if !startQ {
			if i := strings.IndexByte(part, '='); i >= 0 {
				startQ = strings.HasPrefix(strings.TrimSpace(part[i+1:]), `"`)
			}
		}
		if startQ && !(strings.HasSuffix(part, `"`) && pref[k+1]-pref[k] >= 2) {
			joined := false
			for m := k + 1; m <= lastEnd; m++ {
				qs := pref[m+1] - pref[k]
				if qs < 2 {
					continue
				}
				if qs == 2 && strings.HasSuffix(strings.TrimSpace(raw[m]), `"`) {
					if n == len(out) {
						return 0, false
					}
					j := strings.TrimSpace(strings.Join(raw[k:m+1], ","))
					if i := strings.IndexByte(j, '='); i > 0 {
						j = j[:i+1] + unquoteConfValue(j[i+1:])
					}
					out[n] = j
					n++
					k = m
					joined = true
				}
				break
			}
			if joined {
				continue
			}
		}
		if n == len(out) {
			return 0, false
		}
		out[n] = part
		n++
	}
	return n, true
}

func quanxFieldKV(s string) (string, string, bool) {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return "", "", false
	}
	k := lowerTrim(s[:i])
	if k == "" || strings.ContainsAny(k, " \t\"'{}[]") {
		return "", "", false
	}
	return k, s[i+1:], true
}

func quanxKVs(args []string, kvBuf []kv) kvs {
	m := kvBuf[:0]
	for _, a := range args {
		if k, v, ok := quanxFieldKV(a); ok {
			m = append(m, kv{k: k, v: v})
		}
	}
	return m
}

func looksLikeQuanXLine(line string) bool {
	var fbuf [64]string
	n, ok := splitQuanXFields(line, fbuf[:])
	if !ok || n == 0 {
		return false
	}
	proto, hp, ok := quanxFieldKV(fbuf[0])
	if !ok || !qxLocalProtos[proto] {
		return false
	}
	_, _, ok = parseHostPort(hp)
	return ok
}

func parseQuanXLine(line string) (model.Proxy, bool) {
	line = strings.TrimSpace(line)
	if lowerTrim(line) == "direct" || lowerTrim(line) == "reject" {
		return model.Proxy{}, true
	}
	var fbuf [64]string
	n, ok := splitQuanXFields(line, fbuf[:])
	if !ok || n == 0 {
		return model.Proxy{}, false
	}
	proto, hp, ok := quanxFieldKV(fbuf[0])
	if !ok {
		return model.Proxy{}, false
	}
	if proto == "direct" || proto == "reject" {
		return model.Proxy{}, true
	}
	host, port, ok := parseHostPort(hp)
	if !ok || !confCleanServer(host) {
		return model.Proxy{}, false
	}
	var kvbuf [64]kv
	m := quanxKVs(fbuf[1:n], kvbuf[:])
	p := model.Proxy{Name: m.str("tag"), Server: host, Port: port}
	if b := m.boolPtr("fast-open"); b != nil {
		p.TFO = b
	}

	var valid bool
	switch proto {
	case "shadowsocks":
		p, valid = finishQuanXShadowsocks(p, m)
	case "vmess":
		p, valid = finishQuanXVMess(p, m)
	case "vless":
		p, valid = finishQuanXVLESS(p, m)
	case "trojan":
		p, valid = finishQuanXTrojan(p, m)
	case "http":
		p, valid = finishQuanXHTTP(p, m)
	case "socks5":
		p, valid = finishQuanXSOCKS5(p, m)
	case "hysteria2":
		p, valid = finishQuanXHysteria2(p, m)
	case "anytls":
		p, valid = finishQuanXAnyTLS(p, m)
	default:
		// mieru 等模型无对应结构的协议计入 BadLines
		return model.Proxy{}, false
	}
	if !valid {
		return model.Proxy{}, false
	}
	return p, true
}

func applyQuanXUDP(p *model.Proxy, m kvs) {
	if b := m.boolPtr("udp-relay"); b != nil {
		p.UDP = b
	}
}

func finishQuanXShadowsocks(p model.Proxy, m kvs) (model.Proxy, bool) {
	method, password := m.str("method"), m.str("password")
	if m.find("ssr-protocol") != nil {
		if v := m.str("udp-over-tcp"); v != "" && v != "false" && v != "0" {
			// 模型 SSR 结构没有 UDPOverTCP 字段
			return model.Proxy{}, false
		}
		cipher := lowerTrim(method)
		if cipher == "" || strings.TrimSpace(password) == "" {
			return model.Proxy{}, false
		}
		p.Type = model.ProxySSR
		p.SSR = &model.SSRConfig{
			Cipher: cipher, Password: password,
			Protocol:      firstStr(m.str("ssr-protocol"), "origin"),
			ProtocolParam: m.str("ssr-protocol-param"),
			Obfs:          firstStr(lowerTrim(m.str("obfs")), "plain"),
			ObfsParam:     firstStr(m.str("obfs-param"), m.str("obfs-host")),
		}
		applyQuanXUDP(&p, m)
		return p, true
	}

	cipher := lowerTrim(method)
	if cipher == "" || (cipher != "none" && password == "") {
		return model.Proxy{}, false
	}
	cfg := &model.SSConfig{Cipher: cipher, Password: password}
	if v := m.str("udp-over-tcp"); v != "" {
		b, ok := parseBool(v)
		if !ok {
			// udp-over-tcp=sp.v1/sp.v2 的版本语义超出 bool 字段表达能力
			return model.Proxy{}, false
		}
		cfg.UDPOverTCP = b
	}
	p.Type, p.SS = model.ProxySS, cfg

	switch obfs := lowerTrim(m.str("obfs")); obfs {
	case "", "none":
	case "over-tls":
		p.TLS.Enabled = true
		if !applyQuanXTLS(&p, m) {
			return model.Proxy{}, false
		}
		if p.TLS.SNI == "" {
			p.TLS.SNI = m.str("obfs-host")
		}
	case "http", "tls":
		setOBFS(cfg, obfs, m.str("obfs-host"), m.str("obfs-uri"))
	default:
		// obfs=ws/wss 等不属于 SS 模型插件字段，避免误当普通 SS 输出
		return model.Proxy{}, false
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func finishQuanXVMess(p model.Proxy, m kvs) (model.Proxy, bool) {
	uuid := m.str("password")
	if uuid == "" {
		return model.Proxy{}, false
	}
	cipher := lowerTrim(m.str("method"))
	if cipher == "chacha20-poly1305" {
		cipher = "chacha20-ietf-poly1305"
	}
	if cipher == "" {
		cipher = "aes-128-gcm"
	}
	alterID := 0
	if v := m.str("aead"); v != "" {
		b, ok := parseBool(v)
		if !ok {
			return model.Proxy{}, false
		}
		if !b {
			alterID = 1
		}
	}
	p.Type = model.ProxyVMess
	p.VMess = &model.VMessConfig{UUID: uuid, Cipher: cipher, AlterID: alterID}
	if !applyQuanXObfsTransport(&p, m) {
		return model.Proxy{}, false
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func finishQuanXVLESS(p model.Proxy, m kvs) (model.Proxy, bool) {
	if method := lowerTrim(m.str("method")); method != "" && method != "none" {
		return model.Proxy{}, false
	}
	uuid := m.str("password")
	if uuid == "" {
		return model.Proxy{}, false
	}
	p.Type = model.ProxyVLESS
	p.VLESS = &model.VLESSConfig{UUID: uuid, Flow: m.str("vless-flow")}
	if !applyQuanXObfsTransport(&p, m) {
		return model.Proxy{}, false
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func applyQuanXObfsTransport(p *model.Proxy, m kvs) bool {
	net := "tcp"
	obfs := lowerTrim(m.str("obfs"))
	switch obfs {
	case "", "none":
		p.TLS.Enabled = false
	case "over-tls":
		p.TLS.Enabled = true
	case "ws":
		net = "ws"
		p.Transport.Host, p.Transport.Path = m.str("obfs-host"), m.str("obfs-uri")
		p.TLS.Enabled = false
	case "wss":
		net = "ws"
		p.Transport.Host, p.Transport.Path = m.str("obfs-host"), m.str("obfs-uri")
		p.TLS.Enabled = true
	case "http":
		net = "http"
		p.Transport.Host, p.Transport.Path = m.str("obfs-host"), m.str("obfs-uri")
		p.TLS.Enabled = false
	default:
		return false
	}
	if b, ok := m.boolVal("over-tls"); ok && obfs != "wss" {
		p.TLS.Enabled = b
	}
	p.Transport.Network = net
	if p.TLS.Enabled || m.str("reality-base64-pubkey") != "" {
		p.TLS.Enabled = true
		if !applyQuanXTLS(p, m) {
			return false
		}
		if p.TLS.SNI == "" && (obfs == "over-tls" || obfs == "wss") {
			p.TLS.SNI = m.str("obfs-host")
		}
	}
	return true
}

func finishQuanXTrojan(p model.Proxy, m kvs) (model.Proxy, bool) {
	password := m.str("password")
	if password == "" {
		return model.Proxy{}, false
	}
	p.Type = model.ProxyTrojan
	p.Trojan = &model.TrojanConfig{Password: password}
	p.TLS.Enabled = true

	switch obfs := lowerTrim(m.str("obfs")); obfs {
	case "", "none", "over-tls":
		p.Transport.Network = "tcp"
		if b, ok := m.boolVal("over-tls"); ok {
			p.TLS.Enabled = b
		}
	case "wss":
		p.Transport.Network = "ws"
		p.Transport.Host, p.Transport.Path = m.str("obfs-host"), m.str("obfs-uri")
		p.TLS.Enabled = true
	case "ws":
		p.Transport.Network = "ws"
		p.Transport.Host, p.Transport.Path = m.str("obfs-host"), m.str("obfs-uri")
		p.TLS.Enabled = false
	default:
		return model.Proxy{}, false
	}
	if p.TLS.Enabled || m.str("reality-base64-pubkey") != "" {
		if !applyQuanXTLS(&p, m) {
			return model.Proxy{}, false
		}
		if p.TLS.SNI == "" {
			// wss 下 QX 用 obfs-host 同时做握手 SNI 与请求 Host
			p.TLS.SNI = m.str("obfs-host")
		}
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func finishQuanXHTTP(p model.Proxy, m kvs) (model.Proxy, bool) {
	p.Type = model.ProxyHTTP
	p.HTTP = &model.HTTPConfig{Username: m.str("username"), Password: m.str("password")}
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	if m.str("reality-base64-pubkey") != "" {
		p.TLS.Enabled = true
	}
	if p.TLS.Enabled {
		if !applyQuanXTLS(&p, m) {
			return model.Proxy{}, false
		}
	}
	return p, true
}

func finishQuanXSOCKS5(p model.Proxy, m kvs) (model.Proxy, bool) {
	p.Type = model.ProxySOCKS5
	p.SOCKS5 = &model.SOCKS5Config{Username: m.str("username"), Password: m.str("password")}
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	if m.str("reality-base64-pubkey") != "" {
		p.TLS.Enabled = true
	}
	if p.TLS.Enabled {
		if !applyQuanXTLS(&p, m) {
			return model.Proxy{}, false
		}
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func finishQuanXHysteria2(p model.Proxy, m kvs) (model.Proxy, bool) {
	password := m.str("password")
	if password == "" {
		return model.Proxy{}, false
	}
	salPass, geckoPass := m.str("salamander-password"), m.str("gecko-password")
	if salPass != "" && geckoPass != "" {
		return model.Proxy{}, false
	}
	cfg := &model.Hysteria2Config{
		Password: password, Down: m.str("download-bandwidth"),
		Ports: m.str("port-hopping"), HopInterval: m.str("port-hopping-interval"),
	}
	switch {
	case salPass != "":
		cfg.Obfs, cfg.ObfsPassword = "salamander", salPass
	case geckoPass != "":
		cfg.Obfs, cfg.ObfsPassword = "gecko", geckoPass
	}
	p.Type, p.Hysteria2 = model.ProxyHysteria2, cfg
	p.TLS.Enabled = true
	if !applyQuanXTLS(&p, m) {
		return model.Proxy{}, false
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func finishQuanXAnyTLS(p model.Proxy, m kvs) (model.Proxy, bool) {
	password := m.str("password")
	if password == "" {
		return model.Proxy{}, false
	}
	p.Type = model.ProxyAnyTLS
	p.AnyTLS = &model.AnyTLSConfig{Password: password}
	p.TLS.Enabled = true
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	if !applyQuanXTLS(&p, m) {
		return model.Proxy{}, false
	}
	applyQuanXUDP(&p, m)
	return p, true
}

func applyQuanXTLS(p *model.Proxy, m kvs) bool {
	if h := m.str("tls-host"); h != "" {
		p.TLS.SNI = h
	}
	if e := m.find("tls-verification"); e != nil {
		v := strings.TrimSpace(e.v)
		if b, ok := parseBool(v); ok {
			p.TLS.SkipCertVerify = model.BoolPtr(!b)
		} else if v != "" {
			p.TLS.SkipCertVerify = model.BoolPtr(false)
			p.TLS.ServerCertVerifyName = v
		} else {
			p.TLS.SkipCertVerify = model.BoolPtr(true)
		}
	} else {
		// Quantumult X 省略 tls-verification 时默认关闭证书校验
		p.TLS.SkipCertVerify = model.BoolPtr(true)
	}
	if m.str("tls-pubkey-sha256") != "" {
		// 模型只有证书指纹字段，无法表达公钥指纹绑定
		return false
	}
	if fp := m.str("tls-cert-sha256"); fp != "" {
		p.TLS.Fingerprint = fp
	}
	if a := m.str("tls-alpn"); a != "" {
		alpn, ok := decodeQuanXALPN(a)
		if !ok {
			return false
		}
		p.TLS.ALPN = alpn
	}
	if pk := m.str("reality-base64-pubkey"); pk != "" {
		setReality(&p.TLS, pk, m.str("reality-hex-shortid"), "")
	}
	return true
}

func decodeQuanXALPN(s string) ([]string, bool) {
	compact := strings.NewReplacer(":", "", " ", "", "\t", "").Replace(s)
	b, err := hex.DecodeString(compact)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	var out []string
	for i := 0; i < len(b); {
		l := int(b[i])
		i++
		if l == 0 || i+l > len(b) {
			return nil, false
		}
		out = append(out, string(b[i:i+l]))
		i += l
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}
