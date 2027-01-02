package parser

import (
	"strconv"
	"strings"

	"subconverter/internal/model"
)

const (
	confLineAmbig = iota
	confLineLoon
	confLineSurge
)

var loonOnlySection = map[string]bool{
	"[remote proxy]": true, "[remote filter]": true, "[remote rule]": true,
	"[proxy chain]": true, "[plugin]": true,
}

func parseLoon(raw string) (ParseResult, bool) {
	section := ""
	hasSection, hasProxy, loonSec := false, false, false
	var proxyLines []string
	for rest := raw; rest != ""; {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		if line != "" && line[0] == '[' && strings.HasSuffix(line, "]") {
			section = strings.ToLower(line)
			hasSection = true
			if section == "[proxy]" {
				hasProxy = true
			}
			if loonOnlySection[section] {
				loonSec = true
			}
			continue
		}
		if section == "[proxy]" && !surgeCommentLine(line) {
			proxyLines = append(proxyLines, line)
		}
	}

	cands := proxyLines
	if !hasProxy {
		if hasSection {
			return ParseResult{}, false
		}
		cands = cands[:0]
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
			cands = append(cands, line)
		}
	}
	if len(cands) == 0 {
		return ParseResult{}, loonSec
	}

	nLoon := 0
	classes := make([]int, len(cands))
	for i, line := range cands {
		classes[i] = confClassifyLine(line)
		if classes[i] == confLineLoon {
			nLoon++
		}
	}
	claim := loonSec || nLoon > 0
	if !claim {
		return ParseResult{}, false
	}

	var res ParseResult
	res.Nodes = make([]model.Proxy, 0, min(len(cands), 256))
	for i, line := range cands {
		if isConfNonNodeProto(lowerTrim(line)) {
			continue
		}
		var p model.Proxy
		var ok bool
		if classes[i] == confLineSurge {
			p, ok = surgeSections{}.parseProxy(line)
		} else {
			p, ok = parseLoonLine(line)
		}
		res.add(p, ok)
	}
	return res, true
}

// splitConfCSV 按顶层逗号切分，忽略引号和 []/{} 内的逗号；仅在字段或 key= 值的开头识别引号，避免裸值中的引号误吞后续字段。
func splitConfCSV(s string, out []string) (int, bool) {
	if strings.TrimSpace(s) == "" {
		return 0, true
	}
	n, start, depth, state := 0, 0, 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' {
				i++
				continue
			}
			if c == quote {
				quote = 0
				state = 2
			}
			continue
		}
		if depth > 0 {
			switch c {
			case '"', '\'':
				quote = c
				continue
			case '[', '{', '(':
				depth++
				continue
			case ']', '}', ')':
				depth--
				if depth < 0 {
					return 0, false
				}
				continue
			}
		} else {
			switch {
			case c == '"' || c == '\'':
				if state != 2 {
					quote = c
					continue
				}
			case c == '=' && state == 0:
				state = 1
				continue
			case (c == ' ' || c == '\t') && state != 2:
				continue
			case state == 0 && isConfKeyByte(c):
				continue
			case c != ',':
				state = 2
			}
		}
		switch c {
		case '[', '{', '(':
			depth++
			state = 2
		case ']', '}', ')':
			depth--
			if depth < 0 {
				return 0, false
			}
		case ',':
			if depth == 0 {
				if n == len(out) {
					return 0, false
				}
				out[n] = strings.TrimSpace(s[start:i])
				n++
				start = i + 1
				state = 0
			}
		}
	}
	if quote != 0 || depth != 0 {
		return 0, false
	}
	if n == len(out) {
		return 0, false
	}
	out[n] = strings.TrimSpace(s[start:])
	return n + 1, true
}

func isConfKeyByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
}

func unquoteConfValue(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != s[len(s)-1] || (s[0] != '"' && s[0] != '\'') {
		return s
	}
	inner := s[1 : len(s)-1]
	if s[0] == '\'' || !strings.ContainsRune(inner, '\\') {
		return inner
	}
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) && (inner[i+1] == '\\' || inner[i+1] == '"') {
			i++
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

func confFieldKV(s string) (string, string, bool) {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return "", "", false
	}
	k := lowerTrim(s[:i])
	if k == "" || strings.ContainsAny(k, " \t\"'{}[]") {
		return "", "", false
	}
	return k, unquoteConfValue(s[i+1:]), true
}

func confPosAndKV(args []string, posBuf []string, kvBuf []kv) ([]string, kvs) {
	pos, m := posBuf[:0], kvBuf[:0]
	for _, a := range args {
		if k, v, ok := confFieldKV(a); ok {
			m = append(m, kv{k: k, v: v})
		} else {
			pos = append(pos, unquoteConfValue(a))
		}
	}
	return pos, m
}

func confKVs(args []string, kvBuf []kv) kvs {
	m := kvBuf[:0]
	for _, a := range args {
		if k, v, ok := confFieldKV(a); ok {
			m = append(m, kv{k: k, v: v})
		}
	}
	return m
}

func isConfPositional(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	_, _, ok := confFieldKV(s)
	return !ok
}

func confCleanServer(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c == 0x7f || c == ',' || c == '"' || c == '\'' {
			return false
		}
	}
	return true
}

func isConfNonNodeProto(t string) bool {
	switch t {
	case "direct", "reject", "reject-tinygif", "reject-drop", "reject-no-drop", "reject-no-drop-tinygif":
		return true
	}
	return false
}

// confClassifyLine 按协议写法和特征参数区分 Loon 与 Surge 节点行，歧义时返回 confLineAmbig。
func confClassifyLine(line string) int {
	_, rhs, ok := cutQuoted(line, '=', surgeAssignment)
	if !ok {
		return confLineAmbig
	}
	var fbuf [64]string
	n, ok := splitConfCSV(rhs, fbuf[:])
	if !ok || n == 0 {
		return confLineAmbig
	}
	proto := lowerTrim(unquoteConfValue(fbuf[0]))
	if isConfNonNodeProto(proto) {
		return confLineAmbig
	}
	switch proto {
	case "shadowsocks", "shadowsocksr", "opensnell", "mieru", "tailscale":
		return confLineLoon
	case "ss", "tuic", "tuic-v5", "ssh", "trust-tunnel", "trusttunnel":
		return confLineSurge
	}

	argStart := 3
	if proto == "wireguard" {
		argStart = 1
	}
	if len(fbuf[:n]) < argStart {
		argStart = n
	}
	var kvbuf [64]kv
	m := confKVs(fbuf[argStart:n], kvbuf[:])

	loon, surge := 0, 0
	if proto == "custom" {
		if m.str("script-path") != "" {
			loon += 4
		} else {
			surge += 4
		}
	}
	if n > 3 && proto != "wireguard" && isConfPositional(fbuf[3]) {
		switch proto {
		case "vmess", "vless", "trojan", "hysteria2", "hy2", "anytls", "snell":
			loon += 3
		}
	}
	if m.find("encrypt-method", "tls", "udp-relay", "tfo", "underlying-proxy", "reality-public-key", "reality-short-id", "server-cert-fingerprint-sha256", "port-hopping", "port-hopping-interval", "ws", "ws-path", "grpc", "xhttp") != nil {
		surge += 3
	}
	if m.find("over-tls", "transport", "public-key", "short-id", "obfs-name", "ip-mode", "block-quic", "fast-open", "server-ports", "tls-cert-sha256", "udp", "udp-over-tcp") != nil {
		loon += 3
	}
	switch proto {
	case "vmess", "vless":
		if m.find("username") != nil {
			surge += 3
		}
	case "trojan", "hysteria2", "hy2", "anytls":
		if m.find("password", "auth") != nil && loon == 0 {
			surge += 2
		}
	case "snell":
		if m.find("psk") != nil {
			surge += 2
		}
	case "wireguard":
		if m.find("section-name") != nil {
			surge += 5
		}
		if m.find("peers", "private-key", "interface-ip") != nil {
			loon += 5
		}
	}
	if loon > surge {
		return confLineLoon
	}
	if surge > loon {
		return confLineSurge
	}
	return confLineAmbig
}

func parseLoonLine(line string) (model.Proxy, bool) {
	line = strings.TrimSpace(line)
	if isConfNonNodeProto(lowerTrim(line)) {
		return model.Proxy{}, true
	}
	lhs, rhs, ok := cutQuoted(line, '=', surgeAssignment)
	if !ok {
		return model.Proxy{}, false
	}
	name := unquoteConfValue(lhs)
	if name == "" {
		return model.Proxy{}, false
	}
	var fbuf [64]string
	n, ok := splitConfCSV(rhs, fbuf[:])
	if !ok || n == 0 {
		return model.Proxy{}, false
	}
	proto := lowerTrim(unquoteConfValue(fbuf[0]))
	if isConfNonNodeProto(proto) {
		return model.Proxy{}, true
	}
	if proto == "wireguard" {
		return parseLoonWireGuard(name, fbuf[1:n])
	}

	if n < 3 {
		return model.Proxy{}, false
	}
	p := model.Proxy{Name: name}
	if !loonServerPort(&p, fbuf[1:n]) {
		return model.Proxy{}, false
	}
	var posBuf [64]string
	var kvbuf [64]kv
	pos, m := confPosAndKV(fbuf[3:n], posBuf[:], kvbuf[:])

	switch proto {
	case "shadowsocks":
		return finishLoonSS(&p, pos, m)
	case "shadowsocksr":
		return finishLoonSSR(&p, pos, m)
	case "vmess":
		return finishLoonVMess(&p, pos, m)
	case "vless":
		return finishLoonVLESS(&p, pos, m)
	case "trojan":
		return finishLoonTrojan(&p, pos, m)
	case "http", "https", "socks5":
		return finishLoonHTTP(&p, proto, pos, m)
	case "hysteria2", "hy2":
		return finishLoonHysteria2(&p, pos, m)
	case "anytls":
		return finishLoonAnyTLS(&p, pos, m)
	case "snell", "opensnell":
		return finishLoonSnell(&p, pos, m)
	default:
		// mieru、tailscale、JS custom 等模型无法表达的协议跳过并计入 BadLines
		return model.Proxy{}, false
	}
}

func loonServerPort(p *model.Proxy, hp []string) bool {
	if len(hp) < 2 {
		return false
	}
	server := unquoteConfValue(hp[0])
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		server = server[1 : len(server)-1]
	}
	if !confCleanServer(server) {
		return false
	}
	port, ok := parsePort(unquoteConfValue(hp[1]))
	if !ok {
		return false
	}
	p.Server, p.Port = server, port
	return true
}

func loonIPMode(v string) string {
	switch lowerTrim(v) {
	case "v4-only":
		return "ipv4"
	case "prefer-v4":
		return "ipv4-prefer"
	case "v6-only":
		return "ipv6"
	case "prefer-v6":
		return "ipv6-prefer"
	default:
		return lowerTrim(v)
	}
}

func applyLoonCommonParams(p *model.Proxy, m kvs) {
	if b := m.boolPtr("udp"); b != nil {
		p.UDP = b
	}
	if b := m.boolPtr("fast-open", "tfo"); b != nil {
		p.TFO = b
	}
	if v := m.str("ip-mode"); v != "" {
		p.IPVersion = loonIPMode(v)
	}
}

func applyLoonTLSBasic(p *model.Proxy, m kvs, allowALPN bool) {
	if sni := m.str("sni"); sni != "" {
		if strings.EqualFold(sni, "off") {
			p.TLS.DisableSNI = true
		} else {
			p.TLS.SNI = sni
		}
	}
	if b := m.boolPtr("skip-cert-verify"); b != nil {
		p.TLS.SkipCertVerify = b
	}
	if fp := m.str("tls-cert-sha256"); fp != "" {
		p.TLS.Fingerprint = fp
	}
	if allowALPN {
		if a := m.str("alpn"); a != "" {
			p.TLS.ALPN = splitCSV(a)
		}
	}
}

func applyLoonReality(p *model.Proxy, m kvs) {
	if pk := m.str("public-key"); pk != "" {
		setReality(&p.TLS, pk, m.str("short-id"), "")
	}
}

func applyLoonShadowTLS(p *model.Proxy, m kvs) {
	if m.find("shadow-tls-password", "shadow-tls-sni", "shadow-tls-version") != nil {
		setShadowTLS(&p.TLS, atoiDef(m.str("shadow-tls-version"), 2), m.str("shadow-tls-password"), m.str("shadow-tls-sni"))
	}
}

func applyLoonL4(p *model.Proxy, m kvs, net string) {
	t := &p.Transport
	t.Network = net
	switch net {
	case "ws", "http":
		t.Path = firstStr(m.str("path"), m.str("ws-path"))
		t.Host = m.str("host")
	case "grpc":
		t.ServiceName = m.str("grpc-service-name")
		t.GRPCMode = lowerTrim(m.str("grpc-mode"))
		t.Host = m.str("host")
	case "xhttp":
		t.Path = m.str("path")
		t.Host, t.XHTTPHost = m.str("host"), m.str("host")
		t.XHTTPMode = lowerTrim(m.str("xhttp-mode"))
	}
}

func loonTransportNet(m kvs) string {
	net := lowerTrim(m.str("transport"))
	if net == "" {
		if m.boolean("ws") {
			return "ws"
		}
		return "tcp"
	}
	return net
}

func validLoonVTransport(net string) bool {
	switch net {
	case "tcp", "ws", "http", "grpc", "xhttp":
		return true
	}
	return false
}

func rejectLoonSplitDownload(m kvs) bool {
	// 独立下行端点是独立连接地址，模型 Transport 无法表达
	return m.str("xhttp-download-server") == "" && m.str("xhttp-download-port") == ""
}

func finishLoonSS(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	cipher := firstStr(atStr(pos, 0), m.str("cipher"))
	password := firstStr(atStr(pos, 1), m.str("password"))
	cipher = lowerTrim(cipher)
	if cipher == "" || (cipher != "none" && password == "") {
		return model.Proxy{}, false
	}
	cfg := &model.SSConfig{Cipher: cipher, Password: password}
	mode := lowerTrim(firstStr(m.str("obfs-name"), m.str("obfs")))
	if mode != "" && mode != "none" {
		if mode != "http" && mode != "tls" {
			return model.Proxy{}, false
		}
		setOBFS(cfg, mode, m.str("obfs-host"), m.str("obfs-uri"))
	}
	if v := m.str("udp-over-tcp"); v != "" {
		b, ok := parseBool(v)
		if !ok {
			return model.Proxy{}, false
		}
		cfg.UDPOverTCP = b
	}
	if v := m.str("udp-port"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || !validPort(n) {
			return model.Proxy{}, false
		}
		cfg.UDPPort = n
	}
	p.Type, p.SS = model.ProxySS, cfg
	applyLoonShadowTLS(p, m)
	applyLoonTLSBasic(p, m, true)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonSSR(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	cipher, password := atStr(pos, 0), atStr(pos, 1)
	if cipher == "" {
		cipher = m.str("cipher")
	}
	if password == "" {
		password = m.str("password")
	}
	if cipher == "" || password == "" {
		return model.Proxy{}, false
	}
	p.Type = model.ProxySSR
	p.SSR = &model.SSRConfig{
		Cipher:        lowerTrim(cipher),
		Password:      password,
		Protocol:      firstStr(m.str("protocol"), "origin"),
		ProtocolParam: m.str("protocol-param"),
		Obfs:          firstStr(lowerTrim(m.str("obfs")), "plain"),
		ObfsParam:     m.str("obfs-param"),
	}
	applyLoonShadowTLS(p, m)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonVMess(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	cipher, uuid := atStr(pos, 0), atStr(pos, 1)
	if uuid == "" && len(pos) == 1 {
		uuid, cipher = cipher, ""
	}
	if uuid == "" {
		uuid = m.str("uuid")
	}
	cipher = lowerTrim(firstStr(cipher, m.str("cipher"), "auto"))
	switch cipher {
	case "chacha20-poly1305":
		cipher = "chacha20-ietf-poly1305"
	case "none", "auto", "aes-128-cfb", "aes-128-gcm", "chacha20-ietf-poly1305":
	default:
		return model.Proxy{}, false
	}
	if uuid == "" {
		return model.Proxy{}, false
	}
	net := loonTransportNet(m)
	if !validLoonVTransport(net) || !rejectLoonSplitDownload(m) {
		return model.Proxy{}, false
	}
	p.Type = model.ProxyVMess
	p.VMess = &model.VMessConfig{UUID: uuid, Cipher: cipher, AlterID: m.intVal("alterid", "alter-id")}
	applyLoonL4(p, m, net)
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	applyLoonReality(p, m)
	applyLoonTLSBasic(p, m, true)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonVLESS(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	uuid := atStr(pos, 0)
	if uuid == "" {
		uuid = m.str("uuid")
	}
	if uuid == "" {
		return model.Proxy{}, false
	}
	net := loonTransportNet(m)
	if !validLoonVTransport(net) || !rejectLoonSplitDownload(m) {
		return model.Proxy{}, false
	}
	if mode := lowerTrim(m.str("encryption-mode")); mode != "" && mode != "none" {
		// Loon 分离式 VLESS Encryption 参数无法完整装入模型的 Encryption 字符串
		return model.Proxy{}, false
	}
	if m.str("encryption-public-keys") != "" {
		return model.Proxy{}, false
	}
	enc := m.str("encryption")
	p.Type = model.ProxyVLESS
	p.VLESS = &model.VLESSConfig{UUID: uuid, Flow: m.str("flow"), Encryption: enc}
	applyLoonL4(p, m, net)
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	applyLoonReality(p, m)
	applyLoonTLSBasic(p, m, true)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonTrojan(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	password := firstStr(atStr(pos, 0), m.str("password"))
	if password == "" {
		return model.Proxy{}, false
	}
	net := loonTransportNet(m)
	if net == "http" {
		net = "ws"
	}
	switch net {
	case "tcp", "ws", "grpc", "xhttp":
	default:
		return model.Proxy{}, false
	}
	if !rejectLoonSplitDownload(m) {
		return model.Proxy{}, false
	}
	p.Type = model.ProxyTrojan
	p.Trojan = &model.TrojanConfig{Password: password}
	p.TLS.Enabled = true
	applyLoonL4(p, m, net)
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	applyLoonReality(p, m)
	applyLoonTLSBasic(p, m, true)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonHTTP(p *model.Proxy, proto string, pos []string, m kvs) (model.Proxy, bool) {
	user, password := atStr(pos, 0), atStr(pos, 1)
	if user == "" {
		user = m.str("username")
	}
	if len(pos) < 2 {
		password = firstStr(password, m.str("password"))
	}
	if proto == "socks5" {
		p.Type = model.ProxySOCKS5
		p.SOCKS5 = &model.SOCKS5Config{Username: user, Password: password}
	} else {
		p.Type = model.ProxyHTTP
		p.HTTP = &model.HTTPConfig{Username: user, Password: password}
	}
	p.TLS.Enabled = proto == "https"
	if b, ok := m.boolVal("over-tls"); ok {
		p.TLS.Enabled = b
	}
	if m.str("public-key") != "" {
		applyLoonReality(p, m)
	}
	applyLoonTLSBasic(p, m, false)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonHysteria2(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	password := firstStr(atStr(pos, 0), m.str("password"))
	if password == "" {
		return model.Proxy{}, false
	}
	salPass, geckoPass := m.str("salamander-password"), m.str("gecko-password")
	if salPass != "" && geckoPass != "" {
		return model.Proxy{}, false
	}
	cfg := &model.Hysteria2Config{
		Password: password, Ports: m.str("server-ports"), HopInterval: m.str("hop-interval"),
		Down: m.str("download-bandwidth"),
	}
	switch {
	case salPass != "":
		cfg.Obfs, cfg.ObfsPassword = "salamander", salPass
	case geckoPass != "":
		cfg.Obfs, cfg.ObfsPassword = "gecko", geckoPass
	}
	p.Type, p.Hysteria2 = model.ProxyHysteria2, cfg
	p.TLS.Enabled = true
	applyLoonTLSBasic(p, m, true)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonAnyTLS(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	password := firstStr(atStr(pos, 0), m.str("password"))
	if password == "" {
		return model.Proxy{}, false
	}
	p.Type = model.ProxyAnyTLS
	p.AnyTLS = &model.AnyTLSConfig{Password: password, IdleSessionTimeout: m.intVal("idle-session-timeout")}
	p.TLS.Enabled = true
	applyLoonReality(p, m)
	applyLoonTLSBasic(p, m, true)
	applyLoonCommonParams(p, m)
	return *p, true
}

func finishLoonSnell(p *model.Proxy, pos []string, m kvs) (model.Proxy, bool) {
	psk := firstStr(atStr(pos, 0), m.str("psk"))
	if psk == "" {
		return model.Proxy{}, false
	}
	ver := 4
	if v := m.str("version"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return model.Proxy{}, false
		}
		ver = n
	}
	obfs := lowerTrim(firstStr(m.str("obfs"), m.str("obfs-name")))
	if obfs == "none" {
		obfs = ""
	}
	p.Type = model.ProxySnell
	p.Snell = &model.SnellConfig{PSK: psk, Version: ver, ObfsMode: obfs, ObfsHost: m.str("obfs-host")}
	applyLoonCommonParams(p, m)
	return *p, true
}

func atStr(s []string, i int) string {
	if i < 0 || i >= len(s) {
		return ""
	}
	return s[i]
}

func parseLoonWireGuard(name string, args []string) (model.Proxy, bool) {
	var kvbuf [32]kv
	m := confKVs(args, kvbuf[:])
	priv := m.str("private-key")
	if priv == "" {
		return model.Proxy{}, false
	}
	peersRaw := strings.TrimSpace(m.str("peers"))
	if len(peersRaw) < 2 || peersRaw[0] != '[' || peersRaw[len(peersRaw)-1] != ']' {
		return model.Proxy{}, false
	}
	inner := strings.TrimSpace(peersRaw[1 : len(peersRaw)-1])
	var pbuf [32]string
	np, ok := splitConfCSV(inner, pbuf[:])
	if !ok || np == 0 {
		return model.Proxy{}, false
	}

	cfg := &model.WireGuardConfig{
		PrivateKey: model.NormalizeWireGuardKey(priv),
		SelfIP:     stripConfCIDR(m.str("interface-ip")),
		SelfIPv6:   stripConfCIDR(m.str("interface-ipv6")),
		MTU:        1280,
		KeepAlive:  45,
	}
	cfg.DNS = append(append(cfg.DNS, splitCSV(m.str("dns"))...), splitCSV(m.str("dnsv6"))...)
	if cfg.SelfIP == "" && cfg.SelfIPv6 == "" {
		return model.Proxy{}, false
	}
	if v := m.str("mtu"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return model.Proxy{}, false
		}
		cfg.MTU = n
	}
	if v := m.str("keepalive"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return model.Proxy{}, false
		}
		cfg.KeepAlive = n
	}

	for i := 0; i < np; i++ {
		chunk := strings.TrimSpace(pbuf[i])
		if len(chunk) < 2 || chunk[0] != '{' || chunk[len(chunk)-1] != '}' {
			return model.Proxy{}, false
		}
		var fbuf [16]string
		nf, ok := splitConfCSV(chunk[1:len(chunk)-1], fbuf[:])
		if !ok {
			return model.Proxy{}, false
		}
		var pkvbuf [16]kv
		pm := confKVs(fbuf[:nf], pkvbuf[:])
		host, port, ok := parseHostPort(pm.str("endpoint"))
		if !ok || !confCleanServer(host) {
			return model.Proxy{}, false
		}
		pub := model.NormalizeWireGuardKey(pm.str("public-key"))
		if pub == "" {
			return model.Proxy{}, false
		}
		peer := model.WireGuardPeer{
			Server: host, Port: port, PublicKey: pub,
			PreSharedKey: model.NormalizeWireGuardKey(pm.str("preshared-key")),
			AllowedIPs:   splitCSV(pm.str("allowed-ips")),
			KeepAlive:    atoiDef(pm.str("keepalive"), 0),
		}
		if r := strings.TrimSpace(pm.str("reserved")); r != "" {
			r = strings.TrimSuffix(strings.TrimPrefix(r, "["), "]")
			peer.Reserved = parseIntList(r, ",/; ")
		}
		cfg.Peers = append(cfg.Peers, peer)
	}
	if len(cfg.Peers) == 0 {
		return model.Proxy{}, false
	}
	p := model.Proxy{Type: model.ProxyWireGuard, Name: name, WireGuard: cfg}
	p.Server, p.Port = cfg.Peers[0].Server, cfg.Peers[0].Port
	if len(cfg.Peers) == 1 {
		p0 := cfg.Peers[0]
		cfg.PublicKey, cfg.PreSharedKey, cfg.AllowedIPs, cfg.Reserved = p0.PublicKey, p0.PreSharedKey, p0.AllowedIPs, p0.Reserved
		if p0.KeepAlive > cfg.KeepAlive {
			cfg.KeepAlive = p0.KeepAlive
		}
		cfg.Peers = nil
	}
	applyLoonCommonParams(&p, m)
	return p, true
}

func stripConfCIDR(s string) string {
	s = strings.TrimSpace(s)
	s, _, _ = strings.Cut(s, "/")
	return s
}
