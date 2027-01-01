package parser

import (
	"strconv"
	"strings"

	"subconverter/internal/model"
)

type surgeKey struct{ typ, b64, decoded string }

type surgeSections struct {
	wireGuard map[string]kvs
	keys      map[string]surgeKey
}

func parseSurge(raw string) (ParseResult, bool) {
	if !looksLikeSurge(raw) {
		return ParseResult{}, false
	}
	var proxyLines []string
	sections := surgeSections{wireGuard: map[string]kvs{}, keys: map[string]surgeKey{}}
	section, wgName := "[Proxy]", ""
	explicit, hasProxy := false, false
	for rest := raw; rest != ""; {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		if surgeCommentLine(line) {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			section = ""
			switch {
			case line == "[Proxy]" || line == "[General]":
				if !explicit {
					proxyLines = proxyLines[:0]
				}
				section = line
				explicit, hasProxy = true, hasProxy || line == "[Proxy]"
			case line == "[Keystore]":
				section = line
			case strings.HasPrefix(line, "[WireGuard "):
				section = "[WireGuard]"
				wgName = strings.TrimSpace(line[len("[WireGuard ") : len(line)-1])
			}
			continue
		}
		switch section {
		case "[Proxy]":
			proxyLines = append(proxyLines, line)
		case "[WireGuard]":
			if k, v, ok := cutQuoted(line, '=', surgeAssignment); ok {
				sections.wireGuard[wgName] = append(sections.wireGuard[wgName], kv{k: lowerTrim(k), v: strings.TrimSpace(v)})
			}
		case "[Keystore]":
			sections.addKey(line)
		}
	}
	if len(proxyLines) == 0 {
		return ParseResult{}, hasProxy
	}
	var res ParseResult
	for _, line := range proxyLines {
		p, ok := sections.parseProxy(line)
		if ok && p.Type != "" && res.Nodes == nil {
			res.Nodes = make([]model.Proxy, 0, min(len(proxyLines), 256))
		}
		res.add(p, ok)
	}
	return res, true
}

func surgeCommentLine(t string) bool {
	return t == "" || t[0] == '#' || t[0] == ';' || strings.HasPrefix(t, "//")
}

func looksLikeSurge(rest string) bool {
	for rest != "" {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		switch {
		case surgeCommentLine(line):
			continue
		case line == "[Proxy]", line == "[Keystore]", strings.HasPrefix(line, "[WireGuard ") && strings.HasSuffix(line, "]"):
			return true
		case line[0] == '[':
			continue
		case isKnownLink(line):
			return false
		}
		_, rhs, _ := cutQuoted(line, '=', surgeAssignment)
		first, _, _ := strings.Cut(rhs, ",")
		switch lowerTrim(first) {
		case "ss", "custom", "vmess", "vless", "trojan", "snell", "http", "https", "socks5", "socks5-tls",
			"hysteria2", "tuic", "tuic-v5", "anytls", "wireguard", "ssh", "trust-tunnel", "reject-tinygif", "reject-drop", "reject-no-drop":
			return true
		}
	}
	return false
}

func (s surgeSections) addKey(line string) {
	lhs, rhs, ok := cutQuoted(line, '=', surgeAssignment)
	name := unquote(lhs, surgeList)
	if !ok || name == "" {
		return
	}
	var parts [16]string
	n, _ := splitDelim(rhs, ',', surgeList, parts[:])
	m := surgeOptions(parts[:n], nil).strMap()
	e := surgeKey{typ: strings.ToLower(m["type"]), b64: strings.TrimSpace(m["base64"])}
	if e.b64 != "" {
		dec, _ := decodeBase64Bytes(e.b64)
		e.decoded = string(dec)
	} else {
		e.b64 = firstStr(m["key"], m["hex"], m["value"])
		e.decoded = e.b64
	}
	if e.b64 != "" {
		s.keys[name] = e
	}
}

func (s surgeSections) parseProxy(line string) (model.Proxy, bool) {
	lhs, rhs, ok := cutQuoted(line, '=', surgeAssignment)
	if !ok {
		return model.Proxy{}, false
	}
	var parts [40]string
	n, ok := splitDelim(rhs, ',', surgeList, parts[:])
	if !ok || n == 0 {
		return model.Proxy{}, false
	}
	p := model.Proxy{Name: unquote(lhs, surgeList)}
	typ := strings.ToLower(parts[0])
	switch typ {
	case "direct", "reject", "reject-tinygif", "reject-drop", "reject-no-drop", "reject-no-drop-tinygif":
		return model.Proxy{}, true
	case "wireguard":
		return s.parseWireGuard(p, parts[1:n])
	}
	if n < 3 {
		return model.Proxy{}, false
	}
	p.Server = unquote(parts[1], surgeList)
	p.Port, ok = parsePort(unquote(parts[2], surgeList))
	if !ok || p.Server == "" {
		return model.Proxy{}, false
	}
	args := parts[3:n]
	if typ == "custom" {
		if len(args) < 2 {
			return model.Proxy{}, false
		}
		p.SS = &model.SSConfig{Cipher: unquote(args[0], surgeList), Password: unquote(args[1], surgeList)}
		args = args[2:]
		if len(args) > 0 && !strings.Contains(args[0], "=") {
			args = args[1:]
		}
	}
	var storage [40]kv
	m := surgeOptions(args, storage[:0])
	if !configureProxy(&p, typ, m, true) {
		return model.Proxy{}, false
	}
	switch typ {
	case "http", "https", "socks5", "socks5-tls":
		var user, password string
		if len(args) != 0 && !strings.Contains(args[0], "=") {
			user = unquote(args[0], surgeList)
			if len(args) > 1 && !strings.Contains(args[1], "=") {
				password = unquote(args[1], surgeList)
			}
		}
		user, password = firstStr(m.str("username"), user), firstStr(m.str("password"), password)
		if p.HTTP != nil {
			p.HTTP.Username, p.HTTP.Password, p.HTTP.Headers = user, password, parseSurgeHeaders(m.str("headers"))
		} else {
			p.SOCKS5.Username, p.SOCKS5.Password = user, password
		}
	case "ssh":
		if e, ok := s.keys[p.SSH.PrivateKey]; ok {
			if e.typ != "" && e.typ != "openssh-private-key" {
				return model.Proxy{}, false
			}
			p.SSH.PrivateKey = e.decoded
		}
		if fp := m.str("server-fingerprint"); fp != "" {
			p.SSH.HostKeys = []string{fp}
		}
	}
	if p.SS != nil {
		setOBFS(p.SS, strings.ToLower(m.str("obfs")), m.str("obfs-host"), m.str("obfs-uri"))
		if port := m.intVal("udp-port"); port > 0 {
			p.SS.UDPPort = port
		}
	}
	switch typ {
	case "vless", "vmess", "trojan":
		applySurgeTransport(&p, typ, m)
	}
	switch typ {
	case "ss", "custom", "trojan", "snell", "anytls", "hysteria2", "tuic", "tuic-v5":
		password, sni, version := m.str("shadow-tls-password"), m.str("shadow-tls-sni"), m.str("shadow-tls-version")
		if password != "" || sni != "" || version != "" {
			setShadowTLS(&p.TLS, atoiDef(version, 2), password, sni)
		}
	}
	applyKVCommon(&p, m, true)
	return p, true
}

func surgeOptions(args []string, out kvs) kvs {
	for _, arg := range args {
		if k, v, ok := strings.Cut(arg, "="); ok && strings.TrimSpace(k) != "" {
			out = append(out, kv{k: lowerTrim(k), v: unquote(v, surgeList)})
		}
	}
	return out
}

func (s surgeSections) parseWireGuard(p model.Proxy, args []string) (model.Proxy, bool) {
	var karr [16]kv
	m := surgeOptions(args, karr[:0])
	section := m.str("section-name")
	lines := s.wireGuard[section]
	if section == "" || len(lines) == 0 {
		return model.Proxy{}, false
	}
	cfg := &model.WireGuardConfig{}
	for _, sl := range lines {
		switch sl.k {
		case "private-key":
			cfg.PrivateKey = model.NormalizeWireGuardKey(unquote(sl.v, surgeList))
		case "private-key-keystore-name":
			e, exists := s.keys[unquote(sl.v, surgeList)]
			if !exists || (e.typ != "" && e.typ != "wireguard-private-key" && e.typ != "generic") {
				return model.Proxy{}, false
			}
			cfg.PrivateKey = model.NormalizeWireGuardKey(firstStr(e.b64, strings.TrimSpace(e.decoded)))
		case "self-ip":
			cfg.SelfIP = unquote(sl.v, surgeList)
		case "self-ip-v6":
			cfg.SelfIPv6 = unquote(sl.v, surgeList)
		case "mtu":
			if n, err := strconv.Atoi(sl.v); err == nil {
				cfg.MTU = n
			}
		case "dns-server":
			cfg.DNS = append(cfg.DNS, splitCSV(sl.v)...)
		case "peer":
			var groups [8]string
			ng, ok := splitDelim(sl.v, ',', surgeList, groups[:])
			if !ok {
				return model.Proxy{}, false
			}
			for _, grp := range groups[:ng] {
				if strings.HasPrefix(grp, "(") && strings.HasSuffix(grp, ")") {
					grp = strings.TrimSpace(grp[1 : len(grp)-1])
				}
				var pb [16]string
				np, ok := splitDelim(grp, ',', surgeList, pb[:])
				if !ok {
					return model.Proxy{}, false
				}
				pkv := surgeOptions(pb[:np], nil).strMap()
				host, port, ok := parseHostPort(pkv["endpoint"])
				if !ok || pkv["public-key"] == "" {
					return model.Proxy{}, false
				}
				peer := model.WireGuardPeer{Server: host, Port: port, PublicKey: model.NormalizeWireGuardKey(pkv["public-key"]),
					PreSharedKey: model.NormalizeWireGuardKey(pkv["preshared-key"]), AllowedIPs: splitCSV(pkv["allowed-ips"])}
				peer.Reserved = parseIntList(pkv["client-id"], "/")
				peer.KeepAlive = atoiDef(pkv["keepalive"], 0)
				cfg.Peers = append(cfg.Peers, peer)
			}
		}
	}
	if cfg.PrivateKey == "" || len(cfg.Peers) == 0 {
		return model.Proxy{}, false
	}
	p.Type, p.WireGuard = model.ProxyWireGuard, cfg
	p.Server, p.Port = cfg.Peers[0].Server, cfg.Peers[0].Port
	if len(cfg.Peers) == 1 {
		p0 := cfg.Peers[0]
		cfg.PublicKey, cfg.PreSharedKey, cfg.AllowedIPs, cfg.Reserved, cfg.KeepAlive, cfg.Peers = p0.PublicKey, p0.PreSharedKey, p0.AllowedIPs, p0.Reserved, p0.KeepAlive, nil
	}
	applyKVCommon(&p, m, true)
	return p, true
}

func applySurgeTransport(p *model.Proxy, typ string, m kvs) {
	t := &p.Transport
	if typ == "vless" {
		setReality(&p.TLS, m.str("reality-public-key"), m.str("reality-short-id"), m.str("reality-mldsa65-verify"))
		switch {
		case m.boolean("grpc"):
			t.Network, t.ServiceName = "grpc", m.str("grpc-service-name")
			t.GRPCMode, t.GRPCAuthority = m.str("grpc-mode"), m.str("grpc-authority")
		case m.boolean("xhttp"):
			t.Network, t.Path, t.XHTTPMode = "xhttp", m.str("xhttp-path"), m.str("xhttp-mode")
			t.Host, t.XHTTPHost = m.str("xhttp-host"), m.str("xhttp-host")
		}
	}
	switch {
	case m.boolean("ws-http-upgrade"):
		t.Network = "httpupgrade"
	case m.boolean("ws"):
		t.Network = "ws"
	default:
		return
	}
	setStr(&t.Path, m.str("ws-path"))
	if headers := parseSurgeHeaders(m.str("ws-headers")); headers != nil {
		t.Headers, t.Host = headers, headerHost(headers)
	}
}

func parseSurgeHeaders(raw string) map[string]string {
	sep := "|"
	if !strings.Contains(raw, "|") && strings.Contains(raw, ";") {
		sep = ";"
	}
	out := map[string]string{}
	for rest := strings.TrimSpace(raw); rest != ""; {
		var part string
		part, rest = nextSep(rest, sep[0])
		if k, v, ok := strings.Cut(part, ":"); ok {
			if k = strings.TrimSpace(k); k != "" {
				out[k] = strings.TrimSpace(v)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
