package parser

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

var surgeProxyKeywords = map[string]bool{
	"ss":           true,
	"custom":       true,
	"vmess":        true,
	"vless":        true,
	"trojan":       true,
	"snell":        true,
	"http":         true,
	"https":        true,
	"socks5":       true,
	"socks5-tls":   true,
	"hysteria2":    true,
	"tuic":         true,
	"tuic-v5":      true,
	"anytls":       true,
	"wireguard":    true,
	"ssh":          true,
	"trust-tunnel": true,
	"direct":       true,
	"reject":       true,
	"reject-tinygif": true,
	"reject-drop":    true,
	"reject-no-drop": true,
}

type surgeKeystoreEntry struct {
	typ       string
	base64Raw string
	decoded   string
}

type surgeSectionLine struct {
	key string
	val string
}

// looksLikeSurge checks whether text is a Surge INI config or standalone Surge proxy-list.
func looksLikeSurge(s string) bool {
	if strings.Contains(s, "[Proxy]") {
		return true
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			continue
		}
		if isKnownLink(line) {
			return false
		}
		_, rhs, ok := splitSurgeAssignment(line)
		if !ok {
			continue
		}
		parts, ok := splitSurgeArgsStrict(rhs)
		if !ok || len(parts) < 2 {
			continue
		}
		kw := strings.ToLower(strings.TrimSpace(parts[0]))
		if surgeProxyKeywords[kw] && kw != "direct" && kw != "reject" {
			return true
		}
	}
	return false
}

// parseSurge parses both full Surge .conf documents (with [Proxy], [WireGuard ...], [Keystore])
// and standalone Surge proxy-list files (plain "Name = type, server, port, ..." lines).
func parseSurge(raw string) (ParseResult, bool) {
	if !looksLikeSurge(raw) {
		return ParseResult{}, false
	}

	hasExplicitConfig := strings.Contains(raw, "[Proxy]") || strings.Contains(raw, "[General]")
	var proxyLines []string
	wgSections := map[string][]surgeSectionLine{}
	keystore := map[string]surgeKeystoreEntry{}

	currentSection := ""
	if !hasExplicitConfig {
		currentSection = "proxy"
	}

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			currentSection = sec
			continue
		}

		lowerSec := strings.ToLower(currentSection)
		switch {
		case lowerSec == "proxy":
			proxyLines = append(proxyLines, line)
		case strings.HasPrefix(lowerSec, "wireguard "):
			secName := strings.TrimSpace(currentSection[len("WireGuard "):])
			if k, v, ok := splitSurgeAssignment(line); ok {
				wgSections[secName] = append(wgSections[secName], surgeSectionLine{
					key: strings.ToLower(strings.TrimSpace(k)),
					val: strings.TrimSpace(v),
				})
			}
		case lowerSec == "keystore":
			if name, rhs, ok := splitSurgeAssignment(line); ok {
				name = unquoteSurge(strings.TrimSpace(name))
				if args, ok := splitSurgeArgsStrict(rhs); ok {
					params := parseSurgeKV(args)
					entry := surgeKeystoreEntry{
						typ:       strings.ToLower(strings.TrimSpace(params["type"])),
						base64Raw: strings.TrimSpace(params["base64"]),
					}
					if entry.base64Raw != "" {
						if decoded, err := base64.StdEncoding.DecodeString(entry.base64Raw); err == nil {
							entry.decoded = string(decoded)
						} else if decoded, ok := decodeBase64Bytes(entry.base64Raw); ok {
							entry.decoded = string(decoded)
						}
					} else if v := strings.TrimSpace(firstNonEmptyString(params["key"], params["hex"], params["value"])); v != "" {
						entry.base64Raw = v
						entry.decoded = v
					}
					if name != "" && (entry.base64Raw != "" || entry.decoded != "") {
						keystore[name] = entry
					}
				}
			}
		}
	}

	if len(proxyLines) == 0 {
		return ParseResult{}, false
	}

	var res ParseResult
	for _, line := range proxyLines {
		p, state := parseSurgeProxyLine(line, wgSections, keystore)
		switch state {
		case surgeLineParsed:
			res.Nodes = append(res.Nodes, p)
		case surgeLineIgnored:
			// Built-in policies like direct / reject are ignored silently.
		case surgeLineInvalid:
			res.BadLines++
		}
	}
	return res, true
}

type surgeLineState int

const (
	surgeLineParsed surgeLineState = iota
	surgeLineIgnored
	surgeLineInvalid
)

func parseSurgeProxyLine(line string, wgSections map[string][]surgeSectionLine, keystore map[string]surgeKeystoreEntry) (model.Proxy, surgeLineState) {
	lhs, rhs, ok := splitSurgeAssignment(line)
	if !ok {
		return model.Proxy{}, surgeLineInvalid
	}
	name := unquoteSurge(strings.TrimSpace(lhs))
	args, ok := splitSurgeArgsStrict(rhs)
	if !ok || len(args) == 0 {
		return model.Proxy{}, surgeLineInvalid
	}
	proto := strings.ToLower(strings.TrimSpace(args[0]))
	switch proto {
	case "direct", "reject", "reject-tinygif", "reject-drop", "reject-no-drop", "reject-no-drop-tinygif":
		return model.Proxy{}, surgeLineIgnored
	}

	if proto == "wireguard" {
		return parseSurgeWireGuard(name, args[1:], wgSections, keystore)
	}

	if len(args) < 3 {
		return model.Proxy{}, surgeLineInvalid
	}
	server := unquoteSurge(strings.TrimSpace(args[1]))
	port, ok := parsePort(unquoteSurge(strings.TrimSpace(args[2])))
	if !ok || server == "" {
		return model.Proxy{}, surgeLineInvalid
	}

	rest := args[3:]
	p := model.Proxy{
		Name:   name,
		Server: server,
		Port:   port,
	}

	switch proto {
	case "custom":
		// Surge 2 legacy SS: custom, server, port, method, password, module_url, [k=v...]
		if len(rest) < 2 {
			return model.Proxy{}, surgeLineInvalid
		}
		cipher := unquoteSurge(rest[0])
		password := unquoteSurge(rest[1])
		kvStart := 2
		if len(rest) > 2 && !strings.Contains(rest[2], "=") {
			kvStart = 3 // skip SSEncrypt module URL
		}
		kv := parseSurgeKV(rest[kvStart:])
		p.Type = model.ProxySS
		p.SS = &model.SSConfig{Cipher: cipher, Password: password}
		applySurgeSSParams(&p, kv)
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "ss":
		kv := parseSurgeKV(rest)
		cipher := kv["encrypt-method"]
		if cipher == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		p.Type = model.ProxySS
		p.SS = &model.SSConfig{
			Cipher:   cipher,
			Password: kv["password"],
		}
		applySurgeSSParams(&p, kv)
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "vmess":
		kv := parseSurgeKV(rest)
		uuid := kv["username"]
		if uuid == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		cipher := kv["encrypt-method"]
		if cipher == "" {
			cipher = "auto"
		}
		p.Type = model.ProxyVMess
		p.VMess = &model.VMessConfig{
			UUID:    uuid,
			AlterID: 0,
			Cipher:  cipher,
		}
		if b, ok := parseBool(kv["tls"]); ok {
			p.TLS.Enabled = b
		}
		applySurgeWSTransport(&p, kv)
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "vless":
		kv := parseSurgeKV(rest)
		uuid := kv["username"]
		if uuid == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		p.Type = model.ProxyVLESS
		p.VLESS = &model.VLESSConfig{
			UUID:       uuid,
			Flow:       kv["flow"],
			Encryption: kv["encryption"],
		}
		if b, ok := parseBool(kv["tls"]); ok && b {
			p.TLS.Enabled = true
		}
		if pub := kv["reality-public-key"]; pub != "" {
			p.TLS.Enabled = true
			p.TLS.Reality = &model.RealityConfig{
				PublicKey:     pub,
				ShortID:       kv["reality-short-id"],
				MLDSA65Verify: kv["reality-mldsa65-verify"],
			}
		}
		if b, ok := parseBool(kv["grpc"]); ok && b {
			p.Transport.Network = "grpc"
			p.Transport.ServiceName = kv["grpc-service-name"]
			p.Transport.GRPCMode = kv["grpc-mode"]
			p.Transport.GRPCAuthority = kv["grpc-authority"]
		} else if b, ok := parseBool(kv["xhttp"]); ok && b {
			p.Transport.Network = "xhttp"
			p.Transport.Path = kv["xhttp-path"]
			p.Transport.XHTTPHost = kv["xhttp-host"]
			p.Transport.Host = kv["xhttp-host"]
			p.Transport.XHTTPMode = kv["xhttp-mode"]
		} else {
			applySurgeWSTransport(&p, kv)
		}
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "trojan":
		kv := parseSurgeKV(rest)
		password := kv["password"]
		if password == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		p.Type = model.ProxyTrojan
		p.TLS.Enabled = true
		p.Trojan = &model.TrojanConfig{Password: password}
		applySurgeWSTransport(&p, kv)
		applySurgeShadowTLS(&p, kv)
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "snell":
		kv := parseSurgeKV(rest)
		psk := kv["psk"]
		if psk == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		ver := 1
		if v, err := strconv.Atoi(kv["version"]); err == nil && v > 0 {
			ver = v
		}
		p.Type = model.ProxySnell
		p.Snell = &model.SnellConfig{
			PSK:      psk,
			Version:  ver,
			ObfsMode: kv["obfs"],
			ObfsHost: kv["obfs-host"],
			Mode:     kv["mode"],
		}
		applySurgeShadowTLS(&p, kv)
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "http", "https":
		p.Type = model.ProxyHTTP
		p.TLS.Enabled = proto == "https"
		user, pass, kvRest := extractPositionalCreds(rest)
		kv := parseSurgeKV(kvRest)
		if kv["username"] != "" {
			user = kv["username"]
		}
		if kv["password"] != "" {
			pass = kv["password"]
		}
		p.HTTP = &model.HTTPConfig{
			Username: user,
			Password: pass,
			Headers:  parseSurgeHeaders(kv["headers"]),
		}
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "socks5", "socks5-tls":
		p.Type = model.ProxySOCKS5
		p.TLS.Enabled = proto == "socks5-tls"
		user, pass, kvRest := extractPositionalCreds(rest)
		kv := parseSurgeKV(kvRest)
		if kv["username"] != "" {
			user = kv["username"]
		}
		if kv["password"] != "" {
			pass = kv["password"]
		}
		p.SOCKS5 = &model.SOCKS5Config{
			Username: user,
			Password: pass,
		}
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "hysteria2":
		kv := parseSurgeKV(rest)
		password := kv["password"]
		if password == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		p.Type = model.ProxyHysteria2
		p.TLS.Enabled = true
		cfg := &model.Hysteria2Config{
			Password:    password,
			Ports:       strings.ReplaceAll(kv["port-hopping"], ";", ","),
			HopInterval: kv["port-hopping-interval"],
			Down:        kv["download-bandwidth"],
		}
		if sp := kv["salamander-password"]; sp != "" {
			cfg.Obfs = "salamander"
			cfg.ObfsPassword = sp
		} else if gp := kv["gecko-password"]; gp != "" {
			cfg.Obfs = "gecko"
			cfg.ObfsPassword = gp
		}
		if b, ok := parseBool(kv["ecn"]); ok {
			cfg.ECN = model.BoolPtr(b)
		}
		p.Hysteria2 = cfg
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "tuic", "tuic-v5":
		kv := parseSurgeKV(rest)
		p.Type = model.ProxyTUIC
		p.TLS.Enabled = true
		cfg := &model.TUICConfig{
			Ports:       strings.ReplaceAll(kv["port-hopping"], ";", ","),
			HopInterval: kv["port-hopping-interval"],
		}
		if proto == "tuic" && kv["token"] != "" {
			cfg.Version = 4
			cfg.Token = kv["token"]
		} else if kv["uuid"] != "" && kv["password"] != "" {
			cfg.Version = 5
			cfg.UUID = kv["uuid"]
			cfg.Password = kv["password"]
		} else {
			return model.Proxy{}, surgeLineInvalid
		}
		if b, ok := parseBool(kv["ecn"]); ok {
			cfg.ECN = model.BoolPtr(b)
		}
		p.TUIC = cfg
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "anytls":
		kv := parseSurgeKV(rest)
		password := kv["password"]
		if password == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		p.Type = model.ProxyAnyTLS
		p.TLS.Enabled = true
		cfg := &model.AnyTLSConfig{Password: password}
		if b, ok := parseBool(kv["reuse"]); ok {
			cfg.Reuse = model.BoolPtr(b)
		}
		p.AnyTLS = cfg
		applySurgeShadowTLS(&p, kv)
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "ssh":
		kv := parseSurgeKV(rest)
		user := kv["username"]
		if user == "" {
			return model.Proxy{}, surgeLineInvalid
		}
		priv := kv["private-key"]
		if entry, ok := keystore[priv]; ok {
			if entry.typ != "" && entry.typ != "openssh-private-key" {
				return model.Proxy{}, surgeLineInvalid
			}
			priv = entry.decoded
		}
		var hostKeys []string
		if fp := kv["server-fingerprint"]; fp != "" {
			hostKeys = append(hostKeys, fp)
		}
		p.Type = model.ProxySSH
		p.SSH = &model.SSHConfig{
			Username:   user,
			Password:   kv["password"],
			PrivateKey: priv,
			HostKeys:   hostKeys,
		}
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed

	case "trust-tunnel":
		kv := parseSurgeKV(rest)
		p.Type = model.ProxyTrustTunnel
		p.TLS.Enabled = true
		quic, _ := parseBool(kv["h3"])
		p.TrustTunnel = &model.TrustTunnelConfig{
			Username: kv["username"],
			Password: kv["password"],
			QUIC:     quic,
		}
		applySurgeCommonParams(&p, kv)
		return p, surgeLineParsed
	}

	return model.Proxy{}, surgeLineInvalid
}

func parseSurgeWireGuard(name string, rest []string, wgSections map[string][]surgeSectionLine, keystore map[string]surgeKeystoreEntry) (model.Proxy, surgeLineState) {
	kv := parseSurgeKV(rest)
	secName := kv["section-name"]
	if secName == "" {
		return model.Proxy{}, surgeLineInvalid
	}
	lines, ok := wgSections[secName]
	if !ok || len(lines) == 0 {
		return model.Proxy{}, surgeLineInvalid
	}

	cfg := &model.WireGuardConfig{}
	for _, sl := range lines {
		switch sl.key {
		case "private-key":
			cfg.PrivateKey = normalizeWireGuardKey(unquoteSurge(sl.val))
		case "private-key-keystore-name":
			ksName := unquoteSurge(sl.val)
			entry, exists := keystore[ksName]
			if !exists {
				return model.Proxy{}, surgeLineInvalid
			}
			if entry.typ != "" && entry.typ != "wireguard-private-key" && entry.typ != "generic" {
				return model.Proxy{}, surgeLineInvalid
			}
			rawKey := entry.base64Raw
			if rawKey == "" {
				rawKey = strings.TrimSpace(entry.decoded)
			}
			cfg.PrivateKey = normalizeWireGuardKey(rawKey)
		case "self-ip":
			cfg.SelfIP = unquoteSurge(sl.val)
		case "self-ip-v6":
			cfg.SelfIPv6 = unquoteSurge(sl.val)
		case "mtu":
			if n, err := strconv.Atoi(sl.val); err == nil {
				cfg.MTU = n
			}
		case "dns-server":
			for _, d := range strings.Split(sl.val, ",") {
				if t := strings.TrimSpace(d); t != "" {
					cfg.DNS = append(cfg.DNS, t)
				}
			}
		case "peer":
			groups, ok := splitSurgePeerGroups(sl.val)
			if !ok {
				return model.Proxy{}, surgeLineInvalid
			}
			for _, inner := range groups {
				peerArgs, ok := splitSurgeArgsStrict(inner)
				if !ok {
					return model.Proxy{}, surgeLineInvalid
				}
				pkv := parseSurgeKV(peerArgs)
				host, port, ok := parseHostPort(pkv["endpoint"])
				if !ok || pkv["public-key"] == "" {
					return model.Proxy{}, surgeLineInvalid
				}
				peer := model.WireGuardPeer{
					Server:       host,
					Port:         port,
					PublicKey:    normalizeWireGuardKey(pkv["public-key"]),
					PreSharedKey: normalizeWireGuardKey(pkv["preshared-key"]),
				}
				if aips := pkv["allowed-ips"]; aips != "" {
					for _, a := range strings.Split(aips, ",") {
						if t := strings.TrimSpace(a); t != "" {
							peer.AllowedIPs = append(peer.AllowedIPs, t)
						}
					}
				}
				if cid := pkv["client-id"]; cid != "" {
					for _, part := range strings.Split(cid, "/") {
						if n, err := strconv.Atoi(strings.TrimSpace(part)); err == nil {
							peer.Reserved = append(peer.Reserved, n)
						}
					}
				}
				if ka, err := strconv.Atoi(pkv["keepalive"]); err == nil && ka > 0 {
					peer.KeepAlive = ka
				}
				cfg.Peers = append(cfg.Peers, peer)
			}
		}
	}

	if cfg.PrivateKey == "" || len(cfg.Peers) == 0 {
		return model.Proxy{}, surgeLineInvalid
	}

	p := model.Proxy{
		Type:      model.ProxyWireGuard,
		Name:      name,
		Server:    cfg.Peers[0].Server,
		Port:      cfg.Peers[0].Port,
		WireGuard: cfg,
	}
	if len(cfg.Peers) == 1 {
		p0 := cfg.Peers[0]
		cfg.PublicKey = p0.PublicKey
		cfg.PreSharedKey = p0.PreSharedKey
		cfg.AllowedIPs = p0.AllowedIPs
		cfg.Reserved = p0.Reserved
		cfg.KeepAlive = p0.KeepAlive
		cfg.Peers = nil
	}
	applySurgeCommonParams(&p, kv)
	return p, surgeLineParsed
}

func applySurgeSSParams(p *model.Proxy, kv map[string]string) {
	if obfs := strings.ToLower(kv["obfs"]); obfs != "" {
		p.SS.Plugin = "obfs"
		opts := map[string]string{"mode": obfs}
		if h := kv["obfs-host"]; h != "" {
			opts["host"] = h
		}
		if u := kv["obfs-uri"]; u != "" {
			opts["uri"] = u
		}
		p.SS.PluginOpts = opts
	}
	if up, err := strconv.Atoi(kv["udp-port"]); err == nil && up > 0 {
		p.SS.UDPPort = up
	}
	applySurgeShadowTLS(p, kv)
}

func applySurgeShadowTLS(p *model.Proxy, kv map[string]string) {
	pw := kv["shadow-tls-password"]
	sni := kv["shadow-tls-sni"]
	verStr := kv["shadow-tls-version"]
	if pw == "" && sni == "" && verStr == "" {
		return
	}
	ver := 2
	if v, err := strconv.Atoi(verStr); err == nil && v > 0 {
		ver = v
	}
	p.TLS.Enabled = true
	p.TLS.ShadowTLS = &model.ShadowTLSConfig{
		Version:  ver,
		Password: pw,
		SNI:      sni,
	}
}

func applySurgeWSTransport(p *model.Proxy, kv map[string]string) {
	wsOn, _ := parseBool(kv["ws"])
	httpUpgrade, _ := parseBool(kv["ws-http-upgrade"])
	if !wsOn && !httpUpgrade {
		return
	}
	if httpUpgrade {
		p.Transport.Network = "httpupgrade"
	} else {
		p.Transport.Network = "ws"
	}
	if path := kv["ws-path"]; path != "" {
		p.Transport.Path = path
	}
	if hdrs := parseSurgeHeaders(kv["ws-headers"]); len(hdrs) > 0 {
		p.Transport.Headers = hdrs
		if h := hdrs["Host"]; h != "" {
			p.Transport.Host = h
		} else if h := hdrs["host"]; h != "" {
			p.Transport.Host = h
		}
	}
}

func applySurgeCommonParams(p *model.Proxy, kv map[string]string) {
	if sni := kv["sni"]; sni != "" {
		p.TLS.SNI = sni
	}
	if b, ok := parseBool(kv["skip-cert-verify"]); ok {
		p.TLS.SkipCertVerify = model.BoolPtr(b)
	}
	if alpn := kv["alpn"]; alpn != "" {
		p.TLS.ALPN = splitALPN(alpn)
	}
	if fp := kv["client-fingerprint"]; fp != "" {
		p.TLS.ClientFingerprint = fp
	}
	if sha := kv["server-cert-fingerprint-sha256"]; sha != "" {
		p.TLS.Fingerprint = sha
	}
	if cvn := kv["server-cert-verify-name"]; cvn != "" {
		p.TLS.ServerCertVerifyName = cvn
	}
	if ech := kv["ech-config"]; ech != "" {
		p.TLS.ECH = &model.ECHConfig{Enable: true, Config: ech}
	}
	if b, ok := parseBool(kv["udp-relay"]); ok {
		p.UDP = model.BoolPtr(b)
	}
	if b, ok := parseBool(kv["tfo"]); ok {
		p.TFO = model.BoolPtr(b)
	}
	if up := kv["underlying-proxy"]; up != "" {
		p.UnderlyingProxy = up
	}
	if iface := kv["interface"]; iface != "" {
		p.InterfaceName = iface
	}
	if ipv := kv["ip-version"]; ipv != "" {
		p.IPVersion = ipv
	}
}

func extractPositionalCreds(rest []string) (user, pass string, kvRest []string) {
	if len(rest) >= 2 && !strings.Contains(rest[0], "=") && !strings.Contains(rest[1], "=") {
		return unquoteSurge(rest[0]), unquoteSurge(rest[1]), rest[2:]
	}
	if len(rest) >= 1 && !strings.Contains(rest[0], "=") {
		return unquoteSurge(rest[0]), "", rest[1:]
	}
	return "", "", rest
}

func parseSurgeHeaders(raw string) map[string]string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	out := map[string]string{}
	for _, part := range strings.Split(raw, "|") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if k != "" {
				out[k] = v
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseSurgeKV(items []string) map[string]string {
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := unquoteSurge(strings.TrimSpace(v))
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// splitSurgeAssignment splits "key = value" at the first '=' outside double quotes.
func splitSurgeAssignment(line string) (string, string, bool) {
	inQuote := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if c == '=' && !inQuote {
			return line[:i], line[i+1:], true
		}
	}
	return "", "", false
}

// splitSurgePeerGroups extracts one or more top-level "(...)" peer blocks from a Surge peer line.
func splitSurgePeerGroups(val string) ([]string, bool) {
	items, ok := splitSurgeArgsStrict(val)
	if !ok || len(items) == 0 {
		return nil, false
	}
	var groups []string
	for _, it := range items {
		it = strings.TrimSpace(it)
		if it == "" {
			continue
		}
		if strings.HasPrefix(it, "(") && strings.HasSuffix(it, ")") {
			groups = append(groups, strings.TrimSpace(it[1:len(it)-1]))
		} else if len(items) == 1 {
			groups = append(groups, it)
		} else {
			return nil, false
		}
	}
	if len(groups) == 0 {
		return nil, false
	}
	return groups, true
}

// splitSurgeArgsStrict splits comma-separated Surge arguments while honoring double quotes and parentheses.
// Returns false on unclosed quotes or unbalanced parentheses.
func splitSurgeArgsStrict(s string) ([]string, bool) {
	var parts []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	parenDepth := 0

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			cur.WriteByte(c)
			continue
		}
		if !inQuote {
			if c == '(' {
				parenDepth++
			} else if c == ')' {
				if parenDepth == 0 {
					return nil, false
				}
				parenDepth--
			} else if c == ',' && parenDepth == 0 {
				parts = append(parts, strings.TrimSpace(cur.String()))
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(c)
	}
	if inQuote || escaped || parenDepth != 0 {
		return nil, false
	}
	if tail := strings.TrimSpace(cur.String()); tail != "" {
		parts = append(parts, tail)
	}
	return parts, true
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// normalizeWireGuardKey converts 64-char hex WireGuard keys (including base64-encoded hex)
// into standard 44-char base64 expected by WireGuard/mihomo.
func normalizeWireGuardKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	if b, ok := decodeBase64Bytes(s); ok {
		if len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b)
		}
		trimmed := strings.TrimSpace(string(b))
		if len(trimmed) == 64 {
			if hb, err := hex.DecodeString(trimmed); err == nil && len(hb) == 32 {
				return base64.StdEncoding.EncodeToString(hb)
			}
		}
	}
	return s
}

func unquoteSurge(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		inner = strings.ReplaceAll(inner, `\\`, `\`)
		return inner
	}
	return s
}
