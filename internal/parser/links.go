package parser

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

func unescapeOnce(s string) string {
	if v, err := url.PathUnescape(s); err == nil {
		return v
	}
	return s
}

func fragmentName(raw string) string {
	_, fragment, _ := strings.Cut(raw, "#")
	return unescapeOnce(fragment)
}

func linkPayload(link, scheme string) (string, string) {
	body, _, _ := strings.Cut(strings.TrimPrefix(link, scheme+"://"), "#")
	payload, query, _ := strings.Cut(body, "?")
	return payload, query
}

type queryValues url.Values

func (q queryValues) str(keys ...string) string {
	for _, key := range keys {
		if values := q[key]; len(values) > 0 && values[0] != "" {
			return values[0]
		}
	}
	return ""
}

func applyCommonQuery(p *model.Proxy, q queryValues) {
	p.UDP, p.TFO = boolValue(q.str("udp")), boolValue(q.str("tfo"))
}

func setHostHeader(t *model.TransportConfig, host string) {
	if host != "" {
		t.Host, t.Headers = host, map[string]string{"Host": host}
	}
}

func headerHost(headers map[string]string) string { return firstStr(headers["Host"], headers["host"]) }

func applyTLSQuery(t *model.TLSConfig, q queryValues, insecureKeys ...string) {
	setStr(&t.SNI, q.str("sni", "servername"))
	for _, key := range insecureKeys {
		if b := boolValue(q.str(key)); b != nil {
			t.SkipCertVerify = b
		}
	}
	t.ALPN = splitCSV(q.str("alpn"))
	t.ClientFingerprint, t.Fingerprint = q.str("fp"), q.str("pinSHA256", "pcs")
	if ech := q.str("ech"); ech != "" {
		t.ECH = &model.ECHConfig{Enable: true, Config: ech}
	}
}

func normalizeOBFSOpts(opts map[string]string) map[string]string {
	if opts == nil {
		opts = map[string]string{}
	}
	for _, alias := range [][2]string{{"obfs", "mode"}, {"obfs-host", "host"}, {"obfs-uri", "uri"}} {
		if value, ok := opts[alias[0]]; ok {
			if _, exists := opts[alias[1]]; !exists {
				opts[alias[1]] = value
			}
			delete(opts, alias[0])
		}
	}
	return opts
}

func applySSPlugin(p *model.Proxy, raw string, q queryValues) {
	name, opts := "", map[string]string{}
	var parts [32]string
	n, _ := splitDelim(raw, ';', sipPlugin, parts[:])
	for i, part := range parts[:n] {
		if key, value, ok := cutQuoted(part, '=', sipPlugin); ok {
			if key = strings.TrimSpace(unescapeField(key, false)); key != "" {
				opts[key] = unescapeField(value, false)
			}
		} else if i == 0 {
			name = lowerTrim(unescapeField(part, false))
		}
	}
	for key, values := range q {
		if key, ok := strings.CutPrefix(key, "plugin-opts."); ok && len(values) != 0 {
			opts[key] = values[0]
		}
	}
	switch name {
	case "shadow-tls", "shadowtls":
		setShadowTLS(&p.TLS, atoiDef(opts["version"], 2), opts["password"], firstStr(opts["sni"], opts["host"]))
		return
	case "obfs", "obfs-local", "simple-obfs":
		name, opts = "obfs", normalizeOBFSOpts(opts)
	}
	p.SS.Plugin = name
	if len(opts) > 0 {
		p.SS.PluginOpts = opts
	}
}

func parseSS(link string) (model.Proxy, bool) {
	body, rawQuery := linkPayload(link, "ss")
	at := strings.LastIndexByte(body, '@')
	legacy := at < 0
	if legacy {
		var ok bool
		body, ok = decodeBase64(body)
		at = strings.LastIndexByte(body, '@')
		if !ok || at < 0 {
			return model.Proxy{}, false
		}
	}
	credentials, hostport := body[:at], body[at+1:]
	plain := !legacy && strings.Contains(credentials, ":")
	if !legacy && !plain {
		var ok bool
		if credentials, ok = decodeBase64(credentials); !ok {
			return model.Proxy{}, false
		}
	}
	method, password, ok := strings.Cut(credentials, ":")
	if plain {
		method, password = unescapeOnce(method), unescapeOnce(password)
	}
	hostport, _, _ = strings.Cut(hostport, "/")
	host, port, valid := parseHostPort(hostport)
	if !ok || !valid || method == "" {
		return model.Proxy{}, false
	}
	query, _ := url.ParseQuery(rawQuery)
	q := queryValues(query)
	p := model.Proxy{Type: model.ProxySS, Name: fragmentName(link), Server: host, Port: port}
	uot, _ := parseBool(q.str("udp-over-tcp"))
	p.SS = &model.SSConfig{Cipher: method, Password: password, UDPOverTCP: uot}
	applyCommonQuery(&p, q)
	if plugin := q.str("plugin"); plugin != "" {
		applySSPlugin(&p, plugin, q)
	}
	return p, true
}

func parseSSR(link string) (model.Proxy, bool) {
	name := fragmentName(link)
	body, _, _ := strings.Cut(strings.TrimPrefix(link, "ssr://"), "#")
	dec, ok := decodeBase64(body)
	if !ok {
		return model.Proxy{}, false
	}
	dec, paramStr, hasQuery := strings.Cut(dec, "/?")
	if !hasQuery {
		dec, paramStr, _ = strings.Cut(dec, "?")
	}
	f := strings.Split(dec, ":")
	if len(f) != 6 {
		return model.Proxy{}, false
	}
	port, ok := parsePort(f[1])
	pw, pok := decodeBase64(f[5])
	if !ok || f[0] == "" || !pok {
		return model.Proxy{}, false
	}
	q, _ := url.ParseQuery(paramStr)
	b64v := func(k string) string {
		v := q.Get(k)
		if d, ok := decodeBase64(v); ok {
			return d
		}
		return v
	}
	return model.Proxy{Type: model.ProxySSR, Name: firstStr(b64v("remarks"), name), Server: f[0], Port: port, SSR: &model.SSRConfig{
		Cipher: f[3], Password: pw, Protocol: f[2], ProtocolParam: b64v("protoparam"), Obfs: f[4], ObfsParam: b64v("obfsparam"),
	}}, true
}

func lowerTrim(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func normNetwork(s string) string {
	s = strings.ToLower(s)
	if s == "raw" || s == "" {
		return "tcp"
	}
	return s
}

func isTLSSec(s string) bool {
	s = strings.ToLower(s)
	return s == "tls" || s == "reality"
}

func queryTLSFlag(q queryValues, def bool) bool {
	flag := q.str("tls", "security")
	if b, ok := parseBool(flag); ok {
		return b
	}
	if flag != "" {
		return strings.EqualFold(flag, "tls")
	}
	return def
}

func jsonString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		case bool:
			return strconv.FormatBool(v)
		}
	}
	return ""
}

func parseVMess(link string) (model.Proxy, bool) {
	body, _, _ := strings.Cut(strings.TrimPrefix(link, "vmess://"), "#")
	if dec, ok := decodeBase64(body); ok {
		var m map[string]any
		if json.Unmarshal([]byte(dec), &m) == nil {
			ji := func(k string) int { n, _ := strconv.Atoi(jsonString(m, k)); return n }
			tlsStr, host := strings.ToLower(jsonString(m, "tls")), jsonString(m, "host")
			p := model.Proxy{
				Type: model.ProxyVMess, Name: jsonString(m, "ps"), Server: jsonString(m, "add"), Port: ji("port"), VMess: &model.VMessConfig{UUID: jsonString(m, "id"), AlterID: ji("aid"), Cipher: firstStr(jsonString(m, "scy", "security"), "auto")}, Transport: model.TransportConfig{Network: normNetwork(jsonString(m, "net")), Path: jsonString(m, "path"), Host: host},
			}
			p.TLS.Enabled = tlsStr == "tls" || tlsStr == "true"
			p.TLS.SNI, p.TLS.ALPN, p.TLS.ClientFingerprint = jsonString(m, "sni"), splitCSV(jsonString(m, "alpn")), jsonString(m, "fp")
			if b, ok := parseBool(jsonString(m, "allowInsecure", "allow_insecure")); ok {
				p.TLS.SkipCertVerify = model.BoolPtr(b)
			}
			if p.Transport.Network == "grpc" {
				p.Transport.ServiceName = jsonString(m, "serviceName", "service_name", "path")
				if t := strings.ToLower(jsonString(m, "type")); t == "gun" || t == "multi" {
					p.Transport.GRPCMode = t
				}
			}
			setHostHeader(&p.Transport, host)
			return p, p.Server != "" && p.ValidPort() && p.VMess.UUID != ""
		}
	}
	return parseOtherURI(link, "vmess")
}

func parseShadowrocketVLESS(link string, p *model.Proxy) (string, queryValues, bool) {
	body, rawQuery := linkPayload(link, "vless")
	decoded, ok := decodeBase64(body)
	at := strings.LastIndexByte(decoded, '@')
	if !ok || at <= 0 {
		return "", nil, false
	}
	uuid := decoded[:at]
	if _, after, found := strings.Cut(uuid, ":"); found {
		uuid = after
	}
	p.Server, p.Port, ok = parseHostPort(decoded[at+1:])
	q, _ := url.ParseQuery(rawQuery)
	return strings.TrimSpace(uuid), queryValues(q), ok && strings.TrimSpace(uuid) != ""
}

func configureURIV2(p *model.Proxy, typ, user string, q queryValues, shadowrocket bool) bool {
	pw := firstStr(user, q.str("password"))
	if (typ != "trojan" && user == "") || (typ == "trojan" && pw == "") {
		return false
	}
	t := &p.Transport
	network, host, path := q.str("type"), q.str("host"), q.str("path")
	security := strings.ToLower(q.str("security"))
	flow := q.str("flow")
	if shadowrocket {
		network, host = q.str("type", "obfs"), q.str("host", "obfsParam")
		if strings.EqualFold(network, "websocket") {
			network = "ws"
		}
		if flow == "" {
			switch strings.TrimSpace(q.str("xtls")) {
			case "1":
				flow = "xtls-rprx-direct"
			case "2":
				flow = "xtls-rprx-vision"
			}
		}
		p.Name = firstStr(p.Name, q.str("remark", "remarks"))
		p.TLS.SNI = q.str("sni", "peer", "servername")
	}
	pub := q.str("pbk")
	switch typ {
	case "vmess":
		p.Type, p.VMess = model.ProxyVMess, &model.VMessConfig{
			UUID: user, AlterID: atoiDef(q.str("aid"), 0), Cipher: firstStr(q.str("scy", "encryption"), "auto"),
		}
		network = q.str("type", "net")
		p.TLS.Enabled = isTLSSec(q.str("tls", "security")) || strings.EqualFold(q.str("tls"), "true")
	case "vless":
		p.Type, p.VLESS = model.ProxyVLESS, &model.VLESSConfig{UUID: user, Flow: flow, Encryption: firstStr(q.str("encryption"), "none")}
		p.TLS.Enabled = isTLSSec(security)
		if shadowrocket {
			tls, _ := parseBool(q.str("tls"))
			p.TLS.Enabled = p.TLS.Enabled || tls || pub != ""
		}
	case "trojan":
		p.Type, p.Trojan = model.ProxyTrojan, &model.TrojanConfig{Password: pw}
		p.TLS.Enabled = (security != "none" && security != "false") || pub != ""
	}
	if typ != "vmess" && (pub != "" || (!shadowrocket && security == "reality")) {
		p.TLS.Reality = &model.RealityConfig{PublicKey: pub, ShortID: q.str("sid")}
	}
	t.Network, t.Path = normNetwork(network), path
	setHostHeader(t, host)
	switch t.Network {
	case "grpc":
		t.ServiceName = q.str("serviceName", "service_name", "path")
		switch {
		case typ == "vmess":
			t.ServiceName, t.GRPCMode = q.str("serviceName"), q.str("mode")
		case shadowrocket:
			t.Path = ""
		case typ == "vless":
			t.GRPCMode, t.GRPCAuthority = q.str("mode"), q.str("authority")
		}
	case "xhttp":
		if typ == "vless" && !shadowrocket {
			t.XHTTPMode, t.XHTTPHost, t.Host = q.str("mode"), host, ""
		}
	}
	applyTLSQuery(&p.TLS, q, "allowInsecure", "insecure")
	if typ == "trojan" {
		setStr(&p.TLS.SNI, q.str("peer"))
	}
	return true
}

func formatBandwidth(primary, mbps string) string {
	if v := strings.TrimSpace(primary); v != "" {
		return v
	}
	if v := strings.TrimSpace(mbps); v != "" {
		if _, err := strconv.Atoi(v); err == nil {
			return v + " Mbps"
		}
		return v
	}
	return ""
}

func parseIntList(s, delimiters string) []int {
	fields := strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(delimiters, r) })
	var out []int
	for _, f := range fields {
		if n, err := strconv.Atoi(strings.TrimSpace(f)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// parseOtherURI parses the share links that use a standard URL authority.
func parseOtherURI(link, typ string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Proxy{}, false
	}
	defaultPort := ""
	q := queryValues(u.Query())
	p := model.Proxy{Name: fragmentName(u.String()), Server: u.Hostname()}
	switch typ {
	case "http", "https":
		p.TLS.Enabled = queryTLSFlag(q, u.Scheme == "https")
		defaultPort = "80"
		if p.TLS.Enabled {
			defaultPort = "443"
		}
	case "hysteria2", "hy2", "tuic":
		defaultPort = "443"
	case "socks", "socks5", "socks5-tls":
		defaultPort = "1080"
	case "wireguard", "wg":
		defaultPort = "51820"
	}
	user := u.User.Username()
	password, hasPassword := u.User.Password()
	port, valid := parsePort(firstStr(u.Port(), defaultPort))
	p.Port = port
	shadowrocket := false
	if typ == "vless" {
		p.Name = fragmentName(link)
		if !valid || user == "" || p.Server == "" {
			user, q, valid = parseShadowrocketVLESS(link, &p)
			shadowrocket = true
		}
	}
	if !valid || p.Server == "" {
		return model.Proxy{}, false
	}
	insecure := []string{"insecure", "allowInsecure"}
	switch typ {
	case "vmess", "vless", "trojan":
		if !configureURIV2(&p, typ, user, q, shadowrocket) {
			return model.Proxy{}, false
		}
		insecure = nil
	case "http", "https":
		p.Type = model.ProxyHTTP
		p.HTTP = &model.HTTPConfig{Username: firstStr(user, q.str("username")), Password: firstStr(password, q.str("password"))}
		insecure = append(insecure, "allow_insecure")
	case "socks", "socks5", "socks5-tls":
		p.Type, p.TLS.Enabled = model.ProxySOCKS5, queryTLSFlag(q, typ == "socks5-tls")
		p.SOCKS5 = &model.SOCKS5Config{Username: user, Password: password}
		insecure = append(insecure, "allow_insecure")
	case "anytls":
		pw := firstStr(user, q.str("password"))
		if pw == "" {
			return model.Proxy{}, false
		}
		p.Type, p.TLS.Enabled = model.ProxyAnyTLS, true
		p.AnyTLS = &model.AnyTLSConfig{Password: pw}
	case "hysteria2", "hy2":
		pw := user
		if hasPassword {
			pw = password
			if user != "" {
				pw = user + ":" + password
			}
		}
		if pw = firstStr(pw, q.str("password", "auth")); pw == "" {
			return model.Proxy{}, false
		}
		p.Type, p.TLS.Enabled = model.ProxyHysteria2, true
		p.Hysteria2 = &model.Hysteria2Config{
			Password: pw, Ports: q.str("ports", "mport"), HopInterval: q.str("hop-interval"),
			Obfs: q.str("obfs"), ObfsPassword: q.str("obfs-password"),
			Up: formatBandwidth(q.str("up"), q.str("upmbps")), Down: formatBandwidth(q.str("down"), q.str("downmbps")),
		}
	case "tuic":
		cfg := &model.TUICConfig{Version: 4, Token: user}
		if hasPassword {
			cfg.Version, cfg.Token, cfg.UUID, cfg.Password = 5, "", user, password
		}
		if token := q.str("token"); token != "" {
			cfg.Version, cfg.Token = 4, token
		} else if id := q.str("uuid"); id != "" {
			cfg.Version, cfg.UUID, cfg.Password = 5, id, q.str("password")
		}
		if (cfg.Version == 4 && cfg.Token == "") || (cfg.Version == 5 && cfg.UUID == "") {
			return model.Proxy{}, false
		}
		cfg.CongestionController, cfg.UDPRelayMode = q.str("congestion_control", "congestion-controller"), q.str("udp_relay_mode", "udp-relay-mode")
		cfg.Ports, cfg.HopInterval = q.str("ports", "mport"), q.str("hop-interval")
		cfg.ReduceRTT = boolValue(q.str("reduce_rtt", "reduce-rtt"))
		p.Type, p.TUIC, p.TLS.Enabled = model.ProxyTUIC, cfg, true
		p.TLS.DisableSNI, _ = parseBool(q.str("disable_sni", "disable-sni"))
		insecure = []string{"allow_insecure", "allow-insecure", "insecure", "allowInsecure"}
	case "snell":
		psk := firstStr(user, q.str("psk"))
		if psk == "" {
			return model.Proxy{}, false
		}
		p.Type = model.ProxySnell
		p.Snell = &model.SnellConfig{PSK: psk, Version: atoiDef(q.str("version"), 1), ObfsMode: q.str("obfs"), ObfsHost: q.str("obfs-host"), Mode: q.str("mode")}
		return p, true
	case "wireguard", "wg":
		cfg := uriWireGuard(user, q)
		if cfg.PrivateKey == "" || cfg.PublicKey == "" {
			return model.Proxy{}, false
		}
		p.Type, p.WireGuard = model.ProxyWireGuard, cfg
		return p, true
	}
	if insecure != nil {
		applyTLSQuery(&p.TLS, q, insecure...)
	}
	applyCommonQuery(&p, q)
	return p, true
}

func uriWireGuard(user string, q queryValues) *model.WireGuardConfig {
	cfg := &model.WireGuardConfig{
		PrivateKey: firstStr(user, q.str("privatekey")), PublicKey: q.str("publickey", "public-key", "public_key"),
		PreSharedKey: q.str("presharedkey", "preshared-key", "preshared_key"),
		AllowedIPs:   splitCSV(q.str("allowedips", "allowed-ips", "allowed_ips")), Reserved: parseIntList(q.str("reserved"), ",/; "),
		MTU: atoiDef(q.str("mtu"), 0), KeepAlive: atoiDef(q.str("keepalive", "persistent-keepalive"), 0),
		DNS: strings.FieldsFunc(q.str("dns"), func(r rune) bool { return r == ',' || r == ';' || r == ' ' }),
	}
	if q.str("dns") == "" {
		cfg.DNS = nil
	}
	for _, address := range splitCSV(q.str("address")) {
		if strings.Contains(address, ":") {
			cfg.SelfIPv6 = address
		} else {
			cfg.SelfIP = address
		}
	}
	if cfg.AllowedIPs == nil {
		cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	return cfg
}
