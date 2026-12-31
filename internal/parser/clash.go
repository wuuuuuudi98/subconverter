package parser

import (
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
)

// looksLikeClashYAML checks if raw text looks like a Clash/mihomo YAML config
// containing a top-level proxies or Proxy list.
func looksLikeClashYAML(s string) bool {
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if t == "proxies:" || t == "Proxy:" ||
			strings.HasPrefix(t, "proxies:") || strings.HasPrefix(t, "Proxy:") ||
			strings.HasPrefix(t, "\"proxies\":") || strings.HasPrefix(t, "\"Proxy\":") {
			return true
		}
	}
	return false
}

// parseClashYAML parses Clash / mihomo YAML documents (full config or proxy-provider).
// Returns (result, true) when the document is recognized as Clash/mihomo YAML.
func parseClashYAML(raw string) (ParseResult, bool) {
	if !looksLikeClashYAML(raw) {
		return ParseResult{}, false
	}

	var doc struct {
		Proxies    []yaml.Node `yaml:"proxies"`
		LegacyList []yaml.Node `yaml:"Proxy"`
	}
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return ParseResult{}, false
	}
	entries := doc.Proxies
	if len(entries) == 0 {
		entries = doc.LegacyList
	}
	if len(entries) == 0 {
		return ParseResult{}, false
	}

	var res ParseResult
	for i := range entries {
		var item map[string]any
		if err := entries[i].Decode(&item); err != nil {
			res.BadLines++
			continue
		}
		if p, ok := parseClashProxyEntry(item); ok {
			res.Nodes = append(res.Nodes, p)
		} else {
			res.BadLines++
		}
	}
	return res, true
}

func parseClashProxyEntry(m map[string]any) (model.Proxy, bool) {
	if len(m) == 0 {
		return model.Proxy{}, false
	}
	rawType := strings.ToLower(strings.TrimSpace(yamlStr(m, "type")))
	if rawType == "" {
		return model.Proxy{}, false
	}

	p := model.Proxy{
		Name:            yamlStr(m, "name"),
		Server:          strings.TrimSpace(yamlStr(m, "server")),
		Port:            yamlInt(m, "port"),
		UDP:             yamlBoolPtr(m, "udp"),
		TFO:             yamlBoolPtr(m, "tfo", "fast-open"),
		UnderlyingProxy: yamlStr(m, "dialer-proxy", "underlying-proxy"),
		IPVersion:       yamlStr(m, "ip-version"),
		InterfaceName:   yamlStr(m, "interface-name"),
		RoutingMark:     yamlInt(m, "routing-mark"),
		MPTCP:           yamlBool(m, "mptcp"),
	}
	if smux := yamlMap(m, "smux"); smux != nil && yamlBool(smux, "enabled") {
		p.SMux = true
	}

	parseClashCommonTLS(&p, m)

	switch rawType {
	case "ss", "shadowsocks":
		p.Type = model.ProxySS
		cipher := strings.TrimSpace(yamlStr(m, "cipher"))
		// Normalize go-shadowsocks2 AEAD_* names
		if cipher == "AEAD_CHACHA20_POLY1305" {
			cipher = "chacha20-ietf-poly1305"
		} else if strings.HasPrefix(cipher, "AEAD_") {
			cipher = strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(cipher, "AEAD_"), "_", "-"))
		}
		if cipher == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		cfg := &model.SSConfig{
			Cipher:     cipher,
			Password:   yamlStr(m, "password"),
			UDPOverTCP: yamlBool(m, "udp-over-tcp"),
			UDPPort:    yamlInt(m, "udp-port"),
		}
		if plugin := strings.ToLower(strings.TrimSpace(yamlStr(m, "plugin"))); plugin != "" {
			rawPluginOpts := yamlMap(m, "plugin-opts")
			opts := yamlStringMap(rawPluginOpts)
			switch plugin {
			case "shadow-tls", "shadowtls":
				st := parseClashShadowTLS(&p, rawPluginOpts)
				p.TLS.Enabled = true
				p.TLS.ShadowTLS = st
			case "obfs", "obfs-local", "simple-obfs":
				cfg.Plugin = "obfs"
				cfg.PluginOpts = normalizeOBFSOpts(opts)
			case "restls", "jls":
				p.TLS.UnsupportedOuterObfs = plugin
			default:
				cfg.Plugin = plugin
				if len(opts) > 0 {
					cfg.PluginOpts = opts
				}
			}
		} else if obfs := strings.TrimSpace(yamlStr(m, "obfs")); obfs != "" {
			cfg.Plugin = "obfs"
			cfg.PluginOpts = map[string]string{"mode": obfs}
			if h := yamlStr(m, "obfs-host"); h != "" {
				cfg.PluginOpts["host"] = h
			}
		}
		p.SS = cfg
		return p, true

	case "ssr", "shadowsocksr":
		p.Type = model.ProxySSR
		cipher := strings.TrimSpace(yamlStr(m, "cipher"))
		if cipher == "dummy" {
			cipher = "none"
		}
		if cipher == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.SSR = &model.SSRConfig{
			Cipher:        cipher,
			Password:      yamlStr(m, "password"),
			Protocol:      yamlStr(m, "protocol"),
			ProtocolParam: yamlStr(m, "protocol-param", "protocolparam"),
			Obfs:          yamlStr(m, "obfs"),
			ObfsParam:     yamlStr(m, "obfs-param", "obfsparam"),
		}
		return p, true

	case "vmess":
		p.Type = model.ProxyVMess
		uuid := strings.TrimSpace(yamlStr(m, "uuid"))
		if uuid == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		cipher := yamlStr(m, "cipher")
		if cipher == "" {
			cipher = "auto"
		}
		p.VMess = &model.VMessConfig{
			UUID:    uuid,
			AlterID: yamlInt(m, "alterId", "alter-id"),
			Cipher:  cipher,
		}
		parseClashTransport(&p, m)
		return p, true

	case "vless":
		p.Type = model.ProxyVLESS
		uuid := strings.TrimSpace(yamlStr(m, "uuid"))
		if uuid == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.VLESS = &model.VLESSConfig{
			UUID:       uuid,
			Flow:       yamlStr(m, "flow"),
			Encryption: yamlStr(m, "encryption"),
		}
		parseClashTransport(&p, m)
		return p, true

	case "trojan":
		p.Type = model.ProxyTrojan
		password := yamlStr(m, "password")
		if password == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.TLS.Enabled = true
		cfg := &model.TrojanConfig{Password: password}
		if sso := yamlMap(m, "ss-opts"); sso != nil && yamlBool(sso, "enabled") {
			cfg.SSOptsEnabled = true
			cfg.SSOptsMethod = yamlStr(sso, "method")
			cfg.SSOptsPassword = yamlStr(sso, "password")
		}
		p.Trojan = cfg
		parseClashTransport(&p, m)
		return p, true

	case "snell":
		p.Type = model.ProxySnell
		psk := yamlStr(m, "psk")
		if psk == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		cfg := &model.SnellConfig{
			PSK:     psk,
			Version: yamlInt(m, "version"),
			Mode:    yamlStr(m, "mode"),
			UserKey: yamlStr(m, "userkey"),
		}
		if oo := yamlMap(m, "obfs-opts"); oo != nil {
			cfg.ObfsMode = yamlStr(oo, "mode")
			cfg.ObfsHost = yamlStr(oo, "host")
		}
		p.Snell = cfg
		return p, true

	case "http", "https":
		p.Type = model.ProxyHTTP
		if p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		if rawType == "https" {
			p.TLS.Enabled = true
		}
		cfg := &model.HTTPConfig{
			Username: yamlStr(m, "username"),
			Password: yamlStr(m, "password"),
			Headers:  yamlStringMap(yamlMap(m, "headers")),
		}
		p.HTTP = cfg
		return p, true

	case "socks5", "socks", "socks5-tls":
		p.Type = model.ProxySOCKS5
		if p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		if rawType == "socks5-tls" {
			p.TLS.Enabled = true
		}
		p.SOCKS5 = &model.SOCKS5Config{
			Username: yamlStr(m, "username"),
			Password: yamlStr(m, "password"),
		}
		return p, true

	case "hysteria":
		p.Type = model.ProxyHysteria
		if p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.TLS.Enabled = true
		return p, true

	case "hysteria2", "hy2":
		p.Type = model.ProxyHysteria2
		password := yamlStr(m, "password", "auth")
		if password == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.TLS.Enabled = true
		cfg := &model.Hysteria2Config{
			Password:     password,
			Ports:        yamlStr(m, "ports"),
			HopInterval:  yamlStr(m, "hop-interval"),
			Up:           yamlStr(m, "up"),
			Down:         yamlStr(m, "down"),
			Obfs:         yamlStr(m, "obfs"),
			ObfsPassword: yamlStr(m, "obfs-password"),
			ECN:          yamlBoolPtr(m, "ecn"),
		}
		if ro := yamlMap(m, "realm-opts"); ro != nil && yamlBool(ro, "enable", "enabled") {
			cfg.RealmOpts = true
		}
		p.Hysteria2 = cfg
		return p, true

	case "tuic":
		p.Type = model.ProxyTUIC
		if p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.TLS.Enabled = true
		token := yamlStr(m, "token")
		uuid := yamlStr(m, "uuid")
		password := yamlStr(m, "password")
		if token == "" && (uuid == "" || password == "") {
			return model.Proxy{}, false
		}
		ver := 5
		if token != "" && uuid == "" {
			ver = 4
		}
		p.TUIC = &model.TUICConfig{
			Version:              ver,
			Token:                token,
			UUID:                 uuid,
			Password:             password,
			Ports:                yamlStr(m, "ports"),
			HopInterval:          yamlStr(m, "hop-interval"),
			CongestionController: yamlStr(m, "congestion-controller"),
			UDPRelayMode:         yamlStr(m, "udp-relay-mode"),
			ReduceRTT:            yamlBoolPtr(m, "reduce-rtt"),
			HeartbeatInterval:    yamlInt(m, "heartbeat-interval"),
			RequestTimeout:       yamlInt(m, "request-timeout"),
			ECN:                  yamlBoolPtr(m, "ecn"),
		}
		return p, true

	case "anytls":
		p.Type = model.ProxyAnyTLS
		password := yamlStr(m, "password")
		if password == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.TLS.Enabled = true
		p.AnyTLS = &model.AnyTLSConfig{
			Password:                 password,
			Reuse:                    yamlBoolPtr(m, "reuse"),
			IdleSessionCheckInterval: yamlInt(m, "idle-session-check-interval"),
			IdleSessionTimeout:       yamlInt(m, "idle-session-timeout"),
			MinIdleSession:           yamlInt(m, "min-idle-session"),
		}
		return p, true

	case "wireguard", "wg":
		p.Type = model.ProxyWireGuard
		priv := yamlStr(m, "private-key")
		if priv == "" {
			return model.Proxy{}, false
		}
		amneziaOpts := yamlMap(m, "amnezia-wg-option")
		cfg := &model.WireGuardConfig{
			PrivateKey:    priv,
			SelfIP:        yamlStr(m, "ip"),
			SelfIPv6:      yamlStr(m, "ipv6"),
			PublicKey:     yamlStr(m, "public-key"),
			PreSharedKey:  yamlStr(m, "pre-shared-key", "preshared-key"),
			AllowedIPs:    yamlStrSlice(m, "allowed-ips"),
			Reserved:      yamlIntSlice(m, "reserved"),
			MTU:           yamlInt(m, "mtu"),
			KeepAlive:     yamlInt(m, "persistent-keepalive", "keepalive"),
			DNS:           yamlStrSlice(m, "dns"),
			AmneziaWG:     amneziaOpts != nil,
			AmneziaWGOpts: amneziaOpts,
		}
		if rawPeers, ok := m["peers"].([]any); ok && len(rawPeers) > 0 {
			for _, rp := range rawPeers {
				pm, ok := rp.(map[string]any)
				if !ok {
					continue
				}
				peer := model.WireGuardPeer{
					Server:       strings.TrimSpace(yamlStr(pm, "server")),
					Port:         yamlInt(pm, "port"),
					PublicKey:    yamlStr(pm, "public-key"),
					PreSharedKey: yamlStr(pm, "pre-shared-key", "preshared-key"),
					AllowedIPs:   yamlStrSlice(pm, "allowed-ips"),
					Reserved:     yamlIntSlice(pm, "reserved"),
					KeepAlive:    yamlInt(pm, "persistent-keepalive", "keepalive"),
				}
				if peer.Server != "" && peer.Port >= 1 && peer.Port <= 65535 {
					cfg.Peers = append(cfg.Peers, peer)
				}
			}
		}
		if len(cfg.Peers) == 0 && (p.Server == "" || !p.ValidPort()) {
			return model.Proxy{}, false
		}
		p.WireGuard = cfg
		return p, true

	case "ssh":
		p.Type = model.ProxySSH
		user := yamlStr(m, "username")
		if user == "" || p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.SSH = &model.SSHConfig{
			Username:             user,
			Password:             yamlStr(m, "password"),
			PrivateKey:           yamlStr(m, "private-key"),
			PrivateKeyPassphrase: yamlStr(m, "private-key-passphrase"),
			HostKeys:             yamlStrSlice(m, "host-key"),
		}
		return p, true

	case "trusttunnel", "trust-tunnel":
		p.Type = model.ProxyTrustTunnel
		if p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		p.TLS.Enabled = true
		p.TrustTunnel = &model.TrustTunnelConfig{
			Username: yamlStr(m, "username"),
			Password: yamlStr(m, "password"),
			QUIC:     yamlBool(m, "quic", "h3"),
		}
		return p, true

	case "masque":
		p.Type = model.ProxyMASQUE
		if p.Server == "" || !p.ValidPort() {
			return model.Proxy{}, false
		}
		return p, true

	case "tailscale":
		p.Type = model.ProxyTailscale
		return p, true
	}

	return model.Proxy{}, false
}

func parseClashCommonTLS(p *model.Proxy, m map[string]any) {
	if yamlBool(m, "tls") {
		p.TLS.Enabled = true
	}
	if sni := yamlStr(m, "sni", "servername"); sni != "" {
		p.TLS.SNI = sni
	}
	p.TLS.DisableSNI = yamlBool(m, "disable-sni")
	p.TLS.SkipCertVerify = yamlBoolPtr(m, "skip-cert-verify")
	if alpn := yamlStrSlice(m, "alpn"); len(alpn) > 0 {
		p.TLS.ALPN = alpn
	}
	p.TLS.ClientFingerprint = yamlStr(m, "client-fingerprint")
	p.TLS.Fingerprint = yamlStr(m, "fingerprint")
	p.TLS.ServerCertVerifyName = yamlStr(m, "name-cert-verify")

	if ech := yamlMap(m, "ech-opts"); ech != nil && yamlBool(ech, "enable", "enabled") {
		p.TLS.ECH = &model.ECHConfig{
			Enable: true,
			Config: yamlStr(ech, "config"),
		}
	}
	if ro := yamlMap(m, "reality-opts"); ro != nil {
		if pub := yamlStr(ro, "public-key"); pub != "" {
			p.TLS.Enabled = true
			p.TLS.Reality = &model.RealityConfig{
				PublicKey:     pub,
				ShortID:       yamlStr(ro, "short-id"),
				MLDSA65Verify: yamlStr(ro, "mldsa65-verify"),
			}
		}
	}
	if sto := yamlMap(m, "shadow-tls-opts"); sto != nil {
		enabled := true
		if b := yamlBoolPtr(sto, "enabled", "enable"); b != nil {
			enabled = *b
		}
		if enabled && (yamlStr(sto, "password") != "" || yamlStr(sto, "sni", "host") != "") {
			p.TLS.Enabled = true
			p.TLS.ShadowTLS = parseClashShadowTLS(p, sto)
		}
	}
	for _, outer := range []string{"restls", "jls", "tlsmirror"} {
		if yamlBool(m, outer) || yamlMap(m, outer+"-opts") != nil {
			p.TLS.UnsupportedOuterObfs = outer
		}
	}
}

func parseClashShadowTLS(p *model.Proxy, raw map[string]any) *model.ShadowTLSConfig {
	ver := yamlInt(raw, "version")
	if ver <= 0 {
		ver = 2
	}
	sni := yamlStr(raw, "sni", "host")
	st := &model.ShadowTLSConfig{
		Version:  ver,
		Password: yamlStr(raw, "password"),
		SNI:      sni,
	}
	if raw == nil {
		return st
	}
	if fp := yamlStr(raw, "fingerprint"); fp != "" {
		p.TLS.Fingerprint = fp
	}
	if cfp := yamlStr(raw, "client-fingerprint"); cfp != "" {
		p.TLS.ClientFingerprint = cfp
	}
	if ncv := yamlStr(raw, "name-cert-verify"); ncv != "" {
		p.TLS.ServerCertVerifyName = ncv
	}
	if alpn := yamlStrSlice(raw, "alpn"); len(alpn) > 0 {
		p.TLS.ALPN = alpn
	}
	if scv := yamlBoolPtr(raw, "skip-cert-verify"); scv != nil {
		p.TLS.SkipCertVerify = scv
	}
	known := map[string]bool{
		"enabled": true, "enable": true, "version": true, "password": true,
		"sni": true, "host": true, "fingerprint": true, "client-fingerprint": true,
		"name-cert-verify": true, "alpn": true, "skip-cert-verify": true,
	}
	for k, v := range raw {
		if !known[k] && v != nil {
			if st.ExtraOpts == nil {
				st.ExtraOpts = make(map[string]any)
			}
			st.ExtraOpts[k] = v
		}
	}
	return st
}

func normalizeOBFSOpts(opts map[string]string) map[string]string {
	out := make(map[string]string, len(opts))
	for k, v := range opts {
		out[k] = v
	}
	if v, ok := out["obfs"]; ok {
		if _, has := out["mode"]; !has {
			out["mode"] = v
		}
		delete(out, "obfs")
	}
	if v, ok := out["obfs-host"]; ok {
		if _, has := out["host"]; !has {
			out["host"] = v
		}
		delete(out, "obfs-host")
	}
	if v, ok := out["obfs-uri"]; ok {
		if _, has := out["uri"]; !has {
			out["uri"] = v
		}
		delete(out, "obfs-uri")
	}
	return out
}

func parseClashTransport(p *model.Proxy, m map[string]any) {
	net := strings.ToLower(strings.TrimSpace(yamlStr(m, "network")))
	if net == "" {
		net = "tcp"
	}
	p.Transport.Network = net

	switch net {
	case "ws":
		if ws := yamlMap(m, "ws-opts"); ws != nil {
			p.Transport.Path = yamlStr(ws, "path")
			headers := yamlStringMap(yamlMap(ws, "headers"))
			if len(headers) > 0 {
				p.Transport.Headers = headers
				if h := headers["Host"]; h != "" {
					p.Transport.Host = h
				} else if h := headers["host"]; h != "" {
					p.Transport.Host = h
				}
			}
			if yamlBool(ws, "v2ray-http-upgrade") {
				p.Transport.Network = "httpupgrade"
			}
		} else {
			p.Transport.Path = yamlStr(m, "ws-path")
			headers := yamlStringMap(yamlMap(m, "ws-headers"))
			if len(headers) > 0 {
				p.Transport.Headers = headers
				if h := headers["Host"]; h != "" {
					p.Transport.Host = h
				}
			}
		}
	case "httpupgrade":
		if ws := yamlMap(m, "ws-opts"); ws != nil {
			p.Transport.Path = yamlStr(ws, "path")
			headers := yamlStringMap(yamlMap(ws, "headers"))
			if len(headers) > 0 {
				p.Transport.Headers = headers
				p.Transport.Host = headers["Host"]
			}
		}
	case "grpc":
		if g := yamlMap(m, "grpc-opts"); g != nil {
			p.Transport.ServiceName = yamlStr(g, "grpc-service-name", "service-name")
			p.Transport.GRPCMode = yamlStr(g, "grpc-mode", "mode")
			p.Transport.GRPCAuthority = yamlStr(g, "grpc-authority", "authority")
		}
	case "h2":
		if h2 := yamlMap(m, "h2-opts"); h2 != nil {
			p.Transport.Path = yamlStr(h2, "path")
			if hosts := yamlStrSlice(h2, "host"); len(hosts) > 0 {
				p.Transport.Host = hosts[0]
			}
		}
	case "http":
		if ho := yamlMap(m, "http-opts"); ho != nil {
			if paths := yamlStrSlice(ho, "path"); len(paths) > 0 {
				p.Transport.Path = paths[0]
			}
			if hdrs := yamlMap(ho, "headers"); hdrs != nil {
				if hosts := yamlStrSlice(hdrs, "Host", "host"); len(hosts) > 0 {
					p.Transport.Host = hosts[0]
				}
			}
		}
	case "xhttp":
		if xo := yamlMap(m, "xhttp-opts"); xo != nil {
			p.Transport.Path = yamlStr(xo, "path")
			p.Transport.XHTTPHost = yamlStr(xo, "host")
			p.Transport.Host = p.Transport.XHTTPHost
			p.Transport.XHTTPMode = yamlStr(xo, "mode")
		}
	}
}

func yamlStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			return x
		case int:
			return strconv.Itoa(x)
		case int64:
			return strconv.FormatInt(x, 10)
		case uint64:
			return strconv.FormatUint(x, 10)
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		case bool:
			return strconv.FormatBool(x)
		default:
			return fmt.Sprint(x)
		}
	}
	return ""
}

func yamlInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case int:
			return x
		case int64:
			return int(x)
		case uint64:
			return int(x)
		case float64:
			return int(x)
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
				return n
			}
		}
	}
	return 0
}

func yamlBool(m map[string]any, keys ...string) bool {
	if b := yamlBoolPtr(m, keys...); b != nil {
		return *b
	}
	return false
}

func yamlBoolPtr(m map[string]any, keys ...string) *bool {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case bool:
			return model.BoolPtr(x)
		case string:
			if b, ok := parseBool(x); ok {
				return model.BoolPtr(b)
			}
		case int:
			return model.BoolPtr(x != 0)
		}
	}
	return nil
}

func yamlMap(m map[string]any, key string) map[string]any {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if sub, ok := v.(map[string]any); ok {
		return sub
	}
	return nil
}

func yamlStringMap(m map[string]any) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if v == nil {
			continue
		}
		out[k] = fmt.Sprint(v)
	}
	return out
}

func yamlStrSlice(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) != "" {
				return []string{strings.TrimSpace(x)}
			}
		case []any:
			out := make([]string, 0, len(x))
			for _, item := range x {
				if item == nil {
					continue
				}
				if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
					out = append(out, s)
				}
			}
			if len(out) > 0 {
				return out
			}
		case []string:
			if len(x) > 0 {
				return x
			}
		}
	}
	return nil
}

func yamlIntSlice(m map[string]any, key string) []int {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]int, 0, len(raw))
	for _, item := range raw {
		switch x := item.(type) {
		case int:
			out = append(out, x)
		case int64:
			out = append(out, int(x))
		case float64:
			out = append(out, int(x))
		case string:
			if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
				out = append(out, n)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
