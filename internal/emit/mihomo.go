package emit

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

type yamlMap struct {
	keys []string
	vals []any
}

func (m *yamlMap) put(key string, val any) {
	for i, k := range m.keys {
		if k == key {
			m.vals[i] = val
			return
		}
	}
	m.keys = append(m.keys, key)
	m.vals = append(m.vals, val)
}

func (m *yamlMap) putIf(key string, cond bool, val any) {
	if cond {
		m.put(key, val)
	}
}

func (m *yamlMap) MarshalYAML() (any, error) {
	node := &yaml.Node{Kind: yaml.MappingNode}
	for i, k := range m.keys {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k}
		valNode := &yaml.Node{}
		if err := valNode.Encode(m.vals[i]); err != nil {
			return nil, err
		}
		node.Content = append(node.Content, keyNode, valNode)
	}
	return node, nil
}

type mihomoConfig struct {
	MixedPort   int        `yaml:"mixed-port"`
	AllowLAN    bool       `yaml:"allow-lan"`
	Mode        string     `yaml:"mode"`
	LogLevel    string     `yaml:"log-level"`
	DNS         *yamlMap   `yaml:"dns"`
	Proxies     []*yamlMap `yaml:"proxies"`
	ProxyGroups []*yamlMap `yaml:"proxy-groups"`
	Rules       []string   `yaml:"rules"`
}

func buildMihomoNodes(nodes []model.Proxy) ([]*yamlMap, []string, report.Report, error) {
	rep := report.New()
	inputNames := make(map[string]int, len(nodes))
	for i, n := range nodes {
		inputNames[defaultNodeName(n, i)]++
	}

	type candidate struct {
		origName string
		name     string
		node     model.Proxy
	}
	usedNames := make(map[string]bool)
	cands := make([]candidate, 0, len(nodes))

	for i, n := range nodes {
		if reason := mihomoNodeInvalid(n); reason != "" {
			rep.AddSkip(reason)
			continue
		}
		orig := defaultNodeName(n, i)
		name := dedupName(orig, usedNames)
		cands = append(cands, candidate{origName: orig, name: name, node: n})
	}

	for {
		exportedByOrig := make(map[string][]string, len(cands))
		exportedFinal := make(map[string]bool, len(cands))
		for _, c := range cands {
			exportedByOrig[c.origName] = append(exportedByOrig[c.origName], c.name)
			exportedFinal[c.name] = true
		}
		changed := false
		kept := make([]candidate, 0, len(cands))
		for _, c := range cands {
			up := c.node.UnderlyingProxy
			if up == "" || inputNames[up] == 0 {
				kept = append(kept, c)
				continue
			}
			finals := exportedByOrig[up]
			if len(finals) == 1 {
				c.node.UnderlyingProxy = finals[0]
				kept = append(kept, c)
			} else if len(finals) > 1 {
				rep.AddSkip("underlying_proxy_ambiguous")
				changed = true
			} else if exportedFinal[up] {
				kept = append(kept, c)
			} else {
				rep.AddSkip("underlying_proxy_missing")
				changed = true
			}
		}
		cands = kept
		if !changed {
			break
		}
	}

	exported := make([]*yamlMap, 0, len(cands))
	names := make([]string, 0, len(cands))
	for _, c := range cands {
		m, err := buildMihomoProxy(c.node, c.name)
		if err != nil {
			return nil, nil, rep, err
		}
		exported = append(exported, m)
		names = append(names, c.name)
		rep.AddExported()
	}
	return exported, names, rep, nil
}

func ExportMihomoList(nodes []model.Proxy) (string, report.Report, error) {
	exported, _, rep, err := buildMihomoNodes(nodes)
	if err != nil {
		return "", rep, err
	}
	out, err := yaml.Marshal(struct {
		Proxies []*yamlMap `yaml:"proxies"`
	}{Proxies: exported})
	if err != nil {
		return "", rep, err
	}
	return string(out), rep, nil
}

func ExportMihomo(nodes []model.Proxy) (string, report.Report, error) {
	exported, names, rep, err := buildMihomoNodes(nodes)
	if err != nil {
		return "", rep, err
	}

	dns := &yamlMap{}
	dns.put("enable", true)
	dns.put("enhanced-mode", "fake-ip")
	dns.put("fake-ip-range", "198.18.0.1/16")
	dns.put("nameserver", []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"})
	dns.put("fallback", []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"})

	proxySelectNames := append([]string{"Auto", "DIRECT"}, names...)
	selGroup := &yamlMap{}
	selGroup.put("name", "Proxy")
	selGroup.put("type", "select")
	selGroup.put("proxies", proxySelectNames)

	autoGroup := &yamlMap{}
	autoGroup.put("name", "Auto")
	autoGroup.put("type", "url-test")
	autoGroup.put("proxies", names)
	autoGroup.put("url", "https://www.gstatic.com/generate_204")
	autoGroup.put("interval", 300)

	cfg := mihomoConfig{
		MixedPort:   7890,
		AllowLAN:    false,
		Mode:        "rule",
		LogLevel:    "info",
		DNS:         dns,
		Proxies:     exported,
		ProxyGroups: []*yamlMap{selGroup, autoGroup},
		Rules:       []string{"GEOIP,CN,DIRECT", "MATCH,Proxy"},
	}
	if cfg.Proxies == nil {
		cfg.Proxies = []*yamlMap{}
	}

	out, err := yaml.Marshal(cfg)
	if err != nil {
		return "", rep, err
	}
	return string(out), rep, nil
}

func mihomoNodeInvalid(n model.Proxy) string {
	hasMultiPeerWG := n.Type == model.ProxyWireGuard && n.WireGuard != nil && len(n.WireGuard.Peers) > 0
	if hasMultiPeerWG {
		for _, p := range n.WireGuard.Peers {
			if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
				return "invalid_port"
			}
		}
	} else {
		if strings.TrimSpace(n.Server) == "" {
			return "missing_server"
		}
		if !n.ValidPort() {
			return "invalid_port"
		}
	}
	switch n.Type {
	case model.ProxySS:
		if n.SS == nil || n.SS.Cipher == "" {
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
		if n.WireGuard.AmneziaWG && len(n.WireGuard.AmneziaWGOpts) == 0 {
			return "amneziawg_missing_options"
		}
	case model.ProxySSH:
		if n.SSH == nil || n.SSH.Username == "" {
			return "missing_username"
		}
	}
	return ""
}

func buildMihomoProxy(n model.Proxy, name string) (*yamlMap, error) {
	m := &yamlMap{}
	m.put("name", name)
	typeStr := string(n.Type)
	if n.Type == model.ProxyHTTP && n.TLS.Enabled {
		typeStr = "http"
	}
	m.put("type", typeStr)
	m.put("server", n.Server)
	m.put("port", n.Port)

	if n.UDP != nil {
		m.put("udp", *n.UDP)
	}
	if n.TFO != nil {
		m.put("tfo", *n.TFO)
	}
	if n.UnderlyingProxy != "" {
		m.put("dialer-proxy", n.UnderlyingProxy)
	}
	if n.IPVersion != "" {
		m.put("ip-version", n.IPVersion)
	}
	if n.InterfaceName != "" {
		m.put("interface-name", n.InterfaceName)
	}
	if n.RoutingMark != 0 {
		m.put("routing-mark", n.RoutingMark)
	}
	if n.SMux {
		m.put("smux", map[string]any{"enabled": true})
	}
	if n.MPTCP {
		m.put("mptcp", true)
	}

	putCommonTLSMihomo(m, n)

	switch n.Type {
	case model.ProxySS:
		cfg := n.SS
		if cfg == nil {
			cfg = &model.SSConfig{}
		}
		m.put("cipher", cfg.Cipher)
		if cfg.Password != "" || cipherAllowsEmptyMihomo(cfg.Cipher) {
			m.put("password", cfg.Password)
		}
		if cfg.Plugin != "" {
			pluginName := strings.ToLower(strings.TrimSpace(cfg.Plugin))
			opts := map[string]string{}
			for k, v := range cfg.PluginOpts {
				opts[k] = v
			}
			if pluginName == "obfs-local" || pluginName == "simple-obfs" || pluginName == "obfs" {
				pluginName = "obfs"
				if v, ok := opts["obfs"]; ok {
					if _, has := opts["mode"]; !has {
						opts["mode"] = v
					}
					delete(opts, "obfs")
				}
				if v, ok := opts["obfs-host"]; ok {
					if _, has := opts["host"]; !has {
						opts["host"] = v
					}
					delete(opts, "obfs-host")
				}
				if v, ok := opts["obfs-uri"]; ok {
					if _, has := opts["uri"]; !has {
						opts["uri"] = v
					}
					delete(opts, "obfs-uri")
				}
			}
			m.put("plugin", pluginName)
			if len(opts) > 0 {
				m.put("plugin-opts", opts)
			}
		} else if st := n.TLS.ShadowTLS; st != nil {
			ver := st.Version
			if ver == 0 {
				ver = 2
			}
			opts := map[string]any{"version": ver}
			if st.Password != "" {
				opts["password"] = st.Password
			}
			host := st.SNI
			if host == "" {
				host = n.TLS.SNI
			}
			if host != "" {
				opts["host"] = host
			}
			if n.TLS.ClientFingerprint != "" {
				opts["client-fingerprint"] = n.TLS.ClientFingerprint
			}
			if n.TLS.Fingerprint != "" {
				opts["fingerprint"] = n.TLS.Fingerprint
			}
			if n.TLS.ServerCertVerifyName != "" {
				opts["name-cert-verify"] = n.TLS.ServerCertVerifyName
			}
			if len(n.TLS.ALPN) > 0 {
				opts["alpn"] = n.TLS.ALPN
			}
			if n.TLS.SkipCertVerify != nil {
				opts["skip-cert-verify"] = *n.TLS.SkipCertVerify
			}
			for k, v := range st.ExtraOpts {
				if _, exists := opts[k]; !exists {
					opts[k] = v
				}
			}
			m.put("plugin", "shadow-tls")
			m.put("plugin-opts", opts)
		}
		if cfg.UDPOverTCP {
			m.put("udp-over-tcp", true)
		}
		if cfg.UDPPort != 0 {
			m.put("udp-port", cfg.UDPPort)
		}
	case model.ProxySSR:
		cfg := n.SSR
		if cfg == nil {
			cfg = &model.SSRConfig{}
		}
		m.put("cipher", cfg.Cipher)
		m.put("password", cfg.Password)
		m.put("protocol", cfg.Protocol)
		m.put("obfs", cfg.Obfs)
		m.putIf("protocol-param", cfg.ProtocolParam != "", cfg.ProtocolParam)
		m.putIf("obfs-param", cfg.ObfsParam != "", cfg.ObfsParam)
	case model.ProxyVMess:
		cfg := n.VMess
		if cfg == nil {
			cfg = &model.VMessConfig{}
		}
		m.put("uuid", cfg.UUID)
		m.put("alterId", cfg.AlterID)
		m.put("cipher", cfg.Cipher)
		putMihomoTransport(m, n)
	case model.ProxyVLESS:
		cfg := n.VLESS
		if cfg == nil {
			cfg = &model.VLESSConfig{}
		}
		m.put("uuid", cfg.UUID)
		m.putIf("flow", cfg.Flow != "", cfg.Flow)
		m.putIf("encryption", cfg.Encryption != "", cfg.Encryption)
		putMihomoTransport(m, n)
	case model.ProxyTrojan:
		cfg := n.Trojan
		if cfg == nil {
			cfg = &model.TrojanConfig{}
		}
		m.put("password", cfg.Password)
		putMihomoTransport(m, n)
		if cfg.SSOptsEnabled {
			sso := map[string]any{"enabled": true, "method": cfg.SSOptsMethod, "password": cfg.SSOptsPassword}
			m.put("ss-opts", sso)
		}
	case model.ProxySnell:
		cfg := n.Snell
		if cfg == nil {
			cfg = &model.SnellConfig{}
		}
		m.put("psk", cfg.PSK)
		ver := cfg.Version
		if ver == 0 {
			ver = 1
		}
		m.put("version", ver)
		if cfg.ObfsMode != "" {
			obfs := map[string]any{"mode": cfg.ObfsMode}
			if cfg.ObfsHost != "" {
				obfs["host"] = cfg.ObfsHost
			}
			m.put("obfs-opts", obfs)
		}
		m.putIf("mode", cfg.Mode != "", cfg.Mode)
		m.putIf("userkey", cfg.UserKey != "", cfg.UserKey)
	case model.ProxyHTTP:
		m.put("tls", n.TLS.Enabled)
		if n.HTTP != nil {
			m.putIf("username", n.HTTP.Username != "", n.HTTP.Username)
			m.putIf("password", n.HTTP.Password != "", n.HTTP.Password)
			if len(n.HTTP.Headers) > 0 {
				m.put("headers", n.HTTP.Headers)
			}
		}
	case model.ProxySOCKS5:
		m.put("tls", n.TLS.Enabled)
		if n.SOCKS5 != nil {
			m.putIf("username", n.SOCKS5.Username != "", n.SOCKS5.Username)
			m.putIf("password", n.SOCKS5.Password != "", n.SOCKS5.Password)
		}
	case model.ProxyHysteria:
	case model.ProxyHysteria2:
		cfg := n.Hysteria2
		if cfg == nil {
			cfg = &model.Hysteria2Config{}
		}
		m.put("password", cfg.Password)
		m.putIf("ports", cfg.Ports != "", cfg.Ports)
		m.putIf("hop-interval", cfg.HopInterval != "", cfg.HopInterval)
		m.putIf("up", cfg.Up != "", cfg.Up)
		m.putIf("down", cfg.Down != "", cfg.Down)
		if cfg.Obfs != "" {
			m.put("obfs", cfg.Obfs)
			m.put("obfs-password", cfg.ObfsPassword)
		}
		if cfg.RealmOpts {
			m.put("realm-opts", map[string]any{"enable": true})
		}
		if cfg.ECN != nil {
			m.put("ecn", *cfg.ECN)
		}
	case model.ProxyTUIC:
		cfg := n.TUIC
		if cfg == nil {
			cfg = &model.TUICConfig{}
		}
		if cfg.Version == 4 || (cfg.Version == 0 && cfg.Token != "" && cfg.UUID == "") {
			m.put("token", cfg.Token)
		} else {
			m.put("uuid", cfg.UUID)
			m.put("password", cfg.Password)
		}
		m.putIf("ports", cfg.Ports != "", cfg.Ports)
		m.putIf("hop-interval", cfg.HopInterval != "", cfg.HopInterval)
		m.putIf("congestion-controller", cfg.CongestionController != "", cfg.CongestionController)
		m.putIf("udp-relay-mode", cfg.UDPRelayMode != "", cfg.UDPRelayMode)
		if cfg.ReduceRTT != nil {
			m.put("reduce-rtt", *cfg.ReduceRTT)
		}
		if cfg.HeartbeatInterval != 0 {
			m.put("heartbeat-interval", cfg.HeartbeatInterval)
		}
		if cfg.RequestTimeout != 0 {
			m.put("request-timeout", cfg.RequestTimeout)
		}
		if cfg.ECN != nil {
			m.put("ecn", *cfg.ECN)
		}
	case model.ProxyAnyTLS:
		cfg := n.AnyTLS
		if cfg == nil {
			cfg = &model.AnyTLSConfig{}
		}
		m.put("password", cfg.Password)
		if cfg.Reuse != nil {
			m.put("reuse", *cfg.Reuse)
		}
		if cfg.IdleSessionCheckInterval != 0 {
			m.put("idle-session-check-interval", cfg.IdleSessionCheckInterval)
		}
		if cfg.IdleSessionTimeout != 0 {
			m.put("idle-session-timeout", cfg.IdleSessionTimeout)
		}
		if cfg.MinIdleSession != 0 {
			m.put("min-idle-session", cfg.MinIdleSession)
		}
	case model.ProxyWireGuard:
		putMihomoWireGuard(m, n.WireGuard)
	case model.ProxySSH:
		cfg := n.SSH
		if cfg == nil {
			cfg = &model.SSHConfig{}
		}
		m.put("username", cfg.Username)
		m.putIf("password", cfg.Password != "", cfg.Password)
		m.putIf("private-key", cfg.PrivateKey != "", cfg.PrivateKey)
		m.putIf("private-key-passphrase", cfg.PrivateKeyPassphrase != "", cfg.PrivateKeyPassphrase)
		if len(cfg.HostKeys) > 0 {
			m.put("host-key", cfg.HostKeys)
		}
	case model.ProxyTrustTunnel:
		cfg := n.TrustTunnel
		if cfg == nil {
			cfg = &model.TrustTunnelConfig{}
		}
		m.put("username", cfg.Username)
		m.put("password", cfg.Password)
		m.put("quic", cfg.QUIC)
	case model.ProxyMASQUE, model.ProxyTailscale:
	default:
		return nil, fmt.Errorf("unsupported mihomo proxy type %q", n.Type)
	}

	return m, nil
}

func putCommonTLSMihomo(m *yamlMap, n model.Proxy) {
	switch n.Type {
	case model.ProxyTrojan, model.ProxyHysteria2, model.ProxyTUIC, model.ProxyAnyTLS, model.ProxyHysteria:
		m.putIf("sni", n.TLS.SNI != "", n.TLS.SNI)
		m.putIf("disable-sni", n.TLS.DisableSNI, true)
	case model.ProxyVMess, model.ProxyVLESS, model.ProxyHTTP, model.ProxySOCKS5, model.ProxySSH, model.ProxyTrustTunnel:
		m.putIf("servername", n.TLS.SNI != "", n.TLS.SNI)
	case model.ProxySS:
		if n.TLS.SNI != "" {
			m.put("servername", n.TLS.SNI)
		}
	}

	if n.TLS.Enabled {
		m.put("tls", true)
	}
	if n.TLS.SkipCertVerify != nil {
		m.put("skip-cert-verify", *n.TLS.SkipCertVerify)
	}
	if len(n.TLS.ALPN) > 0 {
		m.put("alpn", n.TLS.ALPN)
	}
	if n.TLS.ClientFingerprint != "" {
		m.put("client-fingerprint", n.TLS.ClientFingerprint)
	}
	if n.TLS.Fingerprint != "" {
		m.put("fingerprint", n.TLS.Fingerprint)
	}
	if n.TLS.ServerCertVerifyName != "" {
		m.put("name-cert-verify", n.TLS.ServerCertVerifyName)
	}
	if n.TLS.ECH != nil && n.TLS.ECH.Enable {
		m.put("ech-opts", map[string]any{"enable": true, "config": n.TLS.ECH.Config})
	}
	if n.TLS.Reality != nil {
		r := map[string]any{"public-key": n.TLS.Reality.PublicKey}
		if n.TLS.Reality.ShortID != "" {
			r["short-id"] = n.TLS.Reality.ShortID
		}
		if n.TLS.Reality.MLDSA65Verify != "" {
			r["mldsa65-verify"] = n.TLS.Reality.MLDSA65Verify
		}
		m.put("reality-opts", r)
		if !n.TLS.Enabled && (n.Type == model.ProxyVLESS || n.Type == model.ProxyVMess || n.Type == model.ProxyTrojan) {
			m.put("tls", true)
		}
	}
	if st := n.TLS.ShadowTLS; st != nil && n.Type != model.ProxySS {
		ver := st.Version
		if ver == 0 {
			ver = 2
		}
		opts := map[string]any{"enabled": true, "version": ver}
		if st.Password != "" {
			opts["password"] = st.Password
		}
		if st.SNI != "" {
			opts["host"] = st.SNI
			if n.TLS.SNI == "" {
				if n.Type == model.ProxyTrojan || n.Type == model.ProxyHysteria2 || n.Type == model.ProxyTUIC || n.Type == model.ProxyAnyTLS {
					m.put("sni", st.SNI)
				} else {
					m.put("servername", st.SNI)
				}
			}
		}
		for k, v := range st.ExtraOpts {
			if _, exists := opts[k]; !exists {
				opts[k] = v
			}
		}
		m.put("shadow-tls-opts", opts)
	}
	if n.TLS.UnsupportedOuterObfs != "" {
		m.put(n.TLS.UnsupportedOuterObfs, true)
	}
}

func cipherAllowsEmptyMihomo(c string) bool {
	return strings.EqualFold(strings.TrimSpace(c), "none")
}

func putMihomoTransport(m *yamlMap, n model.Proxy) {
	net := n.Transport.NormalizedNetwork()
	if net == "httpupgrade" {
		net = "ws"
	}
	if net != "tcp" {
		m.put("network", net)
	}
	switch n.Transport.NormalizedNetwork() {
	case "ws", "httpupgrade":
		ws := map[string]any{}
		if n.Transport.Path != "" {
			ws["path"] = n.Transport.Path
		}
		headers := map[string]string{}
		for k, v := range n.Transport.Headers {
			headers[k] = v
		}
		if n.Transport.Host != "" {
			headers["Host"] = n.Transport.Host
		}
		if len(headers) > 0 {
			ws["headers"] = headers
		}
		if n.Transport.NormalizedNetwork() == "httpupgrade" {
			ws["v2ray-http-upgrade"] = true
		}
		m.put("ws-opts", ws)
	case "grpc":
		g := map[string]any{}
		if n.Transport.ServiceName != "" {
			g["grpc-service-name"] = n.Transport.ServiceName
		} else if n.Transport.Path != "" {
			g["grpc-service-name"] = n.Transport.Path
		}
		m.put("grpc-opts", g)
	case "h2", "http":
		h2 := map[string]any{}
		if n.Transport.Path != "" {
			h2["path"] = n.Transport.Path
		}
		if n.Transport.Host != "" {
			h2["host"] = []string{n.Transport.Host}
		}
		m.put("h2-opts", h2)
	case "xhttp":
		x := map[string]any{}
		if n.Transport.Path != "" {
			x["path"] = n.Transport.Path
		}
		xHost := n.Transport.XHTTPHost
		if xHost == "" {
			xHost = n.Transport.Host
		}
		if xHost != "" {
			x["host"] = xHost
		}
		if n.Transport.XHTTPMode != "" {
			x["mode"] = n.Transport.XHTTPMode
		}
		m.put("xhttp-opts", x)
	}
}

func putMihomoWireGuard(m *yamlMap, cfg *model.WireGuardConfig) {
	if cfg == nil {
		cfg = &model.WireGuardConfig{}
	}
	m.put("private-key", normalizeWGKeyBase64(cfg.PrivateKey))
	m.putIf("ip", cfg.SelfIP != "", cfg.SelfIP)
	m.putIf("ipv6", cfg.SelfIPv6 != "", cfg.SelfIPv6)
	m.putIf("public-key", cfg.PublicKey != "", normalizeWGKeyBase64(cfg.PublicKey))
	m.putIf("pre-shared-key", cfg.PreSharedKey != "", normalizeWGKeyBase64(cfg.PreSharedKey))
	allowed := cfg.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	m.put("allowed-ips", allowed)
	if len(cfg.Reserved) > 0 {
		m.put("reserved", cfg.Reserved)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	m.put("mtu", mtu)
	if cfg.KeepAlive != 0 {
		m.put("persistent-keepalive", cfg.KeepAlive)
	}
	if len(cfg.DNS) > 0 {
		m.put("dns", cfg.DNS)
	}
	if len(cfg.AmneziaWGOpts) > 0 {
		m.put("amnezia-wg-option", cfg.AmneziaWGOpts)
	}
	if len(cfg.Peers) > 0 {
		peers := make([]map[string]any, 0, len(cfg.Peers))
		for _, p := range cfg.Peers {
			item := map[string]any{
				"server":      p.Server,
				"port":        p.Port,
				"public-key":  normalizeWGKeyBase64(p.PublicKey),
				"allowed-ips": p.AllowedIPs,
			}
			if p.PreSharedKey != "" {
				item["pre-shared-key"] = normalizeWGKeyBase64(p.PreSharedKey)
			}
			if len(p.Reserved) > 0 {
				item["reserved"] = p.Reserved
			}
			if p.KeepAlive != 0 {
				item["persistent-keepalive"] = p.KeepAlive
			}
			peers = append(peers, item)
		}
		m.put("peers", peers)
	}
}
