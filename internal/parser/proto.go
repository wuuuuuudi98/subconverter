package parser

import (
	"strconv"
	"strings"

	"subconverter/internal/model"
)

// configureProxy builds the protocol payload shared by Clash and Surge.
func configureProxy(p *model.Proxy, typ string, m kvs, surge bool) bool {
	password := m.str("password")
	switch typ {
	case "ss", "shadowsocks", "custom":
		if !surge && typ == "custom" {
			return false
		}
		if !surge {
			cipher := strings.TrimSpace(m.str("cipher"))
			if cipher == "" {
				return false
			}
			if cipher == "AEAD_CHACHA20_POLY1305" {
				cipher = "chacha20-ietf-poly1305"
			} else if suffix, ok := strings.CutPrefix(cipher, "AEAD_"); ok {
				cipher = strings.ToLower(strings.ReplaceAll(suffix, "_", "-"))
			}
			p.SS = &model.SSConfig{Cipher: cipher, Password: password, UDPOverTCP: m.boolean("udp-over-tcp"), UDPPort: m.intVal("udp-port")}
			applyClashSSPlugin(p, m)
		} else if p.SS == nil {
			if typ != "ss" || m.str("encrypt-method") == "" {
				return false
			}
			p.SS = &model.SSConfig{Cipher: m.str("encrypt-method"), Password: password}
		}
		p.Type = model.ProxySS
	case "vmess", "vless":
		uuid := m.str("uuid")
		if surge {
			uuid = m.str("username")
		}
		if uuid == "" {
			return false
		}
		if typ == "vmess" {
			cipher, aid := m.str("cipher"), m.intVal("alterId", "alter-id")
			if surge {
				cipher, aid = m.str("encrypt-method"), 0
			}
			p.Type, p.VMess = model.ProxyVMess, &model.VMessConfig{UUID: uuid, AlterID: aid, Cipher: firstStr(cipher, "auto")}
		} else {
			p.Type, p.VLESS = model.ProxyVLESS, &model.VLESSConfig{UUID: uuid, Flow: m.str("flow"), Encryption: m.str("encryption")}
		}
	case "trojan", "anytls", "hysteria2", "hy2":
		if typ == "hy2" || (typ == "hysteria2" && !surge) {
			password = m.str("password", "auth")
		}
		if password == "" {
			return false
		}
		p.TLS.Enabled = true
		switch typ {
		case "trojan":
			p.Type, p.Trojan = model.ProxyTrojan, &model.TrojanConfig{Password: password}
			if ss := m.sub("ss-opts"); ss.boolean("enabled") {
				p.Trojan.SSOptsEnabled, p.Trojan.SSOptsMethod, p.Trojan.SSOptsPassword = true, ss.str("method"), ss.str("password")
			}
		case "anytls":
			p.Type = model.ProxyAnyTLS
			p.AnyTLS = &model.AnyTLSConfig{
				Password: password, Reuse: m.boolPtr("reuse"), MinIdleSession: m.intVal("min-idle-session"),
				IdleSessionCheckInterval: m.intVal("idle-session-check-interval"), IdleSessionTimeout: m.intVal("idle-session-timeout"),
			}
		default:
			p.Type = model.ProxyHysteria2
			cfg := &model.Hysteria2Config{
				Password: password, Ports: hoppingPorts(m), HopInterval: hopInterval(m),
				Up: m.str("up"), Down: m.str("down", "download-bandwidth"), Obfs: m.str("obfs"), ObfsPassword: m.str("obfs-password"),
				ECN: m.boolPtr("ecn"), RealmOpts: m.sub("realm-opts").boolean("enable", "enabled"),
			}
			if cfg.Obfs == "" {
				for _, obfs := range []string{"salamander", "gecko"} {
					if secret := m.str(obfs + "-password"); secret != "" {
						cfg.Obfs, cfg.ObfsPassword = obfs, secret
						break
					}
				}
			}
			p.Hysteria2 = cfg
		}
	case "tuic", "tuic-v5":
		token, uuid := m.str("token"), m.str("uuid")
		if token == "" && (uuid == "" || password == "") {
			return false
		}
		version := 5
		if token != "" && uuid == "" {
			version = 4
		}
		p.Type, p.TLS.Enabled = model.ProxyTUIC, true
		p.TUIC = &model.TUICConfig{
			Version: version, Token: token, UUID: uuid, Password: password, Ports: hoppingPorts(m), HopInterval: hopInterval(m),
			CongestionController: m.str("congestion-controller"), UDPRelayMode: m.str("udp-relay-mode"),
			ReduceRTT: m.boolPtr("reduce-rtt"), ECN: m.boolPtr("ecn"),
			HeartbeatInterval: m.intVal("heartbeat-interval"), RequestTimeout: m.intVal("request-timeout"),
		}
	case "snell":
		if m.str("psk") == "" {
			return false
		}
		obfs, host := m.str("obfs"), m.str("obfs-host")
		if opts := m.sub("obfs-opts"); opts != nil {
			obfs, host = opts.str("mode"), opts.str("host")
		}
		p.Type = model.ProxySnell
		p.Snell = &model.SnellConfig{
			PSK: m.str("psk"), Version: atoiDef(m.str("version"), 1), Mode: m.str("mode"), UserKey: m.str("userkey"),
			ObfsMode: obfs, ObfsHost: host,
		}
	case "http", "https":
		p.Type = model.ProxyHTTP
		p.TLS.Enabled = p.TLS.Enabled || typ == "https" || (!surge && (m.str("type") == "https" || m.boolean("https")))
		p.HTTP = &model.HTTPConfig{Username: m.str("username"), Password: password, Headers: m.sub("headers").strMap()}
	case "socks", "socks5", "socks5-tls":
		p.Type = model.ProxySOCKS5
		p.TLS.Enabled = p.TLS.Enabled || typ == "socks5-tls" || ((!surge || typ == "socks") && m.str("protocol") == "socks5-tls")
		p.SOCKS5 = &model.SOCKS5Config{Username: m.str("username"), Password: password}
	case "ssh":
		if m.str("username") == "" {
			return false
		}
		p.Type = model.ProxySSH
		p.SSH = &model.SSHConfig{Username: m.str("username"), Password: password, PrivateKey: m.str("private-key")}
		if !surge {
			p.SSH.PrivateKeyPassphrase, p.SSH.HostKeys = m.str("private-key-passphrase"), m.strs("host-key")
		}
	case "hysteria":
		p.Type, p.TLS.Enabled = model.ProxyHysteria, true
	case "trust-tunnel", "trusttunnel":
		p.Type, p.TLS.Enabled = model.ProxyTrustTunnel, true
		p.TrustTunnel = &model.TrustTunnelConfig{Username: m.str("username"), Password: password, QUIC: m.boolean("quic", "h3")}
	default:
		return false
	}
	return true
}

func hoppingPorts(m kvs) string { return strings.ReplaceAll(m.str("ports", "port-hopping"), ";", ",") }
func hopInterval(m kvs) string  { return m.str("hop-interval", "port-hopping-interval") }

func applyKVCommon(p *model.Proxy, m kvs, surge bool) {
	t := &p.TLS
	p.TFO, p.IPVersion = m.boolPtr("tfo", "fast-open"), m.str("ip-version")
	t.SNI, t.ClientFingerprint = m.str("sni", "servername"), m.str("client-fingerprint")
	t.SkipCertVerify = m.boolPtr("skip-cert-verify")
	t.Enabled = t.Enabled || m.boolean("tls")
	if surge {
		p.UDP = m.boolPtr("udp-relay")
		p.UnderlyingProxy, p.InterfaceName = m.str("underlying-proxy", "dialer-proxy"), m.str("interface", "interface-name")
		t.Fingerprint, t.ServerCertVerifyName = m.str("fingerprint", "server-cert-fingerprint-sha256"), m.str("name-cert-verify", "server-cert-verify-name")
		t.ALPN = splitCSV(m.str("alpn"))
		if ech := m.str("ech", "ech-config"); ech != "" {
			t.ECH = &model.ECHConfig{Enable: true, Config: ech}
		}
		return
	}
	p.UDP = m.boolPtr("udp")
	p.UnderlyingProxy, p.InterfaceName = m.str("dialer-proxy", "underlying-proxy"), m.str("interface-name")
	p.RoutingMark, p.MPTCP, p.SMux = m.intVal("routing-mark"), m.boolean("mptcp"), m.sub("smux").boolean("enabled")
	t.DisableSNI, t.ALPN = m.boolean("disable-sni"), m.strs("alpn")
	t.Fingerprint, t.ServerCertVerifyName = m.str("fingerprint"), m.str("name-cert-verify")
}

func setReality(t *model.TLSConfig, public, short, verify string) {
	if public != "" {
		t.Enabled = true
		t.Reality = &model.RealityConfig{PublicKey: public, ShortID: short, MLDSA65Verify: verify}
	}
}

func setShadowTLS(t *model.TLSConfig, version int, password, sni string) {
	t.Enabled = true
	t.ShadowTLS = &model.ShadowTLSConfig{Version: version, Password: password, SNI: sni}
}

func setOBFS(cfg *model.SSConfig, mode, host, uri string) {
	if mode == "" {
		return
	}
	cfg.Plugin, cfg.PluginOpts = "obfs", map[string]string{"mode": mode}
	if host != "" {
		cfg.PluginOpts["host"] = host
	}
	if uri != "" {
		cfg.PluginOpts["uri"] = uri
	}
}

func scalarOrStr(e kv) any {
	if e.m != nil {
		return kvs(e.m).anyMap()
	}
	if e.v == "true" || e.v == "false" {
		return e.v == "true"
	}
	if n, err := strconv.Atoi(e.v); err == nil {
		return n
	}
	return e.v
}

func (s kvs) anyMap() map[string]any {
	if len(s) == 0 {
		return nil
	}
	out := make(map[string]any, len(s))
	for _, e := range s {
		out[e.k] = scalarOrStr(e)
	}
	return out
}
