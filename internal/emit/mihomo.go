package emit

import (
	"fmt"
	"sort"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func buildMihomoNodes(nodes []model.Proxy) ([]model.Proxy, []string, report.Report) {
	rep := report.New()
	type cand struct {
		orig, name string
		idx        int
	}
	dedup := newNameDeduper(len(nodes))
	cands := make([]cand, 0, len(nodes))
	needChain := false
	for i, n := range nodes {
		if reason := mihomoNodeInvalid(n); reason != "" {
			rep.AddSkip(reason)
			continue
		}
		orig := defaultNodeName(n, i)
		cands = append(cands, cand{orig, dedup.dedup(orig), i})
		if hasChainFlag(n) {
			needChain = true
		}
	}

	out := make([]model.Proxy, 0, len(cands))
	names := make([]string, 0, len(cands))
	if needChain {
		entries := make([]chainEntry, len(cands))
		flagReasons := make([]string, len(cands))
		for i, c := range cands {
			entries[i] = chainEntry{i, nodes[c.idx].SourceID, c.orig, c.name, nodes[c.idx].UnderlyingProxy}
			flagReasons[i] = chainFlagReason(nodes[c.idx])
		}
		for _, e := range resolveChains(entries, buildInputKeys(nodes), flagReasons, &rep) {
			c := cands[e.idx]
			p := nodes[c.idx]
			p.Name, p.UnderlyingProxy = c.name, e.up
			out, names = append(out, p), append(names, c.name)
			rep.AddExported()
		}
		return out, names, rep
	}

	for _, c := range cands {
		p := nodes[c.idx]
		p.Name = c.name
		out, names = append(out, p), append(names, c.name)
		rep.AddExported()
	}
	return out, names, rep
}

func ExportMihomoList(nodes []model.Proxy) (string, report.Report, error) {
	cands, _, rep := buildMihomoNodes(nodes)
	var b strings.Builder
	b.Grow(16 + len(cands)*240)
	b.WriteString("proxies:\n")
	for _, n := range cands {
		writeMihomoProxy(&b, n)
	}
	return b.String(), rep, nil
}

func ExportMihomo(nodes []model.Proxy) (string, report.Report, error) {
	return ExportMihomoWithTemplate(nodes, EffectiveDefaultTemplateFor("mihomo"))
}

func ExportMihomoWithTemplate(nodes []model.Proxy, templateName string) (string, report.Report, error) {
	cands, names, rep := buildMihomoNodes(nodes)
	out, err := renderMihomoTemplate(templateName, cands, names, &rep)
	return out, rep, err
}

func ExportMihomoResolved(nodes []model.Proxy, rt ResolvedTemplate) (string, report.Report, error) {
	if !rt.Valid() || rt.target != "mihomo" {
		return ExportMihomoWithTemplate(nodes, rt.name)
	}
	cands, names, rep := buildMihomoNodes(nodes)
	ct := rt.entry.compiled
	return renderMihomoCompiled(ct, cands, names, &rep), rep, nil
}

func ExportMihomoWithModules(nodes []model.Proxy, rt ResolvedTemplate, mods TemplateModules) (string, report.Report, error) {
	if mods.IsEmpty() {
		return ExportMihomoResolved(nodes, rt)
	}
	if !rt.Valid() || rt.target != "mihomo" {
		resolved, ok := ResolveTemplateFor("mihomo", rt.name)
		if !ok {
			return "", report.New(), fmt.Errorf("mihomo template %q not found", rt.name)
		}
		rt = resolved
	}
	cands, names, rep := buildMihomoNodes(nodes)
	raw, _ := renderMihomoRaw(rt.entry.compiled, cands, names)
	out, err := applyMihomoModulesStrict(raw, mods, names, &rep)
	return out, rep, err
}

func mihomoNodeInvalid(n model.Proxy) string {
	if n.Type == model.ProxyWireGuard && n.WireGuard != nil && len(n.WireGuard.Peers) > 0 {
		for _, p := range n.WireGuard.Peers {
			if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
				return "invalid_port"
			}
		}
	} else if strings.TrimSpace(n.Server) == "" {
		return "missing_server"
	} else if !n.ValidPort() {
		return "invalid_port"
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
		if !validAWGValue(n.WireGuard.AmneziaWGOpts) {
			return "invalid_amneziawg_options"
		}
	case model.ProxySSH:
		if n.SSH == nil || n.SSH.Username == "" {
			return "missing_username"
		}
	case model.ProxySSR, model.ProxyHTTP, model.ProxySOCKS5, model.ProxyHysteria,
		model.ProxyTUIC, model.ProxyTrustTunnel, model.ProxyMASQUE, model.ProxyTailscale:
	default:
		return "unsupported_protocol"
	}
	return ""
}

func writeMihomoProxy(b *strings.Builder, n model.Proxy) {
	w := yW{b, 4}
	b.WriteString("  - name: ")
	writeYAMLScalar(b, n.Name)
	b.WriteByte('\n')
	w.s("type", string(n.Type)).s("server", n.Server).i("port", n.Port)
	w.bp("udp", n.UDP).bp("tfo", n.TFO)
	w.opt("dialer-proxy", n.UnderlyingProxy, "ip-version", n.IPVersion, "interface-name", n.InterfaceName)
	w.iOpt("routing-mark", n.RoutingMark)
	if n.SMux {
		b.WriteString("    smux: {enabled: true}\n")
	}
	if n.MPTCP {
		w.b("mptcp", true)
	}
	writeMihomoCommonTLS(w, n)

	switch n.Type {
	case model.ProxySS:
		cfg := orDefault(n.SS)
		w.s("cipher", cfg.Cipher)
		if cfg.Password != "" || strings.EqualFold(strings.TrimSpace(cfg.Cipher), "none") {
			w.s("password", cfg.Password)
		}
		if cfg.Plugin != "" {
			plugin := strings.ToLower(strings.TrimSpace(cfg.Plugin))
			if isSSOBFSPlugin(plugin) {
				mode, host, uri := extractSSOBFS(cfg.PluginOpts)
				w.s("plugin", "obfs")
				if mode != "" || host != "" || uri != "" {
					w.key("plugin-opts")
					b.WriteByte('\n')
					cw := yW{b, 6}
					cw.opt("mode", mode, "host", host, "uri", uri)
				}
			} else {
				w.s("plugin", plugin).smap("plugin-opts", cfg.PluginOpts)
			}
		} else if st := n.TLS.ShadowTLS; st != nil {
			ver := max(st.Version, 0)
			if ver == 0 {
				ver = 2
			}
			m := map[string]any{"version": ver}
			for _, kv := range [5][2]string{
				{"password", st.Password}, {"host", firstNonEmpty(st.SNI, n.TLS.SNI)},
				{"client-fingerprint", n.TLS.ClientFingerprint}, {"fingerprint", n.TLS.Fingerprint},
				{"name-cert-verify", n.TLS.ServerCertVerifyName},
			} {
				if kv[1] != "" {
					m[kv[0]] = kv[1]
				}
			}
			if len(n.TLS.ALPN) > 0 {
				m["alpn"] = n.TLS.ALPN
			}
			if n.TLS.SkipCertVerify != nil {
				m["skip-cert-verify"] = *n.TLS.SkipCertVerify
			}
			for k, v := range st.ExtraOpts {
				if _, ok := m[k]; !ok {
					m[k] = v
				}
			}
			w.s("plugin", "shadow-tls").amap("plugin-opts", m)
		}
		if cfg.UDPOverTCP {
			w.b("udp-over-tcp", true)
		}
		w.iOpt("udp-port", cfg.UDPPort)
	case model.ProxySSR:
		cfg := orDefault(n.SSR)
		w.kv("cipher", cfg.Cipher, "password", cfg.Password, "protocol", cfg.Protocol, "obfs", cfg.Obfs)
		w.opt("protocol-param", cfg.ProtocolParam, "obfs-param", cfg.ObfsParam)
	case model.ProxyVMess:
		cfg := orDefault(n.VMess)
		w.s("uuid", cfg.UUID).i("alterId", cfg.AlterID).s("cipher", cfg.Cipher)
		writeMihomoTransport(w, n)
	case model.ProxyVLESS:
		cfg := orDefault(n.VLESS)
		w.s("uuid", cfg.UUID).opt("flow", cfg.Flow, "encryption", cfg.Encryption)
		writeMihomoTransport(w, n)
	case model.ProxyTrojan:
		cfg := orDefault(n.Trojan)
		w.s("password", cfg.Password)
		writeMihomoTransport(w, n)
		if cfg.SSOptsEnabled {
			b.WriteString("    ss-opts: {enabled: true, method: ")
			writeYAMLScalar(b, cfg.SSOptsMethod)
			b.WriteString(", password: ")
			writeYAMLScalar(b, cfg.SSOptsPassword)
			b.WriteString("}\n")
		}
	case model.ProxySnell:
		cfg := orDefault(n.Snell)
		w.s("psk", cfg.PSK).i("version", max(cfg.Version, 1))
		if cfg.ObfsMode != "" {
			b.WriteString("    obfs-opts:\n")
			yW{b, 6}.s("mode", cfg.ObfsMode).opt("host", cfg.ObfsHost)
		}
		w.opt("mode", cfg.Mode, "userkey", cfg.UserKey)
	case model.ProxyHTTP, model.ProxySOCKS5:
		if !n.TLS.Enabled && n.TLS.ShadowTLS == nil {
			w.b("tls", false)
		}
		if n.Type == model.ProxyHTTP && n.HTTP != nil {
			w.opt("username", n.HTTP.Username, "password", n.HTTP.Password).smap("headers", n.HTTP.Headers)
		} else if n.Type == model.ProxySOCKS5 && n.SOCKS5 != nil {
			w.opt("username", n.SOCKS5.Username, "password", n.SOCKS5.Password)
		}
	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		w.s("password", cfg.Password).opt("ports", cfg.Ports, "hop-interval", cfg.HopInterval, "up", cfg.Up, "down", cfg.Down)
		if cfg.Obfs != "" {
			w.kv("obfs", cfg.Obfs, "obfs-password", cfg.ObfsPassword)
		}
		if cfg.RealmOpts {
			b.WriteString("    realm-opts: {enable: true}\n")
		}
		w.bp("ecn", cfg.ECN)
	case model.ProxyTUIC:
		cfg := orDefault(n.TUIC)
		if cfg.Version == 4 || (cfg.Version == 0 && cfg.Token != "" && cfg.UUID == "") {
			w.s("token", cfg.Token)
		} else {
			w.kv("uuid", cfg.UUID, "password", cfg.Password)
		}
		w.opt("ports", cfg.Ports, "hop-interval", cfg.HopInterval, "congestion-controller", cfg.CongestionController, "udp-relay-mode", cfg.UDPRelayMode)
		w.bp("reduce-rtt", cfg.ReduceRTT).iOpt("heartbeat-interval", cfg.HeartbeatInterval).iOpt("request-timeout", cfg.RequestTimeout).bp("ecn", cfg.ECN)
	case model.ProxyAnyTLS:
		cfg := orDefault(n.AnyTLS)
		w.s("password", cfg.Password).bp("reuse", cfg.Reuse)
		w.iOpt("idle-session-check-interval", cfg.IdleSessionCheckInterval).iOpt("idle-session-timeout", cfg.IdleSessionTimeout).iOpt("min-idle-session", cfg.MinIdleSession)
	case model.ProxyWireGuard:
		writeMihomoWireGuard(w, n.WireGuard)
	case model.ProxySSH:
		cfg := orDefault(n.SSH)
		w.s("username", cfg.Username).opt("password", cfg.Password, "private-key", cfg.PrivateKey, "private-key-passphrase", cfg.PrivateKeyPassphrase).list("host-key", cfg.HostKeys)
	case model.ProxyTrustTunnel:
		cfg := orDefault(n.TrustTunnel)
		w.kv("username", cfg.Username, "password", cfg.Password).b("quic", cfg.QUIC)
	}
}

func writeMihomoCommonTLS(w yW, n model.Proxy) {
	t := n.TLS
	switch n.Type {
	case model.ProxyTrojan, model.ProxyHysteria2, model.ProxyTUIC, model.ProxyAnyTLS, model.ProxyHysteria:
		w.opt("sni", t.SNI)
		if t.DisableSNI {
			w.b("disable-sni", true)
		}
	default:
		w.opt("servername", t.SNI)
	}
	if t.Enabled {
		w.b("tls", true)
	}
	w.bp("skip-cert-verify", t.SkipCertVerify).opt("client-fingerprint", t.ClientFingerprint, "fingerprint", t.Fingerprint, "name-cert-verify", t.ServerCertVerifyName)
	w.list("alpn", t.ALPN)
	if ech := t.ECH; ech != nil && ech.Enable {
		w.out.WriteString("    ech-opts: {enable: true, config: ")
		writeYAMLScalar(w.out, ech.Config)
		w.out.WriteString("}\n")
	}
	if r := t.Reality; r != nil {
		w.out.WriteString("    reality-opts:\n")
		yW{w.out, 6}.s("public-key", r.PublicKey).opt("short-id", r.ShortID, "mldsa65-verify", r.MLDSA65Verify)
		if !t.Enabled && (n.Type == model.ProxyVLESS || n.Type == model.ProxyVMess || n.Type == model.ProxyTrojan) {
			w.b("tls", true)
		}
	}
	if st := t.ShadowTLS; st != nil && n.Type != model.ProxySS {
		ver := st.Version
		if ver == 0 {
			ver = 2
		}
		m := map[string]any{"enabled": true, "version": ver}
		if st.Password != "" {
			m["password"] = st.Password
		}
		if st.SNI != "" {
			m["host"] = st.SNI
		}
		for k, v := range st.ExtraOpts {
			if _, ok := m[k]; !ok {
				m[k] = v
			}
		}
		w.amap("shadow-tls-opts", m)
		if st.SNI != "" && t.SNI == "" {
			key := "servername"
			if n.Type == model.ProxyTrojan || n.Type == model.ProxyHysteria2 || n.Type == model.ProxyTUIC || n.Type == model.ProxyAnyTLS {
				key = "sni"
			}
			w.s(key, st.SNI)
		}
	}
	if t.UnsupportedOuterObfs != "" {
		w.b(t.UnsupportedOuterObfs, true)
	}
}

func writeMihomoTransport(w yW, n model.Proxy) {
	t := n.Transport
	origNet := t.NormalizedNetwork()
	if origNet == "httpupgrade" {
		w.s("network", "ws")
	} else if origNet != "tcp" {
		w.s("network", origNet)
	}
	cw := yW{w.out, 6}
	switch origNet {
	case "ws", "httpupgrade":
		hasHeaders := len(t.Headers) > 0 || t.Host != ""
		if t.Path == "" && !hasHeaders && origNet != "httpupgrade" {
			w.out.WriteString("    ws-opts: {}\n")
			return
		}
		w.out.WriteString("    ws-opts:\n")
		cw.opt("path", t.Path)
		if origNet == "httpupgrade" {
			cw.b("v2ray-http-upgrade", true)
		}
		if hasHeaders {
			w.out.WriteString("      headers:\n")
			hw := yW{w.out, 8}
			if len(t.Headers) == 0 {
				hw.s("Host", t.Host)
			} else {
				keys := make([]string, 0, len(t.Headers)+1)
				hasHostKey := false
				for k := range t.Headers {
					if k == "Host" {
						hasHostKey = true
					}
					keys = append(keys, k)
				}
				if t.Host != "" && !hasHostKey {
					keys = append(keys, "Host")
				}
				sort.Strings(keys)
				for _, k := range keys {
					if k == "Host" && t.Host != "" {
						hw.s(k, t.Host)
					} else {
						hw.s(k, t.Headers[k])
					}
				}
			}
		}
	case "grpc":
		svc := firstNonEmpty(t.ServiceName, t.Path)
		if svc == "" {
			w.out.WriteString("    grpc-opts: {}\n")
		} else {
			w.out.WriteString("    grpc-opts:\n")
			cw.s("grpc-service-name", svc)
		}
	case "h2", "http":
		if t.Path == "" && t.Host == "" {
			w.out.WriteString("    h2-opts: {}\n")
		} else {
			w.out.WriteString("    h2-opts:\n")
			cw.opt("path", t.Path)
			if t.Host != "" {
				cw.list("host", []string{t.Host})
			}
		}
	case "xhttp":
		host := firstNonEmpty(t.XHTTPHost, t.Host)
		if t.Path == "" && host == "" && t.XHTTPMode == "" {
			w.out.WriteString("    xhttp-opts: {}\n")
		} else {
			w.out.WriteString("    xhttp-opts:\n")
			cw.opt("path", t.Path, "host", host, "mode", t.XHTTPMode)
		}
	}
}

func writeMihomoWireGuard(w yW, cfg *model.WireGuardConfig) {
	cfg = orDefault(cfg)
	norm := model.NormalizeWireGuardKey
	w.s("private-key", norm(cfg.PrivateKey)).opt("ip", cfg.SelfIP, "ipv6", cfg.SelfIPv6)
	if cfg.PublicKey != "" {
		w.s("public-key", norm(cfg.PublicKey))
	}
	if cfg.PreSharedKey != "" {
		w.s("pre-shared-key", norm(cfg.PreSharedKey))
	}
	allowed := cfg.AllowedIPs
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	w.list("allowed-ips", allowed).intList("reserved", cfg.Reserved).i("mtu", mtu).iOpt("persistent-keepalive", cfg.KeepAlive).list("dns", cfg.DNS)
	if len(cfg.AmneziaWGOpts) > 0 {
		w.amap("amnezia-wg-option", cfg.AmneziaWGOpts)
	}
	if len(cfg.Peers) > 0 {
		w.out.WriteString("    peers:\n")
		for _, p := range cfg.Peers {
			w.out.WriteString("      - server: ")
			writeYAMLScalar(w.out, p.Server)
			w.out.WriteByte('\n')
			pw := yW{w.out, 8}
			pw.i("port", p.Port).s("public-key", norm(p.PublicKey))
			pAllowed := p.AllowedIPs
			if len(pAllowed) == 0 {
				pAllowed = allowed
			}
			pw.list("allowed-ips", pAllowed).intList("reserved", p.Reserved).iOpt("persistent-keepalive", p.KeepAlive)
			if p.PreSharedKey != "" {
				pw.s("pre-shared-key", norm(p.PreSharedKey))
			}
		}
	}
}
