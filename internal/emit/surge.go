package emit

import (
	"encoding/base64"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

type surgeWireGuardBlock struct {
	sectionName string
	lines       []string
}

type surgeNodeResult struct {
	sArgs
	wgLines []string
	pem     string
	wgSlot  int
	ksSlot  int
}

func (r *surgeNodeResult) finish(n model.Proxy, p surgePolicy, allowSNI, allowInterface bool) string {
	if st := n.TLS.ShadowTLS; st != nil && n.Type != model.ProxySS {
		if !r.appendShadowTLS(st, n.TLS.SNI) {
			return "shadow_tls_v3_missing_sni"
		}
	}
	if reason := r.appendTLS(p, n, allowSNI); reason != "" {
		return reason
	}
	r.appendCommon(n, allowInterface)
	return ""
}

type surgeNodesBuild struct {
	proxyLines       []string
	exportedNames    []string
	wgBlocks         []surgeWireGuardBlock
	keystoreLines    map[string]string
	keystoreOrder    []string
	chainLines       []string
	underlyingByName map[string]string
}

func buildSurgeNodes(nodes []model.Proxy, policy surgePolicy, listOnly bool) (surgeNodesBuild, report.Report) {
	rep := report.New()
	out := surgeNodesBuild{keystoreLines: make(map[string]string, 4)}
	type candidate struct {
		idx      int
		orig, nm string
		node     model.Proxy
		res      surgeNodeResult
	}
	dedup := newNameDeduper(len(nodes))
	cands := make([]candidate, 0, len(nodes))
	needChain := false
	for i, n := range nodes {
		base := defaultNodeName(n, i)
		res, reason := buildSurgeNode(policy, n)
		if reason == "" && listOnly {
			if res.wgLines != nil {
				reason = "surge_list_wireguard_unsupported"
			} else if res.pem != "" {
				reason = "surge_list_keystore_unsupported"
			}
		}
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		cands = append(cands, candidate{i, base, dedup.dedup(base), n, res})
		if hasChainFlag(n) {
			needChain = true
		}
	}

	if needChain {
		entries := make([]chainEntry, len(cands))
		flagReasons := make([]string, len(cands))
		for i, c := range cands {
			entries[i] = chainEntry{i, c.node.SourceID, c.orig, c.nm, c.node.UnderlyingProxy}
			flagReasons[i] = chainFlagReason(c.node)
		}
		kept := resolveChains(entries, buildInputKeys(nodes), flagReasons, &rep)
		next := make([]candidate, 0, len(kept))
		for _, e := range kept {
			c := cands[e.idx]
			if c.node.UnderlyingProxy != e.up {
				c.node.UnderlyingProxy = e.up
				if rebuilt, r := buildSurgeNode(policy, c.node); r == "" {
					c.res = rebuilt
				}
			}
			next = append(next, c)
		}
		cands = next
	}

	wgDedup, ksDedup := newNameDeduper(len(cands)), newNameDeduper(len(cands))
	ksByPEM := make(map[string]string, 4)
	out.proxyLines = make([]string, 0, len(cands))
	out.exportedNames = make([]string, 0, len(cands))
	var lineBuf strings.Builder
	for _, c := range cands {
		args := c.res.args
		if c.res.wgSlot >= 0 {
			sec := wgDedup.dedup(sanitizeToken(c.orig, "wireguard"))
			out.wgBlocks = append(out.wgBlocks, surgeWireGuardBlock{sec, c.res.wgLines})
			args[c.res.wgSlot] = "section-name=" + surgeValue(sec)
		}
		if c.res.ksSlot >= 0 && c.res.pem != "" {
			ks, ok := ksByPEM[c.res.pem]
			if !ok {
				ks = ksDedup.dedup("ssh-" + sanitizeToken(c.orig, strconv.Itoa(c.idx+1)))
				ksByPEM[c.res.pem] = ks
				out.keystoreLines[ks] = ks + " = type=openssh-private-key, base64=" + base64.StdEncoding.EncodeToString([]byte(c.res.pem))
				out.keystoreOrder = append(out.keystoreOrder, ks)
			}
			args[c.res.ksSlot] = "private-key=" + surgeValue(ks)
		}
		lineBuf.Reset()
		lineBuf.WriteString(surgePolicyName(c.nm))
		lineBuf.WriteString(" = ")
		for j, a := range args {
			if j > 0 {
				lineBuf.WriteString(", ")
			}
			lineBuf.WriteString(a)
		}
		out.proxyLines = append(out.proxyLines, lineBuf.String())
		out.exportedNames = append(out.exportedNames, c.nm)
		if c.node.UnderlyingProxy != "" {
			if out.underlyingByName == nil {
				out.underlyingByName = make(map[string]string, len(cands))
			}
			out.underlyingByName[c.nm] = c.node.UnderlyingProxy
		}
		rep.AddExported()
		for _, d := range c.res.deg {
			rep.AddDegrade(d)
		}
	}
	return out, rep
}

func writeSurgeAuxSections(b *strings.Builder, nb surgeNodesBuild) {
	for _, blk := range nb.wgBlocks {
		b.WriteString("\n[WireGuard ")
		b.WriteString(blk.sectionName)
		b.WriteString("]\n")
		for _, l := range blk.lines {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	if len(nb.keystoreOrder) > 0 {
		b.WriteString("\n[Keystore]\n")
		for _, name := range nb.keystoreOrder {
			b.WriteString(nb.keystoreLines[name])
			b.WriteByte('\n')
		}
	}
}

func ExportSurgeList(nodes []model.Proxy, ver model.SurgeVer) (string, report.Report) {
	nb, rep := buildSurgeNodes(nodes, surgePolicyFor(ver), true)
	var b strings.Builder
	b.Grow(len(nb.proxyLines) * 140)
	for _, l := range nb.proxyLines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), rep
}

func ExportSurge(nodes []model.Proxy, ver model.SurgeVer, managedLine string) (string, report.Report) {
	return ExportSurgeWithTemplate(nodes, ver, managedLine, EffectiveDefaultTemplateFor("surge"))
}

func ExportSurgeWithTemplate(nodes []model.Proxy, ver model.SurgeVer, managedLine, templateName string) (string, report.Report) {
	nb, rep := buildSurgeNodes(nodes, surgePolicyFor(ver), false)
	return renderSurgeTemplate(templateName, nb, managedLine), rep
}

func ExportSurgeResolved(nodes []model.Proxy, ver model.SurgeVer, managedLine string, rt ResolvedTemplate) (string, report.Report) {
	out, rep, _ := ExportSurgeResolvedWithNames(nodes, ver, managedLine, rt)
	return out, rep
}

func ExportSurgeResolvedWithNames(nodes []model.Proxy, ver model.SurgeVer, managedLine string, rt ResolvedTemplate) (string, report.Report, []string) {
	nb, rep := buildSurgeNodes(nodes, surgePolicyFor(ver), false)
	if !rt.Valid() || rt.target != "surge" {
		return renderSurgeTemplate(rt.name, nb, managedLine), rep, nb.exportedNames
	}
	return renderSurgeCompiled(rt.entry.compiled, nb, managedLine), rep, nb.exportedNames
}

func buildSurgeNode(p surgePolicy, n model.Proxy) (surgeNodeResult, string) {
	res := surgeNodeResult{wgSlot: -1, ksSlot: -1}
	multiPeerWG := n.Type == model.ProxyWireGuard && n.WireGuard != nil && len(n.WireGuard.Peers) > 0
	if !multiPeerWG {
		if r := checkServerPort(n, false); r != "" {
			return res, r
		}
		if hasLineControlChar(n.Server) {
			return res, "invalid_control_char"
		}
		if hasSurgeDelimiter(n.Server) {
			return res, "invalid_server"
		}
	}
	if hasSurgeControlFields(n) {
		return res, "invalid_control_char"
	}
	if n.TLS.ShadowTLS != nil && len(n.TLS.ShadowTLS.ExtraOpts) > 0 {
		return res, "shadow_tls_extra_opts_unsupported"
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return res, "unsupported_outer_obfs"
	}
	if n.TLS.ShadowTLS != nil && !surgeSTAllowed[n.Type] {
		return res, "shadow_tls_not_supported"
	}
	if n.Type != model.ProxyVLESS && n.TLS.Reality != nil {
		return res, "reality_not_supported"
	}
	if n.TLS.ECH != nil && n.TLS.ECH.Enable && n.TLS.Reality != nil {
		return res, "ech_reality_conflict"
	}
	if (n.Type == model.ProxyVMess || n.Type == model.ProxyVLESS || n.Type == model.ProxyTrojan) && hasPipeHeader(n.Transport.Headers) {
		return res, "invalid_ws_header"
	}
	if n.Type == model.ProxyHTTP && n.HTTP != nil && hasPipeHeader(n.HTTP.Headers) {
		return res, "invalid_http_header"
	}
	if reason := p.protocolSkipReason(n.Type); reason != "" {
		return res, reason
	}

	server, portStr := strings.TrimSpace(n.Server), strconv.Itoa(n.Port)
	net := n.Transport.NormalizedNetwork()
	finish := func(allowSNI, allowInterface bool) (surgeNodeResult, string) {
		return res, res.finish(n, p, allowSNI, allowInterface)
	}

	switch n.Type {
	case model.ProxySS:
		return buildSurgeSS(p, n, server, portStr)
	case model.ProxyVLESS:
		return buildSurgeVLESS(p, n, server, portStr)
	case model.ProxyWireGuard:
		return buildSurgeWireGuard(n)
	case model.ProxyVMess:
		cfg := orDefault(n.VMess)
		if strings.TrimSpace(cfg.UUID) == "" {
			return res, "missing_uuid"
		}
		if cfg.AlterID != 0 {
			return res, "vmess_alter_id"
		}
		if ok, r := p.wsTransportAllowed(net, "vmess_transport_unsupported"); !ok {
			return res, r
		}
		cipher := firstNonEmpty(strings.ToLower(strings.TrimSpace(cfg.Cipher)), "auto")
		if cipher != "auto" && cipher != "aes-128-gcm" && cipher != "chacha20-ietf-poly1305" {
			return res, "vmess_cipher_unsupported"
		}
		res.args = make([]string, 0, 14)
		res.raw("vmess", server, portStr).param("username", cfg.UUID).raw("tls="+strconv.FormatBool(n.TLS.Enabled), "vmess-aead=true").param("encrypt-method", cipher)
		res.appendWS(n.Transport, net)
		return finish(true, true)
	case model.ProxyTrojan:
		cfg := orDefault(n.Trojan)
		if strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}
		if cfg.SSOptsEnabled {
			return res, "trojan_ss_opts_unsupported"
		}
		if ok, r := p.wsTransportAllowed(net, "trojan_transport_unsupported"); !ok {
			return res, r
		}
		res.args = make([]string, 0, 14)
		res.raw("trojan", server, portStr).param("password", cfg.Password)
		res.appendWS(n.Transport, net)
		return finish(true, true)
	case model.ProxySnell:
		cfg := orDefault(n.Snell)
		if strings.TrimSpace(cfg.PSK) == "" {
			return res, "missing_psk"
		}
		ver := max(cfg.Version, 1)
		obfs, mode := strings.ToLower(strings.TrimSpace(cfg.ObfsMode)), strings.TrimSpace(cfg.Mode)
		if ok, reason := p.snellAllowed(ver, obfs, mode); !ok {
			return res, reason
		}
		res.args = make([]string, 0, 12)
		res.raw("snell", server, portStr).param("psk", cfg.PSK).raw("version="+strconv.Itoa(ver)).optParam("obfs", obfs)
		if obfs != "" {
			res.optParam("obfs-host", cfg.ObfsHost)
		}
		if v6mode := p.snellModeOutput(ver, mode); v6mode != "" {
			res.param("mode", v6mode)
		} else if mode != "" && ver < 6 {
			res.d("snell_mode_omitted")
		}
		if cfg.UserKey != "" {
			res.d("snell_userkey_omitted")
		}
		return finish(false, true)
	case model.ProxyHTTP, model.ProxySOCKS5:
		kw := "http"
		if n.Type == model.ProxyHTTP && n.TLS.Enabled {
			kw = "https"
		} else if n.Type == model.ProxySOCKS5 {
			kw = "socks5"
			if n.TLS.Enabled {
				kw = "socks5-tls"
			}
		}
		res.args = make([]string, 0, 12)
		res.raw(kw, server, portStr)
		if n.Type == model.ProxyHTTP {
			if n.HTTP != nil {
				res.opt("username", n.HTTP.Username, "password", n.HTTP.Password)
				if len(n.HTTP.Headers) > 0 {
					res.param("headers", surgeHeadersString(n.HTTP.Headers, "|"))
				}
			}
			if n.UDP != nil && *n.UDP {
				res.d("http_udp_unsupported")
			}
		} else {
			if n.SOCKS5 != nil {
				res.opt("username", n.SOCKS5.Username, "password", n.SOCKS5.Password)
			}
			if n.UDP != nil && *n.UDP {
				res.raw("udp-relay=true")
			}
		}
		return finish(n.TLS.Enabled, true)
	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		if strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}
		if cfg.RealmOpts {
			return res, "hy2_realm_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.Obfs))
		if ok, reason := p.hy2OBFSAllowed(obfs); !ok {
			return res, reason
		}
		hop := surgePortHopping(cfg.Ports)
		if hop != "" && n.UnderlyingProxy != "" {
			return res, "port_hopping_underlying_conflict"
		}
		res.args = make([]string, 0, 14)
		res.raw("hysteria2", server, portStr).param("password", cfg.Password)
		if obfs != "" {
			if cfg.ObfsPassword == "" {
				return res, "hy2_obfs_missing_password"
			}
			obfsKey := map[string]string{"salamander": "salamander-password", "gecko": "gecko-password"}[obfs]
			if obfsKey == "" {
				return res, "hy2_obfs_unsupported"
			}
			res.param(obfsKey, cfg.ObfsPassword)
		}
		res.optParam("port-hopping", hop).appendHopInterval(cfg.HopInterval, "hy2_hop_interval_range_omitted")
		if cfg.Up != "" {
			res.d("hy2_up_omitted")
		}
		res.optParam("download-bandwidth", extractBandwidthNumber(cfg.Down)).flag("ecn", cfg.ECN)
		return finish(true, false)
	case model.ProxyTUIC:
		cfg := orDefault(n.TUIC)
		ver := cfg.Version
		if ver == 0 {
			if ver = 5; cfg.Token != "" && cfg.UUID == "" {
				ver = 4
			}
		}
		hop := surgePortHopping(cfg.Ports)
		if hop != "" && n.UnderlyingProxy != "" {
			return res, "port_hopping_underlying_conflict"
		}
		res.args = make([]string, 0, 14)
		switch ver {
		case 4:
			if cfg.Token == "" {
				return res, "missing_token"
			}
			res.raw("tuic", server, portStr).param("token", cfg.Token)
		case 5:
			if cfg.UUID == "" || cfg.Password == "" {
				return res, "missing_tuic_credentials"
			}
			res.raw("tuic-v5", server, portStr).param("uuid", cfg.UUID).param("password", cfg.Password)
		default:
			return res, "tuic_version_unsupported"
		}
		res.optParam("port-hopping", hop).appendHopInterval(cfg.HopInterval, "tuic_hop_interval_range_omitted")
		res.dOpt(
			condReason{cfg.CongestionController != "", "tuic_congestion_controller_omitted"},
			condReason{cfg.UDPRelayMode != "", "tuic_udp_relay_mode_omitted"},
			condReason{cfg.ReduceRTT != nil, "tuic_reduce_rtt_omitted"},
			condReason{cfg.HeartbeatInterval != 0, "tuic_heartbeat_omitted"},
			condReason{cfg.RequestTimeout != 0, "tuic_timeout_omitted"},
		).flag("ecn", cfg.ECN)
		return finish(true, true)
	case model.ProxyAnyTLS:
		cfg := orDefault(n.AnyTLS)
		if cfg.Password == "" {
			return res, "missing_password"
		}
		res.args = make([]string, 0, 12)
		res.raw("anytls", server, portStr).param("password", cfg.Password).flag("reuse", cfg.Reuse)
		if cfg.IdleSessionCheckInterval != 0 || cfg.IdleSessionTimeout != 0 || cfg.MinIdleSession != 0 {
			res.d("anytls_idle_params_omitted")
		}
		return finish(true, true)
	case model.ProxyTrustTunnel:
		cfg := orDefault(n.TrustTunnel)
		res.args = make([]string, 0, 12)
		res.raw("trust-tunnel", server, portStr).opt("username", cfg.Username, "password", cfg.Password)
		if cfg.QUIC {
			res.raw("h3=true")
		}
		return finish(true, true)
	case model.ProxySSH:
		cfg := orDefault(n.SSH)
		if cfg.Username == "" {
			return res, "missing_username"
		}
		if cfg.PrivateKeyPassphrase != "" {
			return res, "ssh_key_passphrase_unsupported"
		}
		if cfg.Password == "" && cfg.PrivateKey == "" {
			return res, "ssh_missing_auth"
		}
		res.args = make([]string, 0, 10)
		res.raw("ssh", server, portStr).param("username", cfg.Username).optParam("password", cfg.Password)
		if cfg.PrivateKey != "" {
			res.ksSlot, res.pem = len(res.args), cfg.PrivateKey
			res.raw("")
		}
		if len(cfg.HostKeys) > 0 {
			res.param("server-fingerprint", strings.Join(cfg.HostKeys, ", "))
		}
		res.appendCommon(n, true)
		return res, ""
	}
	return res, "unsupported_protocol"
}

func (s *sArgs) appendWS(t model.TransportConfig, net string) {
	if net != "ws" && net != "httpupgrade" {
		return
	}
	s.raw("ws=true")
	if net == "httpupgrade" {
		s.raw("ws-http-upgrade=true")
	}
	s.optParam("ws-path", t.Path)
	if h := surgeWSHeaders(t.Host, t.Headers); h != "" {
		s.raw("ws-headers=" + h)
	}
}

func (s *sArgs) appendHopInterval(interval, rangeReason string) *sArgs {
	if iv := strings.TrimSpace(interval); iv != "" {
		if strings.Contains(iv, "-") {
			s.d(rangeReason)
		} else {
			s.param("port-hopping-interval", iv)
		}
	}
	return s
}

func extractBandwidthNumber(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	tok, start, end := fields[0], -1, -1
	for i := 0; i < len(tok); i++ {
		if tok[i] >= '0' && tok[i] <= '9' || tok[i] == '.' {
			if start < 0 {
				start = i
			}
			end = i + 1
		} else if start >= 0 {
			break
		}
	}
	if start < 0 {
		return ""
	}
	num := tok[start:end]
	if _, err := strconv.ParseFloat(num, 64); err == nil {
		return num
	}
	return ""
}

func (s *sArgs) appendShadowTLS(st *model.ShadowTLSConfig, fallbackSNI string) bool {
	if st == nil {
		return true
	}
	ver := st.Version
	if ver == 0 {
		ver = 2
	}
	sni := firstNonEmpty(st.SNI, fallbackSNI)
	if ver == 3 && strings.TrimSpace(sni) == "" {
		return false
	}
	s.raw("shadow-tls-version="+strconv.Itoa(ver)).optParam("shadow-tls-password", st.Password)
	if ver == 3 {
		s.param("shadow-tls-sni", sni)
	}
	return true
}

func (s *sArgs) appendTLS(p surgePolicy, n model.Proxy, allowSNI bool) string {
	t := n.TLS
	isReality := t.Reality != nil
	if t.DisableSNI {
		s.raw("sni=off")
	} else if allowSNI && t.SNI != "" {
		s.param("sni", t.SNI)
	}
	if t.SkipCertVerify != nil && !isReality {
		s.raw("skip-cert-verify=" + strconv.FormatBool(*t.SkipCertVerify))
	}
	if t.Fingerprint != "" && !isReality {
		fp := strings.TrimSpace(t.Fingerprint)
		if len(fp) >= 7 && strings.EqualFold(fp[:7], "sha256:") {
			fp = fp[7:]
		}
		s.param("server-cert-fingerprint-sha256", strings.ToLower(strings.ReplaceAll(fp, ":", "")))
	}
	if len(t.ALPN) > 0 {
		isDef := len(t.ALPN) == 1 && t.ALPN[0] == "h3" && (n.Type == model.ProxyHysteria2 || n.Type == model.ProxyTUIC)
		if p.alpn {
			s.param("alpn", strings.Join(t.ALPN, ","))
		} else if !isDef {
			s.d("surge5_alpn_omitted")
		}
	}
	if t.ServerCertVerifyName != "" {
		if p.certName {
			s.param("server-cert-verify-name", t.ServerCertVerifyName)
		} else {
			s.d("surge5_cert_verify_name_omitted")
		}
	}
	if t.ClientFingerprint != "" {
		if p.clientFP {
			s.param("client-fingerprint", firstNonEmpty(surgeFingerprints.get(t.ClientFingerprint), "auto"))
		} else {
			s.d("surge5_client_fingerprint_omitted")
		}
	}
	if t.ECH != nil && t.ECH.Enable {
		if isReality {
			return "ech_reality_conflict"
		}
		if p.ech {
			s.optParam("ech-config", t.ECH.Config)
		} else {
			s.d("surge5_ech_omitted")
		}
	}
	return ""
}

func (s *sArgs) appendCommon(n model.Proxy, allowInterface bool) {
	if n.SMux {
		s.d("smux_omitted")
	}
	if n.MPTCP {
		s.d("mptcp_omitted")
	}
	if n.RoutingMark != 0 {
		s.d("routing_mark_omitted")
	}
	s.flag("tfo", n.TFO).opt("underlying-proxy", n.UnderlyingProxy, "ip-version", surgeIPVersions.get(n.IPVersion))
	if allowInterface {
		s.optParam("interface", n.InterfaceName)
	}
}

func buildSurgeSS(p surgePolicy, n model.Proxy, server, portStr string) (surgeNodeResult, string) {
	res := surgeNodeResult{wgSlot: -1, ksSlot: -1}
	cfg := orDefault(n.SS)
	cipher, plugin := strings.ToLower(strings.TrimSpace(cfg.Cipher)), strings.ToLower(strings.TrimSpace(cfg.Plugin))
	if !ssCipherWhitelist[cipher] {
		return res, "ss_cipher"
	}
	if cipher != "none" && strings.TrimSpace(cfg.Password) == "" {
		return res, "missing_password"
	}
	if plugin != "" && plugin != "shadow-tls" && !isSSOBFSPlugin(plugin) {
		return res, "ss_plugin"
	}
	res.args = make([]string, 0, 16)
	res.raw("ss", server, portStr).param("encrypt-method", cipher)
	if cipher != "none" || cfg.Password != "" {
		res.param("password", cfg.Password)
	}
	if isSSOBFSPlugin(plugin) {
		mode, host, uri := extractSSOBFS(cfg.PluginOpts)
		if mode != "http" && mode != "tls" {
			return res, "ss_unsupported_obfs_mode"
		}
		res.param("obfs", mode).opt("obfs-host", host, "obfs-uri", uri)
	}
	st := n.TLS.ShadowTLS
	if plugin == "shadow-tls" && st == nil {
		st = &model.ShadowTLSConfig{Password: cfg.PluginOpts["password"], SNI: cfg.PluginOpts["sni"]}
		st.Version, _ = strconv.Atoi(cfg.PluginOpts["version"])
	}
	if !res.appendShadowTLS(st, n.TLS.SNI) {
		return res, "shadow_tls_v3_missing_sni"
	}
	if cfg.UDPOverTCP {
		res.d("ss_udp_over_tcp_omitted")
	}
	if cfg.UDPPort > 0 {
		res.param("udp-port", strconv.Itoa(cfg.UDPPort))
	}
	if n.UDP != nil && *n.UDP {
		res.raw("udp-relay=true")
	}
	if reason := res.appendTLS(p, n, n.TLS.Enabled); reason != "" {
		return res, reason
	}
	res.appendCommon(n, true)
	return res, ""
}

func buildSurgeVLESS(p surgePolicy, n model.Proxy, server, portStr string) (surgeNodeResult, string) {
	res := surgeNodeResult{wgSlot: -1, ksSlot: -1}
	cfg := orDefault(n.VLESS)
	flow := strings.TrimSpace(cfg.Flow)
	if strings.TrimSpace(cfg.UUID) == "" {
		return res, "missing_uuid"
	}
	if flow != "" && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
		return res, "vless_flow_unsupported"
	}
	reality := n.TLS.Reality != nil
	if reality && strings.TrimSpace(n.TLS.Reality.PublicKey) == "" {
		return res, "reality_missing_public_key"
	}
	net := n.Transport.NormalizedNetwork()
	if ok, reason := p.vlessComboAllowed(net, n.TLS.Enabled || reality, reality, flow, cfg.Encryption); !ok {
		return res, reason
	}
	res.args = make([]string, 0, 16)
	res.raw("vless", server, portStr).param("username", cfg.UUID).optParam("flow", flow)
	if enc := strings.TrimSpace(cfg.Encryption); enc != "" && !strings.EqualFold(enc, "none") {
		res.param("encryption", enc)
	}
	if n.TLS.Enabled {
		res.raw("tls=true")
	}
	if reality {
		r := n.TLS.Reality
		res.param("reality-public-key", r.PublicKey).opt("reality-short-id", r.ShortID, "reality-mldsa65-verify", r.MLDSA65Verify)
	}
	t := n.Transport
	switch net {
	case "ws", "httpupgrade":
		res.appendWS(t, net)
	case "grpc":
		res.raw("grpc=true").opt("grpc-service-name", firstNonEmpty(t.ServiceName, t.Path), "grpc-mode", t.GRPCMode, "grpc-authority", t.GRPCAuthority)
	case "xhttp":
		res.raw("xhttp=true").opt("xhttp-path", t.Path, "xhttp-host", firstNonEmpty(t.XHTTPHost, t.Host), "xhttp-mode", t.XHTTPMode)
	}
	return res, res.finish(n, p, true, true)
}

func buildSurgeWireGuard(n model.Proxy) (surgeNodeResult, string) {
	res := surgeNodeResult{wgSlot: -1, ksSlot: -1}
	cfg := orDefault(n.WireGuard)
	if cfg.AmneziaWG {
		return res, "amneziawg_not_supported"
	}
	if cfg.PrivateKey == "" {
		return res, "missing_private_key"
	}
	if hasLineControlChar(cfg.PrivateKey) {
		return res, "invalid_control_char"
	}
	if hasSurgeWGKeyDelimiter(cfg.PrivateKey) {
		return res, "invalid_wireguard_field"
	}
	selfIP, selfIPv6 := stripCIDR(cfg.SelfIP), stripCIDR(cfg.SelfIPv6)
	if selfIP == "" && selfIPv6 == "" {
		return res, "wireguard_missing_self_ip"
	}
	if anyControlChar(selfIP, selfIPv6) || anyControlChar(cfg.DNS...) {
		return res, "invalid_control_char"
	}
	if hasSurgeDelimiter(selfIP) || hasSurgeDelimiter(selfIPv6) {
		return res, "invalid_wireguard_field"
	}
	for _, d := range cfg.DNS {
		if hasSurgeDelimiter(d) {
			return res, "invalid_wireguard_field"
		}
	}
	mtu := cfg.MTU
	if mtu != 0 && (mtu < 576 || mtu > 1420) {
		res.d("wireguard_mtu_defaulted")
		mtu = 1280
	}
	if mtu == 0 {
		mtu = 1280
	}
	privKey := model.NormalizeWireGuardKey(cfg.PrivateKey)
	if hasSurgeWGKeyDelimiter(privKey) {
		return res, "invalid_wireguard_field"
	}
	wgLines := make([]string, 0, 6+len(cfg.Peers))
	wgLines = append(wgLines, "private-key = "+privKey, "mtu = "+strconv.Itoa(mtu))
	if selfIP != "" {
		wgLines = append(wgLines, "self-ip = "+selfIP)
	}
	if selfIPv6 != "" {
		wgLines = append(wgLines, "self-ip-v6 = "+selfIPv6)
	}
	if len(cfg.DNS) > 0 {
		wgLines = append(wgLines, "dns-server = "+strings.Join(cfg.DNS, ", "))
	}

	peers := cfg.Peers
	if len(peers) == 0 {
		peers = []model.WireGuardPeer{{Server: n.Server, Port: n.Port, PublicKey: cfg.PublicKey, PreSharedKey: cfg.PreSharedKey, AllowedIPs: cfg.AllowedIPs, Reserved: cfg.Reserved, KeepAlive: cfg.KeepAlive}}
	}
	for _, peer := range peers {
		if strings.TrimSpace(peer.Server) == "" || peer.Port < 1 || peer.Port > 65535 {
			return res, "invalid_port"
		}
		pub := model.NormalizeWireGuardKey(firstNonEmpty(peer.PublicKey, cfg.PublicKey))
		psk := firstNonEmpty(peer.PreSharedKey, cfg.PreSharedKey)
		if psk != "" {
			psk = model.NormalizeWireGuardKey(psk)
		}
		allowed := peer.AllowedIPs
		if len(allowed) == 0 {
			allowed = cfg.AllowedIPs
		}
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
		if pub == "" {
			return res, "missing_public_key"
		}
		if anyControlChar(peer.Server, pub, psk) || anyControlChar(allowed...) {
			return res, "invalid_control_char"
		}
		if hasSurgeDelimiter(peer.Server) || hasSurgeWGKeyDelimiter(pub) || hasSurgeWGKeyDelimiter(psk) {
			return res, "invalid_wireguard_field"
		}
		reserved := peer.Reserved
		if len(reserved) == 0 {
			reserved = cfg.Reserved
		}
		ka := max(peer.KeepAlive, cfg.KeepAlive)
		var pb strings.Builder
		pb.WriteString("peer = (public-key = ")
		pb.WriteString(pub)
		pb.WriteString(", allowed-ips = ")
		pb.WriteString(escapeQuoted(strings.Join(allowed, ", ")))
		pb.WriteString(", endpoint = ")
		pb.WriteString(joinHostPort(peer.Server, peer.Port))
		if psk != "" {
			pb.WriteString(", preshared-key = ")
			pb.WriteString(psk)
		}
		if ka > 0 {
			pb.WriteString(", keepalive = ")
			pb.WriteString(strconv.Itoa(ka))
		}
		if len(reserved) > 0 {
			pb.WriteString(", client-id = ")
			pb.WriteString(joinIntsSlash(reserved))
		}
		pb.WriteByte(')')
		wgLines = append(wgLines, pb.String())
	}
	if n.InterfaceName != "" {
		res.d("interface_omitted")
	}
	res.wgSlot = 1
	res.args = make([]string, 0, 6)
	res.raw("wireguard", "").appendCommon(n, false)
	res.wgLines = wgLines
	return res, ""
}

func hasSurgeControlFields(n model.Proxy) bool {
	t, tr := n.TLS, n.Transport
	if anyControlChar(n.Name, n.UnderlyingProxy, n.InterfaceName, t.SNI, t.ClientFingerprint, t.Fingerprint, t.ServerCertVerifyName,
		tr.Path, tr.Host, tr.ServiceName, tr.GRPCMode, tr.GRPCAuthority, tr.XHTTPHost, tr.XHTTPMode) || anyControlChar(t.ALPN...) || anyControlCharMap(tr.Headers) {
		return true
	}
	if (t.ECH != nil && hasLineControlChar(t.ECH.Config)) ||
		(t.Reality != nil && anyControlChar(t.Reality.PublicKey, t.Reality.ShortID, t.Reality.MLDSA65Verify)) ||
		(t.ShadowTLS != nil && anyControlChar(t.ShadowTLS.Password, t.ShadowTLS.SNI)) {
		return true
	}
	switch n.Type {
	case model.ProxySS:
		return n.SS != nil && (anyControlChar(n.SS.Cipher, n.SS.Password, n.SS.Plugin) || anyControlCharMap(n.SS.PluginOpts))
	case model.ProxyVMess:
		return n.VMess != nil && anyControlChar(n.VMess.UUID, n.VMess.Cipher)
	case model.ProxyVLESS:
		return n.VLESS != nil && anyControlChar(n.VLESS.UUID, n.VLESS.Flow, n.VLESS.Encryption)
	case model.ProxyTrojan:
		return n.Trojan != nil && hasLineControlChar(n.Trojan.Password)
	case model.ProxySnell:
		return n.Snell != nil && anyControlChar(n.Snell.PSK, n.Snell.ObfsMode, n.Snell.ObfsHost, n.Snell.Mode)
	case model.ProxyHTTP:
		return n.HTTP != nil && (anyControlChar(n.HTTP.Username, n.HTTP.Password) || anyControlCharMap(n.HTTP.Headers))
	case model.ProxySOCKS5:
		return n.SOCKS5 != nil && anyControlChar(n.SOCKS5.Username, n.SOCKS5.Password)
	case model.ProxyHysteria2:
		return n.Hysteria2 != nil && anyControlChar(n.Hysteria2.Password, n.Hysteria2.Ports, n.Hysteria2.HopInterval, n.Hysteria2.ObfsPassword)
	case model.ProxyTUIC:
		return n.TUIC != nil && anyControlChar(n.TUIC.Token, n.TUIC.UUID, n.TUIC.Password, n.TUIC.Ports, n.TUIC.HopInterval)
	case model.ProxyAnyTLS:
		return n.AnyTLS != nil && hasLineControlChar(n.AnyTLS.Password)
	case model.ProxySSH:
		return n.SSH != nil && (anyControlChar(n.SSH.Username, n.SSH.Password) || anyControlChar(n.SSH.HostKeys...))
	case model.ProxyTrustTunnel:
		return n.TrustTunnel != nil && anyControlChar(n.TrustTunnel.Username, n.TrustTunnel.Password)
	}
	return false
}
