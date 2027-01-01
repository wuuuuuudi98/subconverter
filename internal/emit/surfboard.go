package emit

import (
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func ExportSurfboardList(nodes []model.Proxy) (string, report.Report) {
	nb, rep := buildSurfboardNodes(nodes, true)
	var b strings.Builder
	b.Grow(len(nb.proxyLines) * 140)
	for _, l := range nb.proxyLines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), rep
}

func ExportSurfboard(nodes []model.Proxy, managedLine string) (string, report.Report) {
	return ExportSurfboardWithTemplate(nodes, managedLine, EffectiveDefaultTemplateFor("surfboard"))
}

func ExportSurfboardWithTemplate(nodes []model.Proxy, managedLine, templateName string) (string, report.Report) {
	nb, rep := buildSurfboardNodes(nodes, false)
	norm, ok := NormalizeTemplateFor("surfboard", templateName)
	if !ok {
		norm = DefaultTemplateName()
	}
	ct, ok := getCompiledTemplate("surfboard", norm)
	if !ok {
		ct, _ = getCompiledTemplate("surfboard", DefaultTemplate)
	}
	return renderSurfboardCompiled(ct, nb, managedLine), rep
}

func ExportSurfboardResolved(nodes []model.Proxy, managedLine string, rt ResolvedTemplate) (string, report.Report) {
	out, rep, _ := ExportSurfboardResolvedWithNames(nodes, managedLine, rt)
	return out, rep
}

func ExportSurfboardResolvedWithNames(nodes []model.Proxy, managedLine string, rt ResolvedTemplate) (string, report.Report, []string) {
	nb, rep := buildSurfboardNodes(nodes, false)
	if !rt.Valid() || rt.target != "surfboard" {
		norm, ok := NormalizeTemplateFor("surfboard", rt.name)
		if !ok {
			norm = DefaultTemplateName()
		}
		ct, ok := getCompiledTemplate("surfboard", norm)
		if !ok {
			ct, _ = getCompiledTemplate("surfboard", DefaultTemplate)
		}
		return renderSurfboardCompiled(ct, nb, managedLine), rep, nb.exportedNames
	}
	return renderSurfboardCompiled(rt.entry.compiled, nb, managedLine), rep, nb.exportedNames
}

func renderSurfboardCompiled(ct compiledTmpl, nb surgeNodesBuild, managedLine string) string {
	opts := confRenderOpts{
		csv: writeConfGroupCSV,
		regionLn: func(name string, members []string) string {
			return name + " = url-test, " + writeConfGroupCSV(members) + ", url=http://www.gstatic.com/generate_204, interval=600, tolerance=100"
		},
		auxBlocks: writeSurgeAuxSections,
	}
	return renderConfCompiled(ct, nb, managedLine, opts)
}

func buildSurfboardNodes(nodes []model.Proxy, listOnly bool) (surgeNodesBuild, report.Report) {
	rep := report.New()
	out := surgeNodesBuild{}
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
		res, reason := buildSurfboardNode(n)
		if reason == "" && listOnly && res.wgLines != nil {
			reason = "surfboard_list_wireguard_unsupported"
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

	omitUnderlying := make([]bool, len(cands))
	resolvedUp := make([]string, len(cands))
	for i, c := range cands {
		resolvedUp[i] = c.node.UnderlyingProxy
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
		omitUnderlying = make([]bool, len(kept))
		resolvedUp = make([]string, 0, len(kept))
		for _, e := range kept {
			next = append(next, cands[e.idx])
			resolvedUp = append(resolvedUp, e.up)
		}
		cands = next
		for i, c := range cands {
			if c.res.wgSlot >= 0 && resolvedUp[i] != "" {
				omitUnderlying[i] = true
			}
		}
	}

	wgDedup := newNameDeduper(len(cands))
	out.proxyLines = make([]string, 0, len(cands))
	out.exportedNames = make([]string, 0, len(cands))
	for i, c := range cands {
		args := append([]string(nil), c.res.args...)
		if c.res.wgSlot >= 0 {
			sec := wgDedup.dedup(sanitizeToken(c.orig, "wireguard"))
			out.wgBlocks = append(out.wgBlocks, surgeWireGuardBlock{sec, c.res.wgLines})
			args[c.res.wgSlot] = "section-name=" + surgeValue(sec)
		} else if resolvedUp[i] != "" {
			args = append(args, surgeParam("underlying-proxy", resolvedUp[i]))
		}
		var lb strings.Builder
		lb.WriteString(surgePolicyName(c.nm))
		lb.WriteString(" = ")
		lb.WriteString(strings.Join(args, ", "))
		out.proxyLines = append(out.proxyLines, lb.String())
		out.exportedNames = append(out.exportedNames, c.nm)
		if c.res.wgSlot < 0 && resolvedUp[i] != "" {
			if out.underlyingByName == nil {
				out.underlyingByName = make(map[string]string, len(cands))
			}
			out.underlyingByName[c.nm] = resolvedUp[i]
		}
		rep.AddExported()
		for _, d := range c.res.deg {
			rep.AddDegrade(d)
		}
		if omitUnderlying[i] {
			rep.AddDegrade("underlying_proxy_omitted")
		}
	}
	return out, rep
}

var surfboardUnsupportedTypes = map[model.ProxyType]string{
	model.ProxySSR: "ssr_not_supported", model.ProxyHysteria: "hysteria_not_supported",
	model.ProxySSH: "ssh_not_supported", model.ProxyTrustTunnel: "trusttunnel_not_supported",
	model.ProxyMASQUE: "masque_not_supported", model.ProxyTailscale: "tailscale_not_supported",
}

func surfboardTLSPinActive(n model.Proxy) bool {
	if n.TLS.Reality != nil {
		return false
	}
	switch n.Type {
	case model.ProxyTrojan, model.ProxyHysteria2, model.ProxyTUIC, model.ProxyAnyTLS:
		return true
	case model.ProxyVMess, model.ProxyVLESS, model.ProxyHTTP, model.ProxySOCKS5:
		return n.TLS.Enabled
	default:
		return false
	}
}

func appendSBTLS(s *sArgs, n model.Proxy, allowSNI, allowALPN bool) bool {
	t := n.TLS
	if t.DisableSNI && allowSNI {
		s.raw("sni=off")
	} else if allowSNI && t.SNI != "" {
		s.param("sni", t.SNI)
	}
	if t.SkipCertVerify != nil && t.Reality == nil {
		s.flag("skip-cert-verify", t.SkipCertVerify)
	}
	pinEmitted := false
	if strings.TrimSpace(t.Fingerprint) != "" && surfboardTLSPinActive(n) {
		s.param("server-cert-fingerprint-sha256", normalizeCertSHA256(t.Fingerprint))
		pinEmitted = true
	}
	if allowALPN && len(t.ALPN) > 0 {
		isDef := len(t.ALPN) == 1 && t.ALPN[0] == "h3" && (n.Type == model.ProxyHysteria2 || n.Type == model.ProxyTUIC)
		if !isDef {
			s.param("alpn", strings.Join(t.ALPN, ","))
		}
	}
	return pinEmitted
}

func buildSurfboardNode(n model.Proxy) (surgeNodeResult, string) {
	res := surgeNodeResult{wgSlot: -1, ksSlot: -1}
	if strings.TrimSpace(n.TLS.Fingerprint) != "" && !surfboardTLSPinActive(n) {
		return res, "cert_pinning_not_supported"
	}
	if n.Type == model.ProxyWireGuard {
		if hasSurgeControlFields(n) {
			return res, "invalid_control_char"
		}
		return buildSurfboardWG(n)
	}
	if r := checkServerPort(n, false); r != "" {
		return res, r
	}
	if hasSurgeDelimiter(n.Server) {
		return res, "invalid_server"
	}
	if hasSurgeControlFields(n) {
		return res, "invalid_control_char"
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return res, "unsupported_outer_obfs"
	}
	if n.TLS.ShadowTLS != nil {
		return res, "shadow_tls_not_supported"
	}
	if r, ok := surfboardUnsupportedTypes[n.Type]; ok {
		return res, r
	}

	server, portStr := strings.TrimSpace(n.Server), strconv.Itoa(n.Port)
	net := n.Transport.NormalizedNetwork()
	reality := n.TLS.Reality != nil
	finish := func(allowSNI, allowALPN bool) (surgeNodeResult, string) {
		pinEmitted := appendSBTLS(&res.sArgs, n, allowSNI, allowALPN)
		if strings.TrimSpace(n.TLS.Fingerprint) != "" && !pinEmitted {
			return res, "cert_pinning_not_supported"
		}
		if n.SMux {
			res.d("smux_omitted")
		}
		return res, ""
	}

	switch n.Type {
	case model.ProxySS:
		cfg := orDefault(n.SS)
		cipher, plugin := strings.ToLower(strings.TrimSpace(cfg.Cipher)), strings.ToLower(strings.TrimSpace(cfg.Plugin))
		if !ssCipherWhitelist[cipher] {
			return res, "ss_cipher"
		}
		if cipher != "none" && cfg.Password == "" {
			return res, "missing_password"
		}
		if plugin == "shadow-tls" {
			return res, "shadow_tls_not_supported"
		}
		if plugin != "" && !isSSOBFSPlugin(plugin) {
			return res, "ss_plugin"
		}
		res.args = make([]string, 0, 14)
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
		if cfg.UDPOverTCP {
			res.d("ss_udp_over_tcp_omitted")
		}
		if n.UDP != nil && *n.UDP {
			res.raw("udp-relay=true")
		}
		return finish(n.TLS.Enabled, false)

	case model.ProxyVMess:
		cfg := orDefault(n.VMess)
		if strings.TrimSpace(cfg.UUID) == "" {
			return res, "missing_uuid"
		}
		if reality {
			return res, "surfboard_vmess_reality_unsupported"
		}
		if net != "tcp" && net != "ws" {
			return res, "vmess_transport_unsupported"
		}
		if n.TLS.ShadowTLS != nil {
			return res, "shadow_tls_not_supported"
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		switch cipher {
		case "", "auto", "aes-128-gcm":
			cipher = "aes-128-gcm"
		case "chacha20-ietf-poly1305":
		default:
			return res, "vmess_cipher_unsupported"
		}
		if net == "ws" && hasPipeHeader(n.Transport.Headers) {
			return res, "invalid_ws_header"
		}
		res.args = make([]string, 0, 14)
		res.raw("vmess", server, portStr).param("username", cfg.UUID).param("encrypt-method", cipher)
		res.raw("vmess-aead=" + strconv.FormatBool(cfg.AlterID <= 0))
		if n.TLS.Enabled {
			res.raw("tls=true")
		}
		res.appendWS(n.Transport, net)
		if n.UDP != nil && *n.UDP {
			res.raw("udp-relay=true")
		}
		return finish(n.TLS.Enabled, true)

	case model.ProxyVLESS:
		cfg := orDefault(n.VLESS)
		if strings.TrimSpace(cfg.UUID) == "" {
			return res, "missing_uuid"
		}
		flow := strings.TrimSpace(cfg.Flow)
		if flow != "" && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
			return res, "vless_flow_unsupported"
		}
		if reality && strings.TrimSpace(n.TLS.Reality.PublicKey) == "" {
			return res, "reality_missing_public_key"
		}
		switch net {
		case "tcp", "ws", "httpupgrade", "grpc", "xhttp":
		default:
			return res, "vless_transport_unsupported"
		}
		enc := strings.TrimSpace(cfg.Encryption)
		hasEnc := enc != "" && !strings.EqualFold(enc, "none")
		if net == "grpc" && !n.TLS.Enabled && !reality {
			return res, "vless_grpc_requires_tls"
		}
		if flow != "" {
			if net == "grpc" || (net == "ws" && !hasEnc) {
				return res, "vless_vision_unsupported"
			}
		}
		if (net == "ws" || net == "httpupgrade") && hasPipeHeader(n.Transport.Headers) {
			return res, "invalid_ws_header"
		}
		res.args = make([]string, 0, 18)
		res.raw("vless", server, portStr).param("username", cfg.UUID).optParam("flow", flow)
		if hasEnc {
			res.param("encryption", enc)
		}
		if n.TLS.Enabled && !reality {
			res.raw("tls=true")
		}
		if reality {
			r := n.TLS.Reality
			res.param("reality-public-key", r.PublicKey).optParam("reality-short-id", r.ShortID)
		}
		t := n.Transport
		switch net {
		case "ws", "httpupgrade":
			res.appendWS(t, net)
		case "grpc":
			res.raw("grpc=true").opt("grpc-service-name", firstNonEmpty(t.ServiceName, t.Path), "grpc-mode", t.GRPCMode, "grpc-authority", firstNonEmpty(t.GRPCAuthority, t.Host))
		case "xhttp":
			res.raw("xhttp=true").opt("xhttp-path", t.Path, "xhttp-host", firstNonEmpty(t.XHTTPHost, t.Host), "xhttp-mode", t.XHTTPMode)
		}
		if n.UDP != nil {
			res.flag("udp-relay", n.UDP)
		}
		if n.TLS.ServerCertVerifyName != "" {
			res.param("server-cert-verify-name", n.TLS.ServerCertVerifyName)
		}
		return finish(n.TLS.Enabled || reality, true)

	case model.ProxyTrojan:
		cfg := orDefault(n.Trojan)
		if strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}
		if cfg.SSOptsEnabled {
			return res, "trojan_ss_opts_unsupported"
		}
		if net != "tcp" && net != "ws" {
			return res, "trojan_transport_unsupported"
		}
		if net == "ws" && hasPipeHeader(n.Transport.Headers) {
			return res, "invalid_ws_header"
		}
		res.args = make([]string, 0, 14)
		res.raw("trojan", server, portStr).param("password", cfg.Password)
		res.appendWS(n.Transport, net)
		return finish(true, false)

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
			if n.HTTP != nil && (n.HTTP.Username != "" || n.HTTP.Password != "") {
				res.raw(surgeValue(n.HTTP.Username), surgeValue(n.HTTP.Password))
			}
			if n.UDP != nil && *n.UDP {
				res.d("http_udp_unsupported")
			}
			if n.TLS.Enabled {
				return finish(true, false)
			}
			return res, ""
		}
		if n.SOCKS5 != nil && (n.SOCKS5.Username != "" || n.SOCKS5.Password != "") {
			res.raw(surgeValue(n.SOCKS5.Username), surgeValue(n.SOCKS5.Password))
		}
		if n.UDP != nil && *n.UDP {
			res.raw("udp-relay=true")
		}
		return finish(n.TLS.Enabled, false)

	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		if strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}
		if cfg.RealmOpts {
			return res, "hy2_realm_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.Obfs))
		if obfs != "" && obfs != "salamander" && obfs != "gecko" {
			return res, "hy2_obfs_unsupported"
		}
		if obfs != "" && cfg.ObfsPassword == "" {
			return res, "hy2_obfs_missing_password"
		}
		res.args = make([]string, 0, 14)
		res.raw("hysteria2", server, portStr).param("password", cfg.Password)
		if obfs == "salamander" {
			res.param("salamander-password", cfg.ObfsPassword)
		} else if obfs == "gecko" {
			res.param("gecko-password", cfg.ObfsPassword)
		}
		if hop := surgePortHopping(cfg.Ports); hop != "" {
			res.raw("port-hopping=" + escapeQuoted(hop))
		}
		res.appendHopInterval(cfg.HopInterval, "hy2_hop_interval_range_omitted")
		res.optParam("download-bandwidth", extractBandwidthNumber(cfg.Down))
		if n.UDP != nil {
			res.flag("udp-relay", n.UDP)
		}
		if cfg.Up != "" {
			res.d("hy2_up_omitted")
		}
		return finish(true, false)

	case model.ProxyAnyTLS:
		if reality {
			return res, "surfboard_anytls_reality_unsupported"
		}
		cfg := orDefault(n.AnyTLS)
		if cfg.Password == "" {
			return res, "missing_password"
		}
		res.args = make([]string, 0, 12)
		res.raw("anytls", server, portStr).param("password", cfg.Password).flag("reuse", cfg.Reuse)
		if n.UDP != nil {
			res.flag("udp-relay", n.UDP)
		}
		if cfg.IdleSessionTimeout != 0 || cfg.IdleSessionCheckInterval != 0 || cfg.MinIdleSession != 0 {
			res.d("anytls_idle_params_omitted")
		}
		return finish(true, false)

	case model.ProxyTUIC:
		cfg := orDefault(n.TUIC)
		ver := cfg.Version
		if ver == 0 {
			if ver = 5; cfg.Token != "" && cfg.UUID == "" {
				ver = 4
			}
		}
		if ver == 4 {
			return res, "surfboard_tuic_v4_unsupported"
		}
		if ver != 5 {
			return res, "tuic_version_unsupported"
		}
		if cfg.UUID == "" || cfg.Password == "" {
			return res, "missing_tuic_credentials"
		}
		res.args = make([]string, 0, 14)
		res.raw("tuic-v5", server, portStr).param("uuid", cfg.UUID).param("password", cfg.Password)
		if hop := surgePortHopping(cfg.Ports); hop != "" {
			res.raw("port-hopping=" + escapeQuoted(hop))
		}
		res.appendHopInterval(cfg.HopInterval, "tuic_hop_interval_range_omitted")
		if n.UDP != nil {
			res.flag("udp-relay", n.UDP)
		}
		res.dOpt(
			condReason{cfg.CongestionController != "", "tuic_congestion_controller_omitted"},
			condReason{cfg.UDPRelayMode != "", "tuic_udp_relay_mode_omitted"},
			condReason{cfg.ReduceRTT != nil, "tuic_reduce_rtt_omitted"},
		)
		return finish(true, true)

	case model.ProxySnell:
		cfg := orDefault(n.Snell)
		if strings.TrimSpace(cfg.PSK) == "" {
			return res, "missing_psk"
		}
		ver := max(cfg.Version, 1)
		obfs, mode := strings.ToLower(strings.TrimSpace(cfg.ObfsMode)), strings.TrimSpace(cfg.Mode)
		if ver > 6 {
			return res, "snell_version_unsupported"
		}
		if ok, reason := (surgePolicy{snellV6: true, snellMax: 6}).snellAllowed(ver, obfs, mode); !ok {
			return res, reason
		}
		res.args = make([]string, 0, 12)
		res.raw("snell", server, portStr).param("psk", cfg.PSK).raw("version="+strconv.Itoa(ver)).optParam("obfs", obfs)
		if obfs != "" {
			res.optParam("obfs-host", cfg.ObfsHost)
		}
		if ver >= 6 && mode != "" {
			res.param("mode", mode)
		}
		if ver >= 3 && n.UDP != nil {
			res.flag("udp-relay", n.UDP)
		}
		return res, ""
	}
	return res, "unsupported_protocol"
}

func buildSurfboardWG(n model.Proxy) (surgeNodeResult, string) {
	res := surgeNodeResult{wgSlot: -1, ksSlot: -1}
	cfg := orDefault(n.WireGuard)
	if cfg.AmneziaWG {
		return res, "amneziawg_not_supported"
	}
	if cfg.PrivateKey == "" {
		return res, "missing_private_key"
	}
	selfIP, selfIPv6 := stripCIDR(cfg.SelfIP), stripCIDR(cfg.SelfIPv6)
	if selfIP == "" && selfIPv6 == "" {
		return res, "wireguard_missing_self_ip"
	}
	if anyControlChar(selfIP, selfIPv6, cfg.PrivateKey) || anyControlChar(cfg.DNS...) {
		return res, "invalid_control_char"
	}
	privKey := model.NormalizeWireGuardKey(cfg.PrivateKey)
	if hasSurgeWGKeyDelimiter(privKey) || hasSurgeDelimiter(selfIP) || hasSurgeDelimiter(selfIPv6) {
		return res, "invalid_wireguard_field"
	}
	for _, d := range cfg.DNS {
		if hasSurgeDelimiter(d) {
			return res, "invalid_wireguard_field"
		}
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	} else if mtu < 576 || mtu > 1420 {
		mtu = 1280
		res.d("wireguard_mtu_defaulted")
	}
	wgLines := make([]string, 0, 7)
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
	} else if len(peers) > 1 {
		peers = peers[:1]
		res.d("surfboard_wg_multi_peer_trimmed")
	}
	peer := peers[0]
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
	if len(reserved) > 0 {
		res.d("surfboard_wg_reserved_omitted")
	}
	ka := max(peer.KeepAlive, cfg.KeepAlive)

	var pb strings.Builder
	pb.WriteString("peer = (public-key = ")
	pb.WriteString(pub)
	if psk != "" {
		pb.WriteString(", preshared-key = ")
		pb.WriteString(psk)
	}
	pb.WriteString(", allowed-ips = ")
	pb.WriteString(escapeQuoted(strings.Join(allowed, ", ")))
	pb.WriteString(", endpoint = ")
	pb.WriteString(joinHostPort(peer.Server, peer.Port))
	if ka > 0 {
		pb.WriteString(", keepalive = ")
		pb.WriteString(strconv.Itoa(ka))
	}
	pb.WriteByte(')')
	wgLines = append(wgLines, pb.String())
	res.wgLines = wgLines

	res.wgSlot = 1
	res.args = make([]string, 0, 4)
	res.raw("wireguard", "")
	return res, ""
}
