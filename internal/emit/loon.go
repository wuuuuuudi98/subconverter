package emit

import (
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func ExportLoonList(nodes []model.Proxy) (string, report.Report) {
	nb, rep := buildLoonNodes(nodes, true)
	var b strings.Builder
	b.Grow(len(nb.proxyLines) * 140)
	for _, l := range nb.proxyLines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), rep
}

func ExportLoon(nodes []model.Proxy, managedLine string) (string, report.Report) {
	return ExportLoonWithTemplate(nodes, managedLine, EffectiveDefaultTemplateFor("loon"))
}

func ExportLoonWithTemplate(nodes []model.Proxy, managedLine, templateName string) (string, report.Report) {
	nb, rep := buildLoonNodes(nodes, false)
	norm, ok := NormalizeTemplateFor("loon", templateName)
	if !ok {
		norm = DefaultTemplateName()
	}
	ct, ok := getCompiledTemplate("loon", norm)
	if !ok {
		ct, _ = getCompiledTemplate("loon", DefaultTemplate)
	}
	return renderLoonCompiled(ct, nb, managedLine), rep
}

func ExportLoonResolved(nodes []model.Proxy, managedLine string, rt ResolvedTemplate) (string, report.Report) {
	out, rep, _ := ExportLoonResolvedWithNames(nodes, managedLine, rt)
	return out, rep
}

func ExportLoonResolvedWithNames(nodes []model.Proxy, managedLine string, rt ResolvedTemplate) (string, report.Report, []string) {
	nb, rep := buildLoonNodes(nodes, false)
	if !rt.Valid() || rt.target != "loon" {
		norm, ok := NormalizeTemplateFor("loon", rt.name)
		if !ok {
			norm = DefaultTemplateName()
		}
		ct, ok := getCompiledTemplate("loon", norm)
		if !ok {
			ct, _ = getCompiledTemplate("loon", DefaultTemplate)
		}
		return renderLoonCompiled(ct, nb, managedLine), rep, nb.exportedNames
	}
	return renderLoonCompiled(rt.entry.compiled, nb, managedLine), rep, nb.exportedNames
}

func renderLoonCompiled(ct compiledTmpl, nb surgeNodesBuild, managedLine string) string {
	opts := confRenderOpts{
		csv: writeConfGroupCSV,
		regionLn: func(name string, members []string) string {
			return name + " = url-test, " + writeConfGroupCSV(members) + ", url=http://www.gstatic.com/generate_204, interval=600, tolerance=50"
		},
	}
	out := renderConfCompiled(ct, nb, managedLine, opts)
	if len(nb.chainLines) == 0 {
		return out
	}
	return insertLoonProxyChainSection(out, nb.chainLines)
}

func insertLoonProxyChainSection(rendered string, chainLines []string) string {
	lines := strings.Split(rendered, "\n")
	block := make([]string, 0, len(chainLines)+2)
	block = append(block, "[Proxy Chain]")
	block = append(block, chainLines...)
	block = append(block, "")
	for i, ln := range lines {
		if strings.EqualFold(strings.TrimSpace(ln), "[Rule]") {
			merged := make([]string, 0, len(lines)+len(block))
			merged = append(merged, lines[:i]...)
			merged = append(merged, block...)
			merged = append(merged, lines[i:]...)
			return strings.Join(merged, "\n")
		}
	}
	if len(lines) > 0 && lines[len(lines)-1] != "" {
		lines = append(lines, "")
	}
	lines = append(lines, block...)
	return strings.Join(lines, "\n")
}

func loonQuote(s string) string { return escapeQuoted(s) }

func loonBareKey(s string) string {
	if strings.ContainsAny(s, ",\"= \t") || s == "" || hasUnicodeLineBreak(s) {
		return escapeQuoted(s)
	}
	return s
}

func normalizeCommaList(s string) string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, ",")
}

func joinIntsComma(vals []int) string {
	var b strings.Builder
	for i, v := range vals {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(v))
	}
	return b.String()
}

func buildLoonNodes(nodes []model.Proxy, listOnly bool) (surgeNodesBuild, report.Report) {
	rep := report.New()
	out := surgeNodesBuild{}
	type candidate struct {
		idx      int
		orig, nm string
		node     model.Proxy
		s        sArgs
	}
	dedup := newNameDeduper(len(nodes))
	cands := make([]candidate, 0, len(nodes))
	needChain := false
	for i, n := range nodes {
		base := defaultNodeName(n, i)
		s, reason := buildLoonNode(n)
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		cands = append(cands, candidate{i, base, dedup.dedup(base), n, s})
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
	}

	nodeByName := make(map[string]model.Proxy, len(cands))
	upByName := make(map[string]string, len(cands))
	chainDedup := newNameDeduper(len(cands)*2 + 4)
	for i, c := range cands {
		nodeByName[c.nm] = c.node
		if resolvedUp[i] != "" {
			upByName[c.nm] = resolvedUp[i]
		}
		chainDedup.used[c.nm] = struct{}{}
	}

	resolveLoonPath := func(exitName string) ([]string, bool) {
		rev := []string{exitName}
		seen := map[string]bool{exitName: true}
		cur := exitName
		for {
			up := upByName[cur]
			if up == "" {
				break
			}
			if seen[up] {
				return nil, false
			}
			if _, exists := nodeByName[up]; !exists {
				return nil, false
			}
			seen[up] = true
			rev = append(rev, up)
			cur = up
		}
		if len(rev) < 2 {
			return nil, false
		}
		path := make([]string, len(rev))
		for i := range rev {
			hop := rev[len(rev)-1-i]
			if strings.ContainsAny(hop, ",\r\n") {
				return nil, false
			}
			if nodeByName[hop].Transport.NormalizedNetwork() == "grpc" {
				return nil, false
			}
			path[i] = hop
		}
		return path, true
	}

	var chainLines []string
	out.proxyLines = make([]string, 0, len(cands))
	out.exportedNames = make([]string, 0, len(cands))
	for i, c := range cands {
		up := resolvedUp[i]
		groupName := c.nm
		if !listOnly && up != "" {
			if path, ok := resolveLoonPath(c.nm); ok {
				chainBase := strings.NewReplacer(",", "", "\"", "", "=", "", "\r", "", "\n", "").Replace(c.nm)
				chainBase = strings.TrimLeft(strings.TrimSpace(chainBase), "#;")
				chainName := chainDedup.dedup(firstNonEmpty(strings.TrimSpace(chainBase), "Chain") + "-Chain")
				line := surgePolicyName(chainName) + " = " + strings.Join(path, ",")
				if c.node.UDP != nil && *c.node.UDP {
					line += ",udp=true"
				}
				chainLines = append(chainLines, line)
				groupName = chainName
			} else {
				omitUnderlying[i] = true
			}
		} else if listOnly && up != "" {
			omitUnderlying[i] = true
		}
		var lb strings.Builder
		lb.WriteString(surgePolicyName(c.nm))
		lb.WriteString(" = ")
		lb.WriteString(strings.Join(c.s.args, ","))
		out.proxyLines = append(out.proxyLines, lb.String())
		out.exportedNames = append(out.exportedNames, groupName)
		rep.AddExported()
		for _, d := range c.s.deg {
			rep.AddDegrade(d)
		}
		if omitUnderlying[i] {
			rep.AddDegrade("underlying_proxy_omitted")
		}
	}
	out.chainLines = chainLines
	return out, rep
}

var loonUnsupportedTypes = map[model.ProxyType]string{
	model.ProxyTUIC: "tuic_not_supported", model.ProxySSH: "ssh_not_supported",
	model.ProxyTrustTunnel: "trusttunnel_not_supported", model.ProxyHysteria: "hysteria_not_supported",
	model.ProxyMASQUE: "masque_not_supported", model.ProxyTailscale: "tailscale_not_supported",
}

func appendLoonCommon(s *sArgs, n model.Proxy, allowUDP bool) {
	if allowUDP && n.UDP != nil && *n.UDP {
		s.raw("udp=true")
	}
	if n.TFO != nil && *n.TFO {
		s.raw("fast-open=true")
	}
	if v := surgeIPVersions.get(n.IPVersion); v != "" {
		s.optParam("ip-mode", v)
	}
	s.dOpt(
		condReason{n.SMux, "smux_omitted"},
		condReason{n.MPTCP, "mptcp_omitted"},
		condReason{n.RoutingMark != 0, "routing_mark_omitted"},
		condReason{n.InterfaceName != "", "interface_omitted"},
		condReason{n.TLS.ECH != nil && n.TLS.ECH.Enable, "loon_ech_omitted"},
	)
}

func appendLoonReality(s *sArgs, n model.Proxy) string {
	r := n.TLS.Reality
	if r == nil {
		return ""
	}
	if strings.TrimSpace(r.PublicKey) == "" {
		return "reality_missing_public_key"
	}
	s.raw("public-key=" + loonQuote(r.PublicKey))
	if r.ShortID != "" {
		s.raw("short-id=" + loonBareKey(r.ShortID))
	}
	return ""
}

func normalizeCertSHA256(fp string) string {
	fp = strings.TrimSpace(fp)
	if len(fp) >= 7 && strings.EqualFold(fp[:7], "sha256:") {
		fp = fp[7:]
	}
	return strings.ToLower(strings.ReplaceAll(fp, ":", ""))
}

func loonTLSPinActive(n model.Proxy) bool {
	if n.TLS.Reality != nil {
		return false
	}
	switch n.Type {
	case model.ProxyTrojan, model.ProxyHysteria2, model.ProxyAnyTLS:
		return true
	case model.ProxySS, model.ProxyVMess, model.ProxyVLESS, model.ProxyHTTP, model.ProxySOCKS5:
		return n.TLS.Enabled
	default:
		return false
	}
}

func appendLoonTLSBasic(s *sArgs, n model.Proxy, allowALPN bool) {
	t := n.TLS
	if !t.DisableSNI && t.SNI != "" {
		s.param("sni", t.SNI)
	}
	if t.SkipCertVerify != nil && t.Reality == nil {
		s.flag("skip-cert-verify", t.SkipCertVerify)
	}
	if strings.TrimSpace(t.Fingerprint) != "" && t.Reality == nil {
		s.param("tls-cert-sha256", normalizeCertSHA256(t.Fingerprint))
	}
	if allowALPN && len(t.ALPN) > 0 {
		if !(len(t.ALPN) == 1 && t.ALPN[0] == "h3" && n.Type == model.ProxyHysteria2) {
			s.param("alpn", strings.Join(t.ALPN, ","))
		}
	}
}

func appendLoonL4Transport(s *sArgs, t model.TransportConfig, net string) {
	switch net {
	case "ws", "http":
		s.optParam("path", t.Path)
		s.optParam("host", t.Host)
		if len(t.Headers) > 0 {
			s.d("loon_headers_omitted")
		}
	case "grpc":
		s.optParam("grpc-service-name", firstNonEmpty(t.ServiceName, t.Path))
		mode := strings.ToLower(strings.TrimSpace(t.GRPCMode))
		if mode == "multi" {
			s.raw("grpc-mode=multi")
		}
		s.optParam("host", firstNonEmpty(t.GRPCAuthority, t.Host))
	case "xhttp":
		s.optParam("path", t.Path)
		s.optParam("host", firstNonEmpty(t.XHTTPHost, t.Host))
		s.optParam("xhttp-mode", strings.ToLower(strings.TrimSpace(t.XHTTPMode)))
	}
}

func buildLoonNode(n model.Proxy) (sArgs, string) {
	var s sArgs
	if n.Type != model.ProxyWireGuard {
		if r := checkServerPort(n, false); r != "" {
			return s, r
		}
		if hasSurgeDelimiter(n.Server) {
			return s, "invalid_server"
		}
	}
	if hasSurgeControlFields(n) {
		return s, "invalid_control_char"
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return s, "unsupported_outer_obfs"
	}
	if n.TLS.ShadowTLS != nil && n.Type != model.ProxySS {
		return s, "shadow_tls_not_supported"
	}
	if r, ok := loonUnsupportedTypes[n.Type]; ok {
		return s, r
	}
	if strings.TrimSpace(n.TLS.Fingerprint) != "" && !loonTLSPinActive(n) {
		return s, "cert_pinning_not_supported"
	}

	server, portStr := strings.TrimSpace(n.Server), strconv.Itoa(n.Port)
	net := n.Transport.NormalizedNetwork()
	reality := n.TLS.Reality != nil

	finish := func(allowUDP bool) (sArgs, string) {
		appendLoonCommon(&s, n, allowUDP)
		return s, ""
	}

	switch n.Type {
	case model.ProxySS:
		cfg := orDefault(n.SS)
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		if !ssCipherWhitelist[cipher] {
			return s, "ss_cipher"
		}
		if cipher != "none" && cfg.Password == "" {
			return s, "missing_password"
		}
		plugin := strings.ToLower(strings.TrimSpace(cfg.Plugin))
		obfsMode, obfsHost, obfsURI := "", "", ""
		if isSSOBFSPlugin(plugin) {
			obfsMode, obfsHost, obfsURI = extractSSOBFS(cfg.PluginOpts)
			if obfsMode != "http" && obfsMode != "tls" {
				return s, "ss_unsupported_obfs_mode"
			}
		} else if plugin != "" && plugin != "shadow-tls" {
			return s, "ss_plugin"
		}
		st := n.TLS.ShadowTLS
		if plugin == "shadow-tls" && st == nil {
			st = &model.ShadowTLSConfig{Password: cfg.PluginOpts["password"], SNI: cfg.PluginOpts["sni"]}
			st.Version, _ = strconv.Atoi(cfg.PluginOpts["version"])
		}
		s.raw("Shadowsocks", server, portStr, cipher, loonQuote(cfg.Password))
		if obfsMode != "" {
			if cfg.UDPOverTCP {
				s.d("ss_obfs_omitted_for_uot")
			} else {
				s.raw("obfs-name=" + obfsMode)
				s.optParam("obfs-host", obfsHost)
				s.optParam("obfs-uri", obfsURI)
			}
		}
		if cfg.UDPOverTCP {
			s.raw("udp-over-tcp=true")
		}
		if st != nil {
			if !s.appendShadowTLS(st, n.TLS.SNI) {
				return s, "shadow_tls_v3_missing_sni"
			}
		}
		if cfg.UDPPort > 0 {
			s.raw("udp-port=" + strconv.Itoa(cfg.UDPPort))
		}
		appendLoonTLSBasic(&s, n, true)
		return finish(true)

	case model.ProxySSR:
		cfg := orDefault(n.SSR)
		if anyControlChar(cfg.Cipher, cfg.Password, cfg.Protocol, cfg.ProtocolParam, cfg.Obfs, cfg.ObfsParam) {
			return s, "invalid_control_char"
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		if !ssCipherWhitelist[cipher] {
			return s, "ss_cipher"
		}
		if strings.TrimSpace(cfg.Password) == "" {
			return s, "missing_password"
		}
		s.raw("ShadowsocksR", server, portStr, cipher, loonQuote(cfg.Password))
		s.optParam("protocol", firstNonEmpty(strings.TrimSpace(cfg.Protocol), "origin"))
		s.optParam("protocol-param", cfg.ProtocolParam)
		s.optParam("obfs", firstNonEmpty(strings.ToLower(strings.TrimSpace(cfg.Obfs)), "plain"))
		s.optParam("obfs-param", cfg.ObfsParam)
		return finish(true)

	case model.ProxyVMess:
		cfg := orDefault(n.VMess)
		if strings.TrimSpace(cfg.UUID) == "" {
			return s, "missing_uuid"
		}
		if net == "httpupgrade" {
			return s, "loon_httpupgrade_unsupported"
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		switch cipher {
		case "", "auto":
			cipher = "auto"
		case "none", "aes-128-cfb", "aes-128-gcm", "chacha20-ietf-poly1305":
		case "chacha20-poly1305":
			cipher = "chacha20-ietf-poly1305"
		default:
			return s, "vmess_cipher_unsupported"
		}
		switch net {
		case "tcp", "ws", "http", "grpc", "xhttp":
		default:
			return s, "vmess_transport_unsupported"
		}
		if (net == "grpc" || net == "xhttp") && cfg.AlterID != 0 {
			return s, "loon_vmess_alter_id_unsupported"
		}
		s.raw("VMess", server, portStr, cipher, loonQuote(cfg.UUID)).optParam("transport", net)
		if cfg.AlterID != 0 {
			s.raw("alterId=" + strconv.Itoa(cfg.AlterID))
		}
		appendLoonL4Transport(&s, n.Transport, net)
		if reality || n.TLS.Enabled {
			s.raw("over-tls=true")
		} else if net == "grpc" {
			s.raw("over-tls=false")
		}
		if r := appendLoonReality(&s, n); r != "" {
			return s, r
		}
		appendLoonTLSBasic(&s, n, true)
		return finish(true)

	case model.ProxyVLESS:
		cfg := orDefault(n.VLESS)
		if strings.TrimSpace(cfg.UUID) == "" {
			return s, "missing_uuid"
		}
		if net == "httpupgrade" {
			return s, "loon_httpupgrade_unsupported"
		}
		switch net {
		case "tcp", "ws", "http", "grpc", "xhttp":
		default:
			return s, "vless_transport_unsupported"
		}
		s.raw("VLESS", server, portStr, loonQuote(cfg.UUID)).optParam("transport", net)
		appendLoonL4Transport(&s, n.Transport, net)
		if reality || n.TLS.Enabled {
			s.raw("over-tls=true")
		} else if net == "grpc" {
			s.raw("over-tls=false")
		}
		if r := appendLoonReality(&s, n); r != "" {
			return s, r
		}
		appendLoonTLSBasic(&s, n, true)
		enc := strings.TrimSpace(cfg.Encryption)
		hasEnc := enc != "" && !strings.EqualFold(enc, "none")
		if hasEnc {
			s.d("vless_encryption_omitted")
		}
		flow := strings.TrimSpace(cfg.Flow)
		if flow != "" {
			if flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
				return s, "vless_flow_unsupported"
			}
			if (net == "tcp" && (n.TLS.Enabled || reality)) || hasEnc {
				s.optParam("flow", flow)
			} else {
				s.d("vless_flow_omitted")
			}
		}
		return finish(true)

	case model.ProxyTrojan:
		cfg := orDefault(n.Trojan)
		if strings.TrimSpace(cfg.Password) == "" {
			return s, "missing_password"
		}
		if cfg.SSOptsEnabled {
			return s, "trojan_ss_opts_unsupported"
		}
		tnet := net
		if tnet == "http" {
			tnet = "ws"
		}
		if tnet == "httpupgrade" {
			return s, "loon_httpupgrade_unsupported"
		}
		switch tnet {
		case "tcp", "ws", "grpc", "xhttp":
		default:
			return s, "trojan_transport_unsupported"
		}
		s.raw("Trojan", server, portStr, loonQuote(cfg.Password))
		if tnet != "tcp" {
			s.raw("transport=" + tnet)
			appendLoonL4Transport(&s, n.Transport, tnet)
		}
		if r := appendLoonReality(&s, n); r != "" {
			return s, r
		}
		appendLoonTLSBasic(&s, n, true)
		return finish(true)

	case model.ProxyHTTP, model.ProxySOCKS5:
		kw := "http"
		if n.Type == model.ProxyHTTP && n.TLS.Enabled {
			kw = "https"
		} else if n.Type == model.ProxySOCKS5 {
			kw = "socks5"
		}
		s.raw(kw, server, portStr)
		u, p := "", ""
		if n.Type == model.ProxyHTTP && n.HTTP != nil {
			u, p = n.HTTP.Username, n.HTTP.Password
			if n.UDP != nil && *n.UDP {
				s.d("http_udp_unsupported")
			}
		} else if n.Type == model.ProxySOCKS5 && n.SOCKS5 != nil {
			u, p = n.SOCKS5.Username, n.SOCKS5.Password
		}
		if u != "" {
			s.raw(loonBareKey(u))
			if p != "" {
				s.raw(loonQuote(p))
			}
		} else {
			s.opt("username", u, "password", p)
		}
		if n.Type == model.ProxyHTTP && !n.TLS.Enabled {
			return finish(false)
		}
		if n.Type == model.ProxySOCKS5 && n.TLS.Enabled {
			s.raw("over-tls=true")
		}
		appendLoonTLSBasic(&s, n, false)
		return finish(true)

	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		if strings.TrimSpace(cfg.Password) == "" {
			return s, "missing_password"
		}
		if cfg.RealmOpts {
			return s, "hy2_realm_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.Obfs))
		if obfs != "" && obfs != "salamander" && obfs != "gecko" {
			return s, "hy2_obfs_unsupported"
		}
		if obfs != "" && cfg.ObfsPassword == "" {
			return s, "hy2_obfs_missing_password"
		}
		s.raw("Hysteria2", server, portStr, loonQuote(cfg.Password))
		if obfs == "salamander" {
			s.param("salamander-password", cfg.ObfsPassword)
		} else if obfs == "gecko" {
			s.param("gecko-password", cfg.ObfsPassword)
		}
		if ports := normalizeCommaList(cfg.Ports); ports != "" {
			s.raw("server-ports=" + loonQuote(ports))
		}
		if iv := strings.TrimSpace(cfg.HopInterval); iv != "" {
			if nHop, err := strconv.Atoi(iv); err == nil && nHop > 0 {
				s.raw("hop-interval=" + strconv.Itoa(nHop))
			} else {
				s.d("hy2_hop_interval_range_omitted")
			}
		}
		s.optParam("download-bandwidth", extractBandwidthNumber(cfg.Down))
		if cfg.Up != "" {
			s.d("hy2_up_omitted")
		}
		appendLoonTLSBasic(&s, n, true)
		return finish(true)

	case model.ProxyAnyTLS:
		cfg := orDefault(n.AnyTLS)
		if cfg.Password == "" {
			return s, "missing_password"
		}
		s.raw("AnyTLS", server, portStr, loonQuote(cfg.Password))
		if cfg.IdleSessionTimeout > 0 {
			s.raw("idle-session-timeout=" + strconv.Itoa(cfg.IdleSessionTimeout))
		}
		if cfg.IdleSessionCheckInterval != 0 || cfg.MinIdleSession != 0 {
			s.d("anytls_idle_params_omitted")
		}
		if r := appendLoonReality(&s, n); r != "" {
			return s, r
		}
		appendLoonTLSBasic(&s, n, true)
		return finish(true)

	case model.ProxySnell:
		cfg := orDefault(n.Snell)
		if strings.TrimSpace(cfg.PSK) == "" {
			return s, "missing_psk"
		}
		ver := cfg.Version
		if ver == 0 {
			ver = 4
		}
		if ver != 4 && ver != 5 {
			return s, "loon_snell_version_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.ObfsMode))
		if obfs != "" && obfs != "none" && obfs != "http" {
			return s, "snell_obfs_unsupported"
		}
		s.raw("Snell", server, portStr, loonQuote(cfg.PSK), "version="+strconv.Itoa(ver))
		if obfs == "http" {
			s.raw("obfs=http")
			s.optParam("obfs-host", cfg.ObfsHost)
		}
		return finish(true)

	case model.ProxyWireGuard:
		return buildLoonWireGuard(n)
	}
	return s, "unsupported_protocol"
}

func buildLoonWireGuard(n model.Proxy) (sArgs, string) {
	var s sArgs
	cfg := orDefault(n.WireGuard)
	if cfg.AmneziaWG {
		return s, "amneziawg_not_supported"
	}
	if strings.TrimSpace(cfg.PrivateKey) == "" {
		return s, "missing_private_key"
	}
	selfIP, selfIPv6 := stripCIDR(cfg.SelfIP), stripCIDR(cfg.SelfIPv6)
	if selfIP == "" && selfIPv6 == "" {
		return s, "wireguard_missing_self_ip"
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	} else if mtu < 576 || mtu > 1500 {
		mtu = 1280
		s.d("wireguard_mtu_defaulted")
	}
	s.raw("WireGuard")
	if selfIP != "" {
		s.param("interface-ip", selfIP)
	}
	if selfIPv6 != "" {
		s.param("interface-ipv6", selfIPv6)
	}
	s.raw("private-key=" + loonQuote(model.NormalizeWireGuardKey(cfg.PrivateKey)))
	s.raw("mtu=" + strconv.Itoa(mtu))

	var dns4, dns6 []string
	for _, d := range cfg.DNS {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if hasLineControlChar(d) {
			return s, "invalid_control_char"
		}
		if strings.Contains(d, ":") {
			dns6 = append(dns6, d)
		} else {
			dns4 = append(dns4, d)
		}
	}
	if len(dns4) > 0 {
		s.param("dns", strings.Join(dns4, ","))
	}
	if len(dns6) > 0 {
		s.param("dnsv6", strings.Join(dns6, ","))
	}

	peers := cfg.Peers
	if len(peers) == 0 {
		peers = []model.WireGuardPeer{{Server: n.Server, Port: n.Port, PublicKey: cfg.PublicKey, PreSharedKey: cfg.PreSharedKey, AllowedIPs: cfg.AllowedIPs, Reserved: cfg.Reserved, KeepAlive: cfg.KeepAlive}}
	}
	parts := make([]string, 0, len(peers))
	ka := cfg.KeepAlive
	for _, peer := range peers {
		if strings.TrimSpace(peer.Server) == "" || peer.Port < 1 || peer.Port > 65535 {
			return s, "invalid_port"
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
			return s, "missing_public_key"
		}
		if anyControlChar(peer.Server, pub, psk) || anyControlChar(allowed...) {
			return s, "invalid_control_char"
		}
		if strings.ContainsAny(peer.Server, ", \t\"") {
			return s, "invalid_server"
		}
		reserved := peer.Reserved
		if len(reserved) == 0 {
			reserved = cfg.Reserved
		}
		ka = max(ka, peer.KeepAlive)

		var pb strings.Builder
		pb.WriteString("{public-key=")
		pb.WriteString(loonQuote(pub))
		if psk != "" {
			pb.WriteString(",preshared-key=")
			pb.WriteString(loonQuote(psk))
		}
		pb.WriteString(",allowed-ips=")
		pb.WriteString(loonQuote(strings.Join(allowed, ",")))
		pb.WriteString(",endpoint=")
		pb.WriteString(joinHostPort(peer.Server, peer.Port))
		if len(reserved) > 0 {
			pb.WriteString(",reserved=[")
			pb.WriteString(joinIntsComma(reserved))
			pb.WriteByte(']')
		}
		pb.WriteByte('}')
		parts = append(parts, pb.String())
	}
	if ka <= 0 {
		ka = 45
	}
	s.raw("peers=[" + strings.Join(parts, ",") + "]")
	s.raw("keepalive=" + strconv.Itoa(ka))
	appendLoonCommon(&s, n, true)
	return s, ""
}
