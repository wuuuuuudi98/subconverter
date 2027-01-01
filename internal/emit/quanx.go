package emit

import (
	"encoding/hex"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func ExportQuanXList(nodes []model.Proxy) (string, report.Report) {
	nb, rep := buildQuanXNodes(nodes)
	var b strings.Builder
	b.Grow(len(nb.proxyLines) * 140)
	for _, l := range nb.proxyLines {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), rep
}

func ExportQuanX(nodes []model.Proxy, managedLine string) (string, report.Report) {
	return ExportQuanXWithTemplate(nodes, managedLine, EffectiveDefaultTemplateFor("quanx"))
}

func ExportQuanXWithTemplate(nodes []model.Proxy, managedLine, templateName string) (string, report.Report) {
	nb, rep := buildQuanXNodes(nodes)
	norm, ok := NormalizeTemplateFor("quanx", templateName)
	if !ok {
		norm = DefaultTemplateName()
	}
	ct, ok := getCompiledTemplate("quanx", norm)
	if !ok {
		ct, _ = getCompiledTemplate("quanx", DefaultTemplate)
	}
	return renderQuanXCompiled(ct, nb, managedLine), rep
}

func ExportQuanXResolved(nodes []model.Proxy, managedLine string, rt ResolvedTemplate) (string, report.Report) {
	out, rep, _ := ExportQuanXResolvedWithNames(nodes, managedLine, rt)
	return out, rep
}

func ExportQuanXResolvedWithNames(nodes []model.Proxy, managedLine string, rt ResolvedTemplate) (string, report.Report, []string) {
	nb, rep := buildQuanXNodes(nodes)
	if !rt.Valid() || rt.target != "quanx" {
		norm, ok := NormalizeTemplateFor("quanx", rt.name)
		if !ok {
			norm = DefaultTemplateName()
		}
		ct, ok := getCompiledTemplate("quanx", norm)
		if !ok {
			ct, _ = getCompiledTemplate("quanx", DefaultTemplate)
		}
		return renderQuanXCompiled(ct, nb, managedLine), rep, nb.exportedNames
	}
	return renderQuanXCompiled(rt.entry.compiled, nb, managedLine), rep, nb.exportedNames
}

func renderQuanXCompiled(ct compiledTmpl, nb surgeNodesBuild, managedLine string) string {
	opts := confRenderOpts{
		csv:           func(items []string) string { return strings.Join(items, ", ") },
		emptyFallback: "direct",
		regionLn: func(name string, members []string) string {
			return "url-latency-benchmark = " + name + ", " + strings.Join(members, ", ") + ", check-interval=600, alive-checking=true, tolerance=50"
		},
	}
	return renderConfCompiled(ct, nb, managedLine, opts)
}

func cleanQXTag(s string, idx int) string {
	s = strings.TrimSpace(strings.ReplaceAll(cleanInline(s), ",", " "))
	if s == "" {
		return "Node-" + strconv.Itoa(idx+1)
	}
	return s
}

func qxTLSVerification(t model.TLSConfig) string {
	if t.SkipCertVerify != nil && *t.SkipCertVerify {
		return "tls-verification=false"
	}
	return "tls-verification=true"
}

func qxALPN(alpn []string) string {
	if len(alpn) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(alpn) * 12)
	for _, p := range alpn {
		if len(p) == 0 || len(p) > 255 {
			continue
		}
		var lb [1]byte
		lb[0] = byte(len(p))
		b.WriteString(hex.EncodeToString(lb[:]))
		b.WriteString(hex.EncodeToString([]byte(p)))
	}
	return b.String()
}

func qxPortHopping(ports string) (string, bool) {
	parts := strings.Split(ports, ",")
	var items []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			items = append(items, p)
		}
	}
	if len(items) == 0 {
		return "", false
	}
	return items[0], len(items) > 1
}

type qxLine struct {
	args           []string
	deg            []string
	badDelimiter   bool
	certPinEmitted bool
}

func (l *qxLine) add(vals ...string) *qxLine { l.args = append(l.args, vals...); return l }

func (l *qxLine) kv(k, v string) *qxLine {
	if v != "" {
		if strings.ContainsAny(v, ",\r\n") || hasUnicodeLineBreak(v) {
			l.badDelimiter = true
			return l
		}
		l.args = append(l.args, k+"="+v)
	}
	return l
}

func (l *qxLine) opt(kvs ...string) *qxLine {
	for i := 0; i+1 < len(kvs); i += 2 {
		l.kv(kvs[i], kvs[i+1])
	}
	return l
}

func (l *qxLine) d(reasons ...string) *qxLine {
	l.deg = append(l.deg, reasons...)
	return l
}

func (l *qxLine) common(n model.Proxy, allowUDP, reality bool) {
	if allowUDP && n.UDP != nil && *n.UDP {
		l.add("udp-relay=true")
	}
	if n.TFO != nil && *n.TFO && !reality {
		l.add("fast-open=true")
	}
}

func qxTLSReality(l *qxLine, r *model.RealityConfig) string {
	if r == nil {
		return ""
	}
	pk := strings.TrimSpace(r.PublicKey)
	if pk == "" {
		return "reality_missing_public_key"
	}
	l.kv("reality-base64-pubkey", pk)
	if sid := strings.TrimSpace(r.ShortID); sid != "" {
		l.kv("reality-hex-shortid", sid)
	}
	return ""
}

func qxAppendTLSCert(l *qxLine, t model.TLSConfig) {
	l.add(qxTLSVerification(t))
	if strings.TrimSpace(t.Fingerprint) != "" && t.Reality == nil {
		l.kv("tls-cert-sha256", normalizeCertSHA256(t.Fingerprint))
		l.certPinEmitted = true
	}
	if a := qxALPN(t.ALPN); a != "" {
		l.add("tls-alpn=" + a)
	}
}

func qxTLSBasic(l *qxLine, n model.Proxy, withHost bool) {
	t := n.TLS
	if withHost && !t.DisableSNI && t.SNI != "" {
		l.kv("tls-host", t.SNI)
	}
	qxAppendTLSCert(l, t)
}

func buildQuanXNodes(nodes []model.Proxy) (surgeNodesBuild, report.Report) {
	rep := report.New()
	out := surgeNodesBuild{}
	type candidate struct {
		idx      int
		orig, nm string
		node     model.Proxy
		l        *qxLine
	}
	dedup := newNameDeduper(len(nodes))
	cands := make([]candidate, 0, len(nodes))
	needChain := false
	for i, n := range nodes {
		l, reason := buildQuanXLine(n)
		if reason == "" && l.badDelimiter {
			reason = "invalid_quanx_delimiter"
		}
		if reason == "" && strings.TrimSpace(n.TLS.Fingerprint) != "" && !l.certPinEmitted {
			reason = "cert_pinning_not_supported"
		}
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		orig := defaultNodeName(n, i)
		nm := dedup.dedup(cleanQXTag(orig, i))
		cands = append(cands, candidate{i, orig, nm, n, l})
		if hasChainFlag(n) {
			needChain = true
		}
	}

	omitUnderlying := make([]bool, len(cands))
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
		for j, e := range kept {
			next = append(next, cands[e.idx])
			if e.up != "" {
				omitUnderlying[j] = true
			}
		}
		cands = next
	}

	out.proxyLines = make([]string, 0, len(cands))
	out.exportedNames = make([]string, 0, len(cands))
	for i, c := range cands {
		args := append(c.l.args, "tag="+c.nm)
		out.proxyLines = append(out.proxyLines, strings.Join(args, ", "))
		out.exportedNames = append(out.exportedNames, c.nm)
		rep.AddExported()
		for _, d := range c.l.deg {
			rep.AddDegrade(d)
		}
		if omitUnderlying[i] {
			rep.AddDegrade("underlying_proxy_omitted")
		}
	}
	return out, rep
}

var quanxUnsupportedTypes = map[model.ProxyType]string{
	model.ProxyTUIC: "tuic_not_supported", model.ProxyWireGuard: "wireguard_not_supported",
	model.ProxySnell: "snell_not_supported", model.ProxySSH: "ssh_not_supported",
	model.ProxyTrustTunnel: "trusttunnel_not_supported", model.ProxyHysteria: "hysteria_not_supported",
	model.ProxyMASQUE: "masque_not_supported", model.ProxyTailscale: "tailscale_not_supported",
}

func buildQuanXLine(n model.Proxy) (*qxLine, string) {
	l := &qxLine{args: make([]string, 0, 14)}
	if r := checkServerPort(n, false); r != "" {
		return nil, r
	}
	if hasSurgeDelimiter(n.Server) {
		return nil, "invalid_server"
	}
	if hasSurgeControlFields(n) {
		return nil, "invalid_control_char"
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return nil, "unsupported_outer_obfs"
	}
	if n.TLS.ShadowTLS != nil {
		return nil, "shadow_tls_not_supported"
	}
	if r, ok := quanxUnsupportedTypes[n.Type]; ok {
		return nil, r
	}

	hp := joinHostPort(n.Server, n.Port)
	net := n.Transport.NormalizedNetwork()
	reality := n.TLS.Reality != nil

	switch n.Type {
	case model.ProxySS:
		cfg := orDefault(n.SS)
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		if !ssCipherWhitelist[cipher] {
			return nil, "ss_cipher"
		}
		if cipher != "none" && cfg.Password == "" {
			return nil, "missing_password"
		}
		plugin := strings.ToLower(strings.TrimSpace(cfg.Plugin))
		if plugin == "shadow-tls" {
			return nil, "shadow_tls_not_supported"
		}
		if plugin != "" && !isSSOBFSPlugin(plugin) {
			return nil, "ss_plugin"
		}
		l.add("shadowsocks="+hp).kv("method", cipher)
		if cipher != "none" || cfg.Password != "" {
			l.kv("password", cfg.Password)
		}
		tlsWrapped := false
		if isSSOBFSPlugin(plugin) {
			mode, host, uri := extractSSOBFS(cfg.PluginOpts)
			if mode != "http" && mode != "tls" {
				return nil, "ss_unsupported_obfs_mode"
			}
			l.add("obfs=" + mode)
			l.opt("obfs-host", firstNonEmpty(host, n.TLS.SNI))
			if uri != "" {
				if mode == "http" {
					l.kv("obfs-uri", uri)
				} else {
					l.d("qx_obfs_uri_omitted")
				}
			}
		} else if n.TLS.Enabled {
			l.add("obfs=over-tls")
			qxTLSBasic(l, n, true)
			tlsWrapped = true
		}
		if !tlsWrapped && len(n.TLS.ALPN) > 0 {
			l.d("qx_tls_alpn_omitted")
		}
		if cfg.UDPOverTCP {
			l.add("udp-over-tcp=true")
		}
		l.common(n, true, false)
		return l, ""

	case model.ProxySSR:
		cfg := orDefault(n.SSR)
		if anyControlChar(cfg.Cipher, cfg.Password, cfg.Protocol, cfg.ProtocolParam, cfg.Obfs, cfg.ObfsParam) {
			return nil, "invalid_control_char"
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		if !ssCipherWhitelist[cipher] {
			return nil, "ss_cipher"
		}
		if strings.TrimSpace(cfg.Password) == "" {
			return nil, "missing_password"
		}
		l.add("shadowsocks="+hp).kv("method", cipher).kv("password", cfg.Password)
		l.kv("ssr-protocol", firstNonEmpty(strings.TrimSpace(cfg.Protocol), "origin"))
		l.kv("ssr-protocol-param", cfg.ProtocolParam)
		l.kv("obfs", firstNonEmpty(strings.ToLower(strings.TrimSpace(cfg.Obfs)), "plain"))
		if cfg.ObfsParam != "" {
			l.d("qx_ssr_obfs_param_omitted")
		}
		l.common(n, true, false)
		return l, ""

	case model.ProxyVMess:
		cfg := orDefault(n.VMess)
		if strings.TrimSpace(cfg.UUID) == "" {
			return nil, "missing_uuid"
		}
		if reality {
			return nil, "reality_not_supported"
		}
		if net != "tcp" && net != "ws" && net != "http" {
			return nil, "vmess_transport_unsupported"
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		switch cipher {
		case "", "auto", "aes-128-gcm":
			cipher = "aes-128-gcm"
		case "none":
		case "chacha20-poly1305", "chacha20-ietf-poly1305":
			cipher = "chacha20-poly1305"
		default:
			return nil, "vmess_cipher_unsupported"
		}
		l.add("vmess="+hp).kv("method", cipher).kv("password", cfg.UUID)
		l.add("aead=" + strconv.FormatBool(cfg.AlterID <= 0))
		switch net {
		case "tcp":
			if n.TLS.Enabled {
				l.add("obfs=over-tls")
				qxTLSBasic(l, n, true)
			}
		case "ws":
			if n.TLS.Enabled {
				l.add("obfs=wss")
			} else {
				l.add("obfs=ws")
			}
			qxWSParams(l, n)
			if n.TLS.Enabled {
				qxAppendTLSCert(l, n.TLS)
			}
		case "http":
			l.add("obfs=http")
			qxWSParams(l, n)
		}
		l.common(n, true, false)
		return l, ""

	case model.ProxyVLESS:
		cfg := orDefault(n.VLESS)
		if strings.TrimSpace(cfg.UUID) == "" {
			return nil, "missing_uuid"
		}
		if enc := strings.TrimSpace(cfg.Encryption); enc != "" && !strings.EqualFold(enc, "none") {
			return nil, "vless_encryption_unsupported"
		}
		if net != "tcp" && net != "ws" && net != "http" {
			return nil, "vless_transport_unsupported"
		}
		l.add("vless="+hp).add("method=none").kv("password", cfg.UUID)
		switch net {
		case "tcp":
			if n.TLS.Enabled || reality {
				l.add("obfs=over-tls")
				qxTLSBasic(l, n, true)
			}
			if r := qxTLSReality(l, n.TLS.Reality); r != "" {
				return nil, r
			}
		case "ws":
			if n.TLS.Enabled || reality {
				l.add("obfs=wss")
			} else {
				l.add("obfs=ws")
			}
			qxWSParams(l, n)
			if n.TLS.Enabled || reality {
				qxAppendTLSCert(l, n.TLS)
			}
			if r := qxTLSReality(l, n.TLS.Reality); r != "" {
				return nil, r
			}
		case "http":
			l.add("obfs=http")
			qxWSParams(l, n)
		}
		if flow := strings.TrimSpace(cfg.Flow); flow != "" {
			if flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
				return nil, "vless_flow_unsupported"
			}
			l.add("vless-flow=" + flow)
		}
		l.common(n, true, reality)
		return l, ""

	case model.ProxyTrojan:
		cfg := orDefault(n.Trojan)
		if strings.TrimSpace(cfg.Password) == "" {
			return nil, "missing_password"
		}
		if cfg.SSOptsEnabled {
			return nil, "trojan_ss_opts_unsupported"
		}
		if reality {
			return nil, "reality_not_supported"
		}
		l.add("trojan="+hp).kv("password", cfg.Password)
		switch net {
		case "tcp":
			l.add("over-tls=true")
			qxTLSBasic(l, n, true)
		case "ws":
			if !n.TLS.Enabled {
				return nil, "trojan_ws_requires_tls"
			}
			l.add("obfs=wss")
			l.kv("obfs-host", firstNonEmpty(n.Transport.Host, n.TLS.SNI))
			l.kv("obfs-uri", firstNonEmpty(n.Transport.Path, "/"))
			qxAppendTLSCert(l, n.TLS)
		default:
			return nil, "trojan_transport_unsupported"
		}
		l.common(n, true, false)
		return l, ""

	case model.ProxyHTTP:
		l.add("http=" + hp)
		if n.HTTP != nil {
			l.opt("username", n.HTTP.Username, "password", n.HTTP.Password)
		}
		if n.TLS.Enabled {
			l.add("over-tls=true")
			qxTLSBasic(l, n, true)
		}
		if n.UDP != nil && *n.UDP {
			l.d("http_udp_unsupported")
		}
		return l, ""

	case model.ProxySOCKS5:
		l.add("socks5=" + hp)
		if n.SOCKS5 != nil {
			l.opt("username", n.SOCKS5.Username, "password", n.SOCKS5.Password)
		}
		if n.TLS.Enabled {
			l.add("over-tls=true")
			qxTLSBasic(l, n, true)
		}
		l.common(n, true, false)
		return l, ""

	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		if strings.TrimSpace(cfg.Password) == "" {
			return nil, "missing_password"
		}
		if cfg.RealmOpts {
			return nil, "hy2_realm_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.Obfs))
		if obfs != "" && obfs != "salamander" && obfs != "gecko" {
			return nil, "hy2_obfs_unsupported"
		}
		if obfs != "" && cfg.ObfsPassword == "" {
			return nil, "hy2_obfs_missing_password"
		}
		l.add("hysteria2="+hp).kv("password", cfg.Password)
		l.kv("tls-host", n.TLS.SNI)
		qxAppendTLSCert(l, n.TLS)
		if obfs == "salamander" {
			l.kv("salamander-password", cfg.ObfsPassword)
		} else if obfs == "gecko" {
			l.kv("gecko-password", cfg.ObfsPassword)
		}
		l.kv("download-bandwidth", extractBandwidthNumber(cfg.Down))
		if hop, multi := qxPortHopping(cfg.Ports); hop != "" {
			l.kv("port-hopping", hop)
			if multi {
				l.d("quanx_port_hopping_simplified")
			}
		}
		if iv := strings.TrimSpace(cfg.HopInterval); iv != "" {
			if nHop, err := strconv.Atoi(iv); err == nil && nHop > 0 {
				l.add("port-hopping-interval=" + strconv.Itoa(nHop))
			} else {
				l.d("hy2_hop_interval_range_omitted")
			}
		}
		if cfg.Up != "" {
			l.d("hy2_up_omitted")
		}
		l.common(n, true, false)
		return l, ""

	case model.ProxyAnyTLS:
		cfg := orDefault(n.AnyTLS)
		if cfg.Password == "" {
			return nil, "missing_password"
		}
		l.add("anytls="+hp).kv("password", cfg.Password).add("over-tls=true")
		qxTLSBasic(l, n, true)
		if r := qxTLSReality(l, n.TLS.Reality); r != "" {
			return nil, r
		}
		if cfg.IdleSessionTimeout != 0 || cfg.IdleSessionCheckInterval != 0 || cfg.MinIdleSession != 0 {
			l.d("qx_anytls_idle_params_omitted")
		}
		l.common(n, true, reality)
		return l, ""
	}
	return nil, "unsupported_protocol"
}

func qxWSParams(l *qxLine, n model.Proxy) {
	l.opt("obfs-host", firstNonEmpty(n.Transport.Host, n.TLS.SNI))
	l.opt("obfs-uri", n.Transport.Path)
	if len(n.Transport.Headers) > 0 {
		l.d("qx_ws_headers_omitted")
	}
	if n.Transport.Host != "" && n.TLS.SNI != "" && n.Transport.Host != n.TLS.SNI {
		l.d("qx_ws_sni_host_merged")
	}
}
