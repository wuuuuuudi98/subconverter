package emit

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func ExportMixed(nodes []model.Proxy, rawLinks bool) (string, report.Report) {
	rep := report.New()
	dedup := newNameDeduper(len(nodes))
	var out strings.Builder
	out.Grow(len(nodes) * 160)
	var qb strings.Builder
	first := true
	for i, n := range nodes {
		name := dedup.dedup(defaultNodeName(n, i))
		link, reason := buildShareLink(&qb, n, name)
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		if !first {
			out.WriteByte('\n')
		}
		first = false
		out.WriteString(link)
		rep.AddExported()
		if n.UnderlyingProxy != "" {
			rep.AddDegrade("underlying_proxy_omitted")
		}
		if n.Type == model.ProxyHTTP && n.HTTP != nil && len(n.HTTP.Headers) > 0 {
			rep.AddDegrade("http_headers_omitted")
		}
	}
	text := out.String()
	if rawLinks {
		return text, rep
	}
	return base64.StdEncoding.EncodeToString([]byte(text)), rep
}

func b64ShareStd(s string) string { return base64.RawStdEncoding.EncodeToString([]byte(s)) }

type qBuf struct {
	b *strings.Builder
}

func (q qBuf) add(k, v string) {
	if v == "" {
		return
	}
	if q.b.Len() > 0 {
		q.b.WriteByte('&')
	}
	q.b.WriteString(k)
	q.b.WriteByte('=')
	q.b.WriteString(url.QueryEscape(v))
}

func (q qBuf) addMany(kvs ...string) {
	for i := 0; i+1 < len(kvs); i += 2 {
		q.add(kvs[i], kvs[i+1])
	}
}

func (q qBuf) addBoolPtr(k string, b *bool) {
	if b != nil {
		q.add(k, strconv.FormatBool(*b))
	}
}

func (q qBuf) addTLS(t model.TLSConfig, sniKey string) {
	if !t.DisableSNI {
		q.add(sniKey, t.SNI)
	}
	q.addBoolPtr("insecure", t.SkipCertVerify)
	if len(t.ALPN) > 0 {
		q.add("alpn", strings.Join(t.ALPN, ","))
	}
	q.addMany("fp", t.ClientFingerprint, "pinSHA256", t.Fingerprint)
	if t.ECH != nil && t.ECH.Enable {
		q.add("ech", t.ECH.Config)
	}
}

func (q qBuf) addReality(t model.TLSConfig) {
	if r := t.Reality; r != nil {
		q.addMany("security", "reality", "pbk", r.PublicKey, "sid", r.ShortID)
	} else if t.Enabled {
		q.add("security", "tls")
	} else {
		q.add("security", "none")
	}
}

func (q qBuf) addTransport(tr model.TransportConfig) {
	netName := tr.NormalizedNetwork()
	switch netName {
	case "h2", "http":
		q.addMany("type", "http", "path", tr.Path, "host", tr.Host)
	case "grpc":
		q.addMany("type", "grpc", "serviceName", firstNonEmpty(tr.ServiceName, tr.Path), "mode", tr.GRPCMode, "authority", tr.GRPCAuthority)
	case "xhttp":
		q.addMany("type", "xhttp", "path", tr.Path, "host", firstNonEmpty(tr.XHTTPHost, tr.Host), "mode", tr.XHTTPMode)
	default:
		q.addMany("type", netName, "path", tr.Path, "host", tr.Host)
	}
}

func escapeSIP002Plugin(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', ';', '=', ':':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func formatShareURL(scheme, user, pass, server string, port int, rawQuery, name string, passSet bool) string {
	var b strings.Builder
	b.Grow(len(scheme) + len(user) + len(pass) + len(server) + len(rawQuery) + len(name) + 24)
	b.WriteString(scheme)
	b.WriteString("://")
	if passSet {
		b.WriteString(url.UserPassword(user, pass).String())
		b.WriteByte('@')
	} else if user != "" {
		b.WriteString(url.User(user).String())
		b.WriteByte('@')
	}
	b.WriteString(joinHostPort(server, port))
	if rawQuery != "" {
		b.WriteByte('?')
		b.WriteString(rawQuery)
	}
	if name != "" {
		b.WriteByte('#')
		b.WriteString(url.PathEscape(cleanInline(name)))
	}
	return b.String()
}

func shareCommonInvalid(n model.Proxy) string {
	if strings.TrimSpace(n.Server) == "" {
		return "missing_server"
	}
	if hasLineControlChar(n.Server) {
		return "invalid_control_char"
	}
	if !n.ValidPort() {
		return "invalid_port"
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return "unsupported_outer_obfs"
	}
	if n.TLS.ServerCertVerifyName != "" {
		return "cert_verify_name_not_supported"
	}
	if n.TLS.ShadowTLS != nil && n.Type != model.ProxySS {
		return "shadow_tls_not_supported"
	}
	if r := checkCredentials(n); r != "" {
		return r
	}
	if n.Type == model.ProxySS && n.SS.Cipher != "none" && n.SS.Password == "" {
		return "missing_password"
	}
	return ""
}

func certPinSkip(t model.TLSConfig) string {
	if t.Fingerprint != "" {
		return "cert_pinning_not_supported"
	}
	if t.ECH != nil && t.ECH.Enable {
		return "ech_not_supported"
	}
	return ""
}

func buildShareLink(qb *strings.Builder, n model.Proxy, name string) (string, string) {
	if reason := shareCommonInvalid(n); reason != "" {
		return "", reason
	}
	qb.Reset()
	q := qBuf{qb}
	server, port := n.Server, n.Port

	switch n.Type {
	case model.ProxySS:
		return buildShareSS(q, n, name)
	case model.ProxySSR:
		cfg := orDefault(n.SSR)
		raw := strings.Join([]string{server, strconv.Itoa(port), firstNonEmpty(cfg.Protocol, "origin"), cfg.Cipher, firstNonEmpty(cfg.Obfs, "plain"), b64ShareStd(cfg.Password)}, ":")
		if cfg.ProtocolParam != "" {
			q.add("protoparam", b64ShareStd(cfg.ProtocolParam))
		}
		if cfg.ObfsParam != "" {
			q.add("obfsparam", b64ShareStd(cfg.ObfsParam))
		}
		if name != "" {
			q.add("remarks", b64ShareStd(name))
		}
		return "ssr://" + b64ShareStd(raw+"/?"+qb.String()), ""
	case model.ProxyVMess:
		if r := certPinSkip(n.TLS); r != "" {
			return "", r
		}
		if n.TLS.Reality != nil {
			return "", "vmess_reality_not_supported"
		}
		cfg := orDefault(n.VMess)
		tlsStr, typ := "", "none"
		if n.TLS.Enabled {
			tlsStr = "tls"
		}
		if n.Transport.NormalizedNetwork() == "grpc" {
			typ = firstNonEmpty(n.Transport.GRPCMode, "none")
		}
		obj := map[string]any{
			"v": "2", "ps": cleanInline(name), "add": server, "port": strconv.Itoa(port),
			"id": cfg.UUID, "aid": strconv.Itoa(cfg.AlterID), "scy": firstNonEmpty(cfg.Cipher, "auto"),
			"net": n.Transport.NormalizedNetwork(), "type": typ,
			"host": firstNonEmpty(n.Transport.XHTTPHost, n.Transport.Host), "path": n.Transport.Path,
			"serviceName": n.Transport.ServiceName, "tls": tlsStr, "sni": n.TLS.SNI,
			"alpn": strings.Join(n.TLS.ALPN, ","), "fp": n.TLS.ClientFingerprint,
		}
		if n.TLS.SkipCertVerify != nil {
			obj["allowInsecure"] = strconv.FormatBool(*n.TLS.SkipCertVerify)
		}
		data, err := json.Marshal(obj)
		if err != nil {
			return "", "encode_error"
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(data), ""
	case model.ProxyVLESS:
		q.addTransport(n.Transport)
		q.addReality(n.TLS)
		if n.TLS.Enabled || n.TLS.Reality != nil {
			q.addTLS(n.TLS, "sni")
		}
		q.addMany("encryption", firstNonEmpty(n.VLESS.Encryption, "none"), "flow", n.VLESS.Flow)
		q.addBoolPtr("udp", n.UDP)
		return formatShareURL("vless", n.VLESS.UUID, "", server, port, qb.String(), name, false), ""
	case model.ProxyTrojan:
		if n.Trojan.SSOptsEnabled {
			return "", "trojan_ss_opts_unsupported"
		}
		q.addTransport(n.Transport)
		q.addReality(n.TLS)
		q.addTLS(n.TLS, "sni")
		q.addBoolPtr("udp", n.UDP)
		return formatShareURL("trojan", n.Trojan.Password, "", server, port, qb.String(), name, false), ""
	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		if cfg.RealmOpts {
			return "", "hy2_realm_unsupported"
		}
		q.addMany("ports", cfg.Ports, "hop-interval", cfg.HopInterval, "sni", n.TLS.SNI, "up", cfg.Up, "down", cfg.Down, "pinSHA256", n.TLS.Fingerprint)
		if cfg.Obfs != "" {
			q.addMany("obfs", cfg.Obfs, "obfs-password", cfg.ObfsPassword)
		}
		q.addBoolPtr("insecure", n.TLS.SkipCertVerify)
		q.addBoolPtr("udp", n.UDP)
		return formatShareURL("hysteria2", cfg.Password, "", server, port, qb.String(), name, false), ""
	case model.ProxyTUIC:
		return buildShareTUIC(q, n, name)
	case model.ProxyAnyTLS:
		q.addTLS(n.TLS, "sni")
		q.addBoolPtr("udp", n.UDP)
		return formatShareURL("anytls", n.AnyTLS.Password, "", server, port, qb.String(), name, false), ""
	case model.ProxySOCKS5, model.ProxyHTTP:
		if r := certPinSkip(n.TLS); r != "" {
			return "", r
		}
		user, pass, scheme := "", "", "socks5"
		if n.Type == model.ProxyHTTP {
			if n.HTTP != nil {
				user, pass = n.HTTP.Username, n.HTTP.Password
			}
			scheme = "http"
			if n.TLS.Enabled {
				scheme = "https"
			}
		} else {
			if n.SOCKS5 != nil {
				user, pass = n.SOCKS5.Username, n.SOCKS5.Password
			}
			if n.TLS.Enabled {
				scheme = "socks5-tls"
			}
		}
		q.add("sni", n.TLS.SNI)
		q.addBoolPtr("insecure", n.TLS.SkipCertVerify)
		return formatShareURL(scheme, user, pass, server, port, qb.String(), name, user != "" || pass != ""), ""
	case model.ProxySnell:
		cfg := orDefault(n.Snell)
		q.addMany("version", strconv.Itoa(max(cfg.Version, 1)), "obfs", cfg.ObfsMode, "obfs-host", cfg.ObfsHost, "mode", cfg.Mode)
		return formatShareURL("snell", cfg.PSK, "", server, port, qb.String(), name, false), ""
	case model.ProxyWireGuard:
		return buildShareWireGuard(q, n, name)
	case model.ProxyHysteria:
		return "", "hysteria_not_supported"
	case model.ProxySSH:
		return "", "ssh_not_supported"
	case model.ProxyTrustTunnel:
		return "", "trusttunnel_not_supported"
	case model.ProxyMASQUE:
		return "", "masque_not_supported"
	case model.ProxyTailscale:
		return "", "tailscale_not_supported"
	}
	return "", "unsupported_protocol"
}

func buildShareSS(q qBuf, n model.Proxy, name string) (string, string) {
	cfg := n.SS
	if r := certPinSkip(n.TLS); r != "" {
		return "", r
	}
	q.addBoolPtr("udp", n.UDP)
	if cfg.UDPOverTCP {
		q.add("udp-over-tcp", "1")
	}
	if st := n.TLS.ShadowTLS; st != nil {
		if cfg.Plugin != "" && !strings.EqualFold(cfg.Plugin, "shadow-tls") && !strings.EqualFold(cfg.Plugin, "shadowtls") {
			return "", "ss_plugin_shadow_tls_conflict"
		}
		if len(st.ExtraOpts) > 0 {
			return "", "shadow_tls_extra_opts_unsupported"
		}
		ver := st.Version
		if ver == 0 {
			ver = 2
		}
		parts := []string{"shadow-tls", "version=" + strconv.Itoa(ver)}
		if st.Password != "" {
			parts = append(parts, "password="+escapeSIP002Plugin(st.Password))
		}
		if sni := firstNonEmpty(st.SNI, n.TLS.SNI); sni != "" {
			parts = append(parts, "sni="+escapeSIP002Plugin(sni))
		}
		q.add("plugin", strings.Join(parts, ";"))
	} else if cfg.Plugin != "" {
		plugin := cfg.Plugin
		if isSSOBFSPlugin(plugin) {
			mode, host, uri := extractSSOBFS(cfg.PluginOpts)
			parts := []string{"obfs"}
			for _, kv := range [3][2]string{{"mode", mode}, {"host", host}, {"uri", uri}} {
				if kv[1] != "" {
					parts = append(parts, kv[0]+"="+escapeSIP002Plugin(kv[1]))
				}
			}
			plugin = strings.Join(parts, ";")
		} else if len(cfg.PluginOpts) > 0 {
			keys := make([]string, 0, len(cfg.PluginOpts))
			for k := range cfg.PluginOpts {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := []string{escapeSIP002Plugin(plugin)}
			for _, k := range keys {
				parts = append(parts, escapeSIP002Plugin(k)+"="+escapeSIP002Plugin(cfg.PluginOpts[k]))
			}
			plugin = strings.Join(parts, ";")
		}
		q.add("plugin", plugin)
	}
	u := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(cfg.Cipher+":"+cfg.Password)) + "@" + joinHostPort(n.Server, n.Port)
	if qs := q.b.String(); qs != "" {
		u += "?" + qs
	}
	return u + "#" + url.PathEscape(cleanInline(name)), ""
}

func buildShareTUIC(q qBuf, n model.Proxy, name string) (string, string) {
	cfg := n.TUIC
	if cfg == nil {
		return "", "missing_tuic_credentials"
	}
	if n.TLS.Fingerprint != "" {
		return "", "cert_pinning_not_supported"
	}
	ver := cfg.Version
	if ver == 0 {
		if ver = 5; cfg.Token != "" && cfg.UUID == "" {
			ver = 4
		}
	}
	var user string
	switch ver {
	case 4:
		if cfg.Token == "" {
			return "", "missing_token"
		}
		user = cfg.Token
	case 5:
		if cfg.UUID == "" || cfg.Password == "" {
			return "", "missing_tuic_credentials"
		}
		user = cfg.UUID
	default:
		return "", "tuic_version_unsupported"
	}
	q.addMany("congestion_control", cfg.CongestionController, "udp_relay_mode", cfg.UDPRelayMode, "ports", cfg.Ports, "hop-interval", cfg.HopInterval, "sni", n.TLS.SNI)
	q.addBoolPtr("reduce_rtt", cfg.ReduceRTT)
	q.addBoolPtr("allow_insecure", n.TLS.SkipCertVerify)
	q.addBoolPtr("udp", n.UDP)
	return formatShareURL("tuic", user, cfg.Password, n.Server, n.Port, q.b.String(), name, ver == 5), ""
}

func buildShareWireGuard(q qBuf, n model.Proxy, name string) (string, string) {
	cfg := n.WireGuard
	if cfg.AmneziaWG {
		return "", "amneziawg_not_supported"
	}
	if len(cfg.Peers) > 0 {
		return "", "wireguard_multi_peer_unsupported"
	}
	if strings.TrimSpace(cfg.PublicKey) == "" {
		return "", "missing_public_key"
	}
	q.add("publickey", model.NormalizeWireGuardKey(cfg.PublicKey))
	if cfg.PreSharedKey != "" {
		q.add("presharedkey", model.NormalizeWireGuardKey(cfg.PreSharedKey))
	}
	if len(cfg.AllowedIPs) > 0 {
		q.add("allowedips", strings.Join(cfg.AllowedIPs, ","))
	}
	if len(cfg.Reserved) > 0 {
		q.add("reserved", strings.ReplaceAll(joinIntsSlash(cfg.Reserved), "/", ","))
	}
	if addr := strings.Trim(cfg.SelfIP+","+cfg.SelfIPv6, ","); addr != "" {
		q.add("address", addr)
	}
	if cfg.MTU > 0 {
		q.add("mtu", strconv.Itoa(cfg.MTU))
	}
	if cfg.KeepAlive > 0 {
		q.add("keepalive", strconv.Itoa(cfg.KeepAlive))
	}
	if len(cfg.DNS) > 0 {
		q.add("dns", strings.Join(cfg.DNS, ","))
	}
	return formatShareURL("wireguard", model.NormalizeWireGuardKey(cfg.PrivateKey), "", n.Server, n.Port, q.b.String(), name, false), ""
}

func ExportShadowrocket(nodes []model.Proxy, rawLinks bool, remarks string) (string, report.Report) {
	rep := report.New()
	dedup := newNameDeduper(len(nodes))
	var out strings.Builder
	out.Grow(len(nodes) * 180)
	var qb strings.Builder
	first := true
	for i, n := range nodes {
		name := dedup.dedup(defaultNodeName(n, i))
		link, reason := buildShadowrocketLink(&qb, n, name)
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		if !first {
			out.WriteByte('\n')
		}
		first = false
		out.WriteString(link)
		rep.AddExported()
		if n.UnderlyingProxy != "" {
			rep.AddDegrade("underlying_proxy_omitted")
		}
		if n.Type == model.ProxyHTTP && n.HTTP != nil && len(n.HTTP.Headers) > 0 {
			rep.AddDegrade("http_headers_omitted")
		}
	}
	text := out.String()
	if rawLinks {
		return text, rep
	}
	if r := cleanInline(remarks); r != "" {
		if text != "" {
			text = "REMARKS=" + r + "\n" + text
		} else {
			text = "REMARKS=" + r
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(text)), rep
}

func srAddSkipVerify(q qBuf, t model.TLSConfig, key string) {
	if t.SkipCertVerify != nil && *t.SkipCertVerify {
		q.add(key, "1")
	}
}

func buildShadowrocketLink(qb *strings.Builder, n model.Proxy, name string) (string, string) {
	if reason := shareCommonInvalid(n); reason != "" {
		return "", reason
	}
	if n.Type != model.ProxyHysteria2 && strings.TrimSpace(n.TLS.Fingerprint) != "" {
		return "", "cert_pinning_not_supported"
	}
	qb.Reset()
	q := qBuf{qb}
	server, port := n.Server, n.Port

	switch n.Type {
	case model.ProxySS:
		cfg := orDefault(n.SS)
		if cfg.Plugin != "" {
			plugin := cfg.Plugin
			if isSSOBFSPlugin(plugin) {
				mode, host, uri := extractSSOBFS(cfg.PluginOpts)
				parts := []string{"obfs-local"}
				for _, kv := range [3][2]string{{"obfs", mode}, {"obfs-host", host}, {"obfs-uri", uri}} {
					if kv[1] != "" {
						parts = append(parts, kv[0]+"="+escapeSIP002Plugin(kv[1]))
					}
				}
				plugin = strings.Join(parts, ";")
			} else if len(cfg.PluginOpts) > 0 {
				keys := make([]string, 0, len(cfg.PluginOpts))
				for k := range cfg.PluginOpts {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				parts := []string{escapeSIP002Plugin(plugin)}
				for _, k := range keys {
					parts = append(parts, escapeSIP002Plugin(k)+"="+escapeSIP002Plugin(cfg.PluginOpts[k]))
				}
				plugin = strings.Join(parts, ";")
			}
			q.add("plugin", plugin)
		}
		if !n.TLS.DisableSNI {
			q.add("sni", n.TLS.SNI)
		}
		srAddSkipVerify(q, n.TLS, "allowInsecure")
		if cfg.UDPOverTCP {
			q.add("udp-over-tcp", "1")
		}
		u := "ss://" + base64.RawURLEncoding.EncodeToString([]byte(cfg.Cipher+":"+cfg.Password)) + "@" + joinHostPort(server, port)
		if qs := q.b.String(); qs != "" {
			u += "?" + qs
		}
		return u + "#" + url.PathEscape(cleanInline(name)), ""
	case model.ProxySSR:
		cfg := orDefault(n.SSR)
		b64u := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		raw := strings.Join([]string{server, strconv.Itoa(port), firstNonEmpty(cfg.Protocol, "origin"), cfg.Cipher, firstNonEmpty(cfg.Obfs, "plain"), b64u(cfg.Password)}, ":")
		if cfg.ProtocolParam != "" {
			q.add("protoparam", b64u(cfg.ProtocolParam))
		}
		if cfg.ObfsParam != "" {
			q.add("obfsparam", b64u(cfg.ObfsParam))
		}
		if name != "" {
			q.add("remarks", b64u(name))
		}
		return "ssr://" + b64u(raw+"/?"+qb.String()), ""
	case model.ProxyVMess:
		if r := certPinSkip(n.TLS); r != "" {
			return "", r
		}
		if n.TLS.Reality != nil {
			return "", "vmess_reality_not_supported"
		}
		cfg := orDefault(n.VMess)
		tlsStr := ""
		if n.TLS.Enabled {
			tlsStr = "tls"
		}
		netName := n.Transport.NormalizedNetwork()
		if netName == "h2" {
			netName = "http"
		}
		typ := "none"
		if netName == "grpc" {
			typ = firstNonEmpty(n.Transport.GRPCMode, "none")
		}
		scy := cfg.Cipher
		if scy == "chacha20-ietf-poly1305" {
			scy = "chacha20-poly1305"
		}
		obj := map[string]any{
			"v": "2", "ps": cleanInline(name), "add": server, "port": strconv.Itoa(port),
			"id": cfg.UUID, "aid": strconv.Itoa(cfg.AlterID), "scy": firstNonEmpty(scy, "auto"),
			"net": netName, "type": typ,
			"host": firstNonEmpty(n.Transport.XHTTPHost, n.Transport.Host), "path": n.Transport.Path,
			"serviceName": n.Transport.ServiceName, "tls": tlsStr, "sni": n.TLS.SNI,
			"alpn": strings.Join(n.TLS.ALPN, ","), "fp": n.TLS.ClientFingerprint,
		}
		if n.TLS.SkipCertVerify != nil {
			obj["allowInsecure"] = strconv.FormatBool(*n.TLS.SkipCertVerify)
			if *n.TLS.SkipCertVerify {
				obj["skip-cert-verify"] = true
			}
		}
		data, err := json.Marshal(obj)
		if err != nil {
			return "", "encode_error"
		}
		return "vmess://" + base64.StdEncoding.EncodeToString(data), ""
	case model.ProxyVLESS:
		q.addTransport(n.Transport)
		q.addReality(n.TLS)
		if n.TLS.Enabled || n.TLS.Reality != nil {
			if !n.TLS.DisableSNI {
				q.add("sni", n.TLS.SNI)
			}
			q.addMany("alpn", strings.Join(n.TLS.ALPN, ","), "fp", n.TLS.ClientFingerprint)
		}
		srAddSkipVerify(q, n.TLS, "allowInsecure")
		q.addMany("encryption", firstNonEmpty(n.VLESS.Encryption, "none"), "flow", n.VLESS.Flow)
		return formatShareURL("vless", n.VLESS.UUID, "", server, port, qb.String(), name, false), ""
	case model.ProxyTrojan:
		if n.Trojan.SSOptsEnabled {
			return "", "trojan_ss_opts_unsupported"
		}
		q.addTransport(n.Transport)
		if r := n.TLS.Reality; r != nil {
			q.addMany("security", "reality", "pbk", r.PublicKey, "sid", r.ShortID)
		} else {
			q.add("security", "tls")
		}
		if !n.TLS.DisableSNI && n.TLS.SNI != "" {
			q.addMany("sni", n.TLS.SNI, "peer", n.TLS.SNI)
		}
		srAddSkipVerify(q, n.TLS, "allowInsecure")
		q.addMany("alpn", strings.Join(n.TLS.ALPN, ","), "fp", n.TLS.ClientFingerprint)
		return formatShareURL("trojan", n.Trojan.Password, "", server, port, qb.String(), name, false), ""
	case model.ProxyHysteria2:
		cfg := orDefault(n.Hysteria2)
		if cfg.RealmOpts {
			return "", "hy2_realm_unsupported"
		}
		q.addMany("mport", cfg.Ports, "hop-interval", cfg.HopInterval, "sni", n.TLS.SNI, "pinSHA256", n.TLS.Fingerprint)
		if cfg.Obfs != "" {
			q.addMany("obfs", cfg.Obfs, "obfs-password", cfg.ObfsPassword)
		}
		srAddSkipVerify(q, n.TLS, "insecure")
		return formatShareURL("hysteria2", cfg.Password, "", server, port, qb.String(), name, false), ""
	case model.ProxyTUIC:
		cfg := n.TUIC
		if cfg == nil {
			return "", "missing_tuic_credentials"
		}
		ver := cfg.Version
		if ver == 0 {
			ver = 5
			if cfg.Token != "" && cfg.UUID == "" {
				ver = 4
			}
		}
		if ver == 4 {
			return "", "shadowrocket_tuic_v4_unsupported"
		}
		if ver != 5 {
			return "", "tuic_version_unsupported"
		}
		if cfg.UUID == "" || cfg.Password == "" {
			return "", "missing_tuic_credentials"
		}
		q.addMany("congestion_controller", cfg.CongestionController, "udp_relay_mode", cfg.UDPRelayMode)
		if !n.TLS.DisableSNI {
			q.add("sni", n.TLS.SNI)
		}
		q.add("alpn", firstNonEmpty(strings.Join(n.TLS.ALPN, ","), "h3"))
		srAddSkipVerify(q, n.TLS, "allow_insecure")
		return formatShareURL("tuic", cfg.UUID, cfg.Password, server, port, qb.String(), name, true), ""
	case model.ProxyAnyTLS:
		if r := n.TLS.Reality; r != nil {
			q.addMany("pbk", r.PublicKey, "sid", r.ShortID)
		}
		if !n.TLS.DisableSNI {
			q.add("sni", n.TLS.SNI)
		}
		q.addMany("fp", n.TLS.ClientFingerprint)
		if n.TLS.SkipCertVerify != nil && *n.TLS.SkipCertVerify {
			q.addMany("insecure", "1", "allowInsecure", "1")
		}
		return formatShareURL("anytls", n.AnyTLS.Password, "", server, port, qb.String(), name, false), ""
	case model.ProxySOCKS5, model.ProxyHTTP:
		user, pass, scheme := "", "", "socks5"
		if n.Type == model.ProxyHTTP {
			if n.HTTP != nil {
				user, pass = n.HTTP.Username, n.HTTP.Password
			}
			scheme = "http"
			if n.TLS.Enabled {
				scheme = "https"
			}
		} else {
			if n.SOCKS5 != nil {
				user, pass = n.SOCKS5.Username, n.SOCKS5.Password
			}
			if n.TLS.Enabled {
				q.add("tls", "1")
			}
		}
		if !n.TLS.DisableSNI {
			q.add("sni", n.TLS.SNI)
		}
		srAddSkipVerify(q, n.TLS, "insecure")
		return formatShareURL(scheme, user, pass, server, port, qb.String(), name, user != "" || pass != ""), ""
	case model.ProxyWireGuard:
		return buildShareWireGuard(q, n, name)
	case model.ProxySnell:
		return "", "unsupported_protocol"
	case model.ProxySSH:
		return "", "ssh_not_supported"
	case model.ProxyTrustTunnel:
		return "", "trusttunnel_not_supported"
	case model.ProxyHysteria:
		return "", "hysteria_not_supported"
	case model.ProxyMASQUE:
		return "", "masque_not_supported"
	case model.ProxyTailscale:
		return "", "tailscale_not_supported"
	}
	return "", "unsupported_protocol"
}
