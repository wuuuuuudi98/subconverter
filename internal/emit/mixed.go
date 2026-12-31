package emit

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

func ExportMixed(nodes []model.Proxy, rawLinks bool) (string, report.Report) {
	rep := report.New()
	usedNames := make(map[string]bool)
	links := make([]string, 0, len(nodes))

	for i, n := range nodes {
		name := dedupName(defaultNodeName(n, i), usedNames)
		link, reason := buildShareLink(n, name)
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		links = append(links, link)
		rep.AddExported()
	}

	text := strings.Join(links, "\n")
	if rawLinks {
		return text, rep
	}
	return base64.StdEncoding.EncodeToString([]byte(text)), rep
}

func shareEndpoint(host string, port int) string {
	host = strings.TrimSpace(host)
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

func b64ShareStd(s string) string {
	return base64.RawStdEncoding.EncodeToString([]byte(s))
}

func putBoolPtrQuery(q url.Values, key string, b *bool) {
	if b != nil {
		q.Set(key, strconv.FormatBool(*b))
	}
}

func putTLSQuery(q url.Values, t model.TLSConfig, sniKey string) {
	if t.SNI != "" && !t.DisableSNI {
		q.Set(sniKey, t.SNI)
	}
	if t.SkipCertVerify != nil {
		q.Set("insecure", strconv.FormatBool(*t.SkipCertVerify))
	}
	if len(t.ALPN) > 0 {
		q.Set("alpn", strings.Join(t.ALPN, ","))
	}
	if t.ClientFingerprint != "" {
		q.Set("fp", t.ClientFingerprint)
	}
	if t.Fingerprint != "" {
		q.Set("pinSHA256", t.Fingerprint)
	}
	if t.ECH != nil && t.ECH.Enable && t.ECH.Config != "" {
		q.Set("ech", t.ECH.Config)
	}
}

func putRealityQuery(q url.Values, t model.TLSConfig) {
	if r := t.Reality; r != nil {
		q.Set("security", "reality")
		q.Set("pbk", r.PublicKey)
		if r.ShortID != "" {
			q.Set("sid", r.ShortID)
		}
	} else if t.Enabled {
		q.Set("security", "tls")
	} else {
		q.Set("security", "none")
	}
}

func putTransportQuery(q url.Values, tr model.TransportConfig) {
	netName := tr.NormalizedNetwork()
	q.Set("type", netName)
	switch netName {
	case "ws", "httpupgrade":
		if tr.Path != "" {
			q.Set("path", tr.Path)
		}
		if tr.Host != "" {
			q.Set("host", tr.Host)
		}
		if netName == "httpupgrade" {
			q.Set("type", "httpupgrade")
		}
	case "grpc":
		svc := tr.ServiceName
		if svc == "" {
			svc = tr.Path
		}
		if svc != "" {
			q.Set("serviceName", svc)
		}
		if tr.GRPCMode != "" {
			q.Set("mode", tr.GRPCMode)
		}
		if tr.GRPCAuthority != "" {
			q.Set("authority", tr.GRPCAuthority)
		}
	case "h2", "http":
		q.Set("type", "http")
		if tr.Path != "" {
			q.Set("path", tr.Path)
		}
		if tr.Host != "" {
			q.Set("host", tr.Host)
		}
	case "xhttp":
		q.Set("type", "xhttp")
		if tr.Path != "" {
			q.Set("path", tr.Path)
		}
		host := tr.XHTTPHost
		if host == "" {
			host = tr.Host
		}
		if host != "" {
			q.Set("host", host)
		}
		if tr.XHTTPMode != "" {
			q.Set("mode", tr.XHTTPMode)
		}
	}
}

func escapeSIP002Plugin(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', ';', '=', ':':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func buildShareLink(n model.Proxy, name string) (string, string) {
	if reason := shareCommonInvalid(n); reason != "" {
		return "", reason
	}
	name = cleanInline(name)
	frag := url.PathEscape(name)

	switch n.Type {
	case model.ProxySS:
		cfg := n.SS
		if cfg == nil || strings.TrimSpace(cfg.Cipher) == "" {
			return "", "missing_cipher"
		}
		if cfg.Cipher != "none" && cfg.Password == "" {
			return "", "missing_password"
		}
		if n.TLS.Fingerprint != "" {
			return "", "cert_pinning_not_supported"
		}
		if n.TLS.ECH != nil && n.TLS.ECH.Enable {
			return "", "ech_not_supported"
		}
		userinfoB64 := base64.RawURLEncoding.EncodeToString([]byte(cfg.Cipher + ":" + cfg.Password))
		q := url.Values{}
		putBoolPtrQuery(q, "udp", n.UDP)
		if cfg.UDPOverTCP {
			q.Set("udp-over-tcp", "1")
		}
		if n.TLS.ShadowTLS != nil {
			if cfg.Plugin != "" && !strings.EqualFold(cfg.Plugin, "shadow-tls") && !strings.EqualFold(cfg.Plugin, "shadowtls") {
				return "", "ss_plugin_shadow_tls_conflict"
			}
			st := n.TLS.ShadowTLS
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
			sni := firstNonEmpty(st.SNI, n.TLS.SNI)
			if sni != "" {
				parts = append(parts, "sni="+escapeSIP002Plugin(sni))
			}
			q.Set("plugin", strings.Join(parts, ";"))
		} else if cfg.Plugin != "" {
			plugin := cfg.Plugin
			if strings.EqualFold(plugin, "obfs") {
				mode := firstNonEmpty(cfg.PluginOpts["mode"], cfg.PluginOpts["obfs"])
				host := firstNonEmpty(cfg.PluginOpts["host"], cfg.PluginOpts["obfs-host"])
				uri := firstNonEmpty(cfg.PluginOpts["uri"], cfg.PluginOpts["obfs-uri"])
				parts := []string{"obfs"}
				if mode != "" {
					parts = append(parts, "mode="+escapeSIP002Plugin(mode))
				}
				if host != "" {
					parts = append(parts, "host="+escapeSIP002Plugin(host))
				}
				if uri != "" {
					parts = append(parts, "uri="+escapeSIP002Plugin(uri))
				}
				plugin = strings.Join(parts, ";")
			} else if len(cfg.PluginOpts) > 0 {
				parts := []string{escapeSIP002Plugin(plugin)}
				keys := make([]string, 0, len(cfg.PluginOpts))
				for k := range cfg.PluginOpts {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					parts = append(parts, escapeSIP002Plugin(k)+"="+escapeSIP002Plugin(cfg.PluginOpts[k]))
				}
				plugin = strings.Join(parts, ";")
			}
			q.Set("plugin", plugin)
		}
		u := "ss://" + userinfoB64 + "@" + shareEndpoint(n.Server, n.Port)
		if qs := q.Encode(); qs != "" {
			u += "?" + qs
		}
		return u + "#" + frag, ""

	case model.ProxySSR:
		cfg := n.SSR
		if cfg == nil || strings.TrimSpace(cfg.Cipher) == "" {
			return "", "missing_cipher"
		}
		proto := cfg.Protocol
		if proto == "" {
			proto = "origin"
		}
		obfs := cfg.Obfs
		if obfs == "" {
			obfs = "plain"
		}
		raw := strings.Join([]string{
			n.Server, strconv.Itoa(n.Port), proto, cfg.Cipher, obfs,
			b64ShareStd(cfg.Password),
		}, ":")
		q := url.Values{}
		if cfg.ProtocolParam != "" {
			q.Set("protoparam", b64ShareStd(cfg.ProtocolParam))
		}
		if cfg.ObfsParam != "" {
			q.Set("obfsparam", b64ShareStd(cfg.ObfsParam))
		}
		if name != "" {
			q.Set("remarks", b64ShareStd(name))
		}
		return "ssr://" + b64ShareStd(raw+"/?"+q.Encode()), ""

	case model.ProxyVMess:
		cfg := n.VMess
		if cfg == nil || strings.TrimSpace(cfg.UUID) == "" {
			return "", "missing_uuid"
		}
		if n.TLS.Fingerprint != "" {
			return "", "cert_pinning_not_supported"
		}
		if n.TLS.Reality != nil {
			return "", "vmess_reality_not_supported"
		}
		if n.TLS.ECH != nil && n.TLS.ECH.Enable {
			return "", "ech_not_supported"
		}
		cipher := cfg.Cipher
		if cipher == "" {
			cipher = "auto"
		}
		tlsStr := ""
		if n.TLS.Enabled {
			tlsStr = "tls"
		}
		obj := map[string]any{
			"v":           "2",
			"ps":          name,
			"add":         n.Server,
			"port":        strconv.Itoa(n.Port),
			"id":          cfg.UUID,
			"aid":         strconv.Itoa(cfg.AlterID),
			"scy":         cipher,
			"net":         n.Transport.NormalizedNetwork(),
			"type":        n.Transport.GRPCMode,
			"host":        firstNonEmpty(n.Transport.XHTTPHost, n.Transport.Host),
			"path":        n.Transport.Path,
			"serviceName": n.Transport.ServiceName,
			"tls":         tlsStr,
			"sni":         n.TLS.SNI,
			"alpn":        strings.Join(n.TLS.ALPN, ","),
			"fp":          n.TLS.ClientFingerprint,
		}
		if obj["type"] == "" {
			obj["type"] = "none"
		}
		if n.Transport.NormalizedNetwork() != "grpc" {
			obj["type"] = "none"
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
		cfg := n.VLESS
		if cfg == nil || strings.TrimSpace(cfg.UUID) == "" {
			return "", "missing_uuid"
		}
		q := url.Values{}
		putTransportQuery(q, n.Transport)
		putRealityQuery(q, n.TLS)
		if n.TLS.Enabled || n.TLS.Reality != nil {
			putTLSQuery(q, n.TLS, "sni")
		}
		if cfg.Flow != "" {
			q.Set("flow", cfg.Flow)
		}
		enc := cfg.Encryption
		if enc == "" {
			enc = "none"
		}
		q.Set("encryption", enc)
		putBoolPtrQuery(q, "udp", n.UDP)
		u := &url.URL{
			Scheme:   "vless",
			User:     url.User(cfg.UUID),
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxyTrojan:
		cfg := n.Trojan
		if cfg == nil || cfg.Password == "" {
			return "", "missing_password"
		}
		if cfg.SSOptsEnabled {
			return "", "trojan_ss_opts_unsupported"
		}
		q := url.Values{}
		putTransportQuery(q, n.Transport)
		putRealityQuery(q, n.TLS)
		putTLSQuery(q, n.TLS, "sni")
		putBoolPtrQuery(q, "udp", n.UDP)
		u := &url.URL{
			Scheme:   "trojan",
			User:     url.User(cfg.Password),
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxyHysteria2:
		cfg := n.Hysteria2
		if cfg == nil || cfg.Password == "" {
			return "", "missing_password"
		}
		if cfg.RealmOpts {
			return "", "hy2_realm_unsupported"
		}
		q := url.Values{}
		if cfg.Ports != "" {
			q.Set("ports", cfg.Ports)
		}
		if cfg.HopInterval != "" {
			q.Set("hop-interval", cfg.HopInterval)
		}
		if cfg.Obfs != "" {
			q.Set("obfs", cfg.Obfs)
			q.Set("obfs-password", cfg.ObfsPassword)
		}
		if cfg.Up != "" {
			q.Set("up", cfg.Up)
		}
		if cfg.Down != "" {
			q.Set("down", cfg.Down)
		}
		if n.TLS.SNI != "" {
			q.Set("sni", n.TLS.SNI)
		}
		if n.TLS.SkipCertVerify != nil {
			q.Set("insecure", strconv.FormatBool(*n.TLS.SkipCertVerify))
		}
		if n.TLS.Fingerprint != "" {
			q.Set("pinSHA256", n.TLS.Fingerprint)
		}
		putBoolPtrQuery(q, "udp", n.UDP)
		u := &url.URL{
			Scheme:   "hysteria2",
			User:     url.User(cfg.Password),
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxyTUIC:
		cfg := n.TUIC
		if cfg == nil {
			return "", "missing_tuic_credentials"
		}
		if n.TLS.Fingerprint != "" {
			return "", "cert_pinning_not_supported"
		}
		if n.TLS.ECH != nil && n.TLS.ECH.Enable {
			return "", "ech_not_supported"
		}
		ver := cfg.Version
		if ver == 0 {
			if cfg.Token != "" && cfg.UUID == "" {
				ver = 4
			} else {
				ver = 5
			}
		}
		q := url.Values{}
		var user *url.Userinfo
		if ver == 4 {
			if cfg.Token == "" {
				return "", "missing_token"
			}
			user = url.User(cfg.Token)
		} else if ver == 5 {
			if cfg.UUID == "" || cfg.Password == "" {
				return "", "missing_tuic_credentials"
			}
			user = url.UserPassword(cfg.UUID, cfg.Password)
			q.Set("congestion_control", cfg.CongestionController)
		} else {
			return "", "tuic_version_unsupported"
		}
		if cfg.CongestionController != "" {
			q.Set("congestion_control", cfg.CongestionController)
		}
		if cfg.UDPRelayMode != "" {
			q.Set("udp_relay_mode", cfg.UDPRelayMode)
		}
		if cfg.ReduceRTT != nil {
			q.Set("reduce_rtt", strconv.FormatBool(*cfg.ReduceRTT))
		}
		if cfg.Ports != "" {
			q.Set("ports", cfg.Ports)
		}
		if cfg.HopInterval != "" {
			q.Set("hop-interval", cfg.HopInterval)
		}
		if n.TLS.SNI != "" {
			q.Set("sni", n.TLS.SNI)
		}
		if len(n.TLS.ALPN) > 0 {
			q.Set("alpn", strings.Join(n.TLS.ALPN, ","))
		}
		if n.TLS.SkipCertVerify != nil {
			q.Set("allow_insecure", strconv.FormatBool(*n.TLS.SkipCertVerify))
		}
		putBoolPtrQuery(q, "udp", n.UDP)
		u := &url.URL{
			Scheme:   "tuic",
			User:     user,
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxyAnyTLS:
		cfg := n.AnyTLS
		if cfg == nil || cfg.Password == "" {
			return "", "missing_password"
		}
		q := url.Values{}
		putTLSQuery(q, n.TLS, "sni")
		putBoolPtrQuery(q, "udp", n.UDP)
		u := &url.URL{
			Scheme:   "anytls",
			User:     url.User(cfg.Password),
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxySOCKS5:
		if n.TLS.Fingerprint != "" {
			return "", "cert_pinning_not_supported"
		}
		if n.TLS.ECH != nil && n.TLS.ECH.Enable {
			return "", "ech_not_supported"
		}
		cfg := n.SOCKS5
		scheme := "socks5"
		if n.TLS.Enabled {
			scheme = "socks5-tls"
		}
		var user *url.Userinfo
		if cfg != nil && (cfg.Username != "" || cfg.Password != "") {
			user = url.UserPassword(cfg.Username, cfg.Password)
		}
		q := url.Values{}
		if n.TLS.SNI != "" {
			q.Set("sni", n.TLS.SNI)
		}
		if n.TLS.SkipCertVerify != nil {
			q.Set("insecure", strconv.FormatBool(*n.TLS.SkipCertVerify))
		}
		u := &url.URL{
			Scheme:   scheme,
			User:     user,
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxyHTTP:
		if n.TLS.Fingerprint != "" {
			return "", "cert_pinning_not_supported"
		}
		if n.TLS.ECH != nil && n.TLS.ECH.Enable {
			return "", "ech_not_supported"
		}
		scheme := "http"
		if n.TLS.Enabled {
			scheme = "https"
		}
		var user *url.Userinfo
		if n.HTTP != nil && (n.HTTP.Username != "" || n.HTTP.Password != "") {
			user = url.UserPassword(n.HTTP.Username, n.HTTP.Password)
		}
		q := url.Values{}
		if n.TLS.SNI != "" {
			q.Set("sni", n.TLS.SNI)
		}
		if n.TLS.SkipCertVerify != nil {
			q.Set("insecure", strconv.FormatBool(*n.TLS.SkipCertVerify))
		}
		u := &url.URL{
			Scheme:   scheme,
			User:     user,
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxySnell:
		cfg := n.Snell
		if cfg == nil || cfg.PSK == "" {
			return "", "missing_psk"
		}
		ver := cfg.Version
		if ver == 0 {
			ver = 1
		}
		q := url.Values{}
		q.Set("version", strconv.Itoa(ver))
		if cfg.ObfsMode != "" {
			q.Set("obfs", cfg.ObfsMode)
		}
		if cfg.ObfsHost != "" {
			q.Set("obfs-host", cfg.ObfsHost)
		}
		if cfg.Mode != "" {
			q.Set("mode", cfg.Mode)
		}
		u := &url.URL{
			Scheme:   "snell",
			User:     url.User(cfg.PSK),
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

	case model.ProxyWireGuard:
		cfg := n.WireGuard
		if cfg == nil || cfg.PrivateKey == "" {
			return "", "missing_private_key"
		}
		if cfg.AmneziaWG {
			return "", "amneziawg_not_supported"
		}
		if len(cfg.Peers) > 0 {
			return "", "wireguard_multi_peer_unsupported"
		}
		if strings.TrimSpace(cfg.PublicKey) == "" {
			return "", "missing_public_key"
		}
		q := url.Values{}
		q.Set("publickey", normalizeWGKeyBase64(cfg.PublicKey))
		if cfg.PreSharedKey != "" {
			q.Set("presharedkey", normalizeWGKeyBase64(cfg.PreSharedKey))
		}
		if len(cfg.AllowedIPs) > 0 {
			q.Set("allowedips", strings.Join(cfg.AllowedIPs, ","))
		}
		if len(cfg.Reserved) > 0 {
			parts := make([]string, 0, len(cfg.Reserved))
			for _, r := range cfg.Reserved {
				parts = append(parts, strconv.Itoa(r))
			}
			q.Set("reserved", strings.Join(parts, ","))
		}
		addr := []string{}
		if cfg.SelfIP != "" {
			addr = append(addr, cfg.SelfIP)
		}
		if cfg.SelfIPv6 != "" {
			addr = append(addr, cfg.SelfIPv6)
		}
		if len(addr) > 0 {
			q.Set("address", strings.Join(addr, ","))
		}
		if cfg.MTU > 0 {
			q.Set("mtu", strconv.Itoa(cfg.MTU))
		}
		if cfg.KeepAlive > 0 {
			q.Set("keepalive", strconv.Itoa(cfg.KeepAlive))
		}
		if len(cfg.DNS) > 0 {
			q.Set("dns", strings.Join(cfg.DNS, ","))
		}
		u := &url.URL{
			Scheme:   "wireguard",
			User:     url.User(normalizeWGKeyBase64(cfg.PrivateKey)),
			Host:     shareEndpoint(n.Server, n.Port),
			RawQuery: q.Encode(),
			Fragment: name,
		}
		return u.String(), ""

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
	default:
		return "", "unsupported_protocol"
	}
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
	return ""
}
