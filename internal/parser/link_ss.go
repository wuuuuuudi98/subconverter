package parser

import (
	"net/url"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

func parseSS(link string) (model.Proxy, bool) {
	rest := strings.TrimPrefix(link, "ss://")
	name := fragmentName(rest)
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}

	query := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		query = rest[idx+1:]
		rest = rest[:idx]
	}
	q, _ := url.ParseQuery(query)

	method, password, hostport := "", "", rest
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		userinfo := rest[:at]
		hostport = rest[at+1:]
		if strings.Contains(userinfo, ":") {
			parts := strings.SplitN(userinfo, ":", 2)
			method, password = unescapeOnce(parts[0]), unescapeOnce(parts[1])
		} else if decoded, ok := decodeBase64(userinfo); ok {
			parts := strings.SplitN(decoded, ":", 2)
			if len(parts) != 2 {
				return model.Proxy{}, false
			}
			method, password = parts[0], parts[1]
		} else {
			return model.Proxy{}, false
		}
	} else {
		decoded, ok := decodeBase64(rest)
		if !ok {
			return model.Proxy{}, false
		}
		at := strings.LastIndexByte(decoded, '@')
		if at < 0 {
			return model.Proxy{}, false
		}
		userParts := strings.SplitN(decoded[:at], ":", 2)
		if len(userParts) != 2 {
			return model.Proxy{}, false
		}
		method, password = userParts[0], userParts[1]
		hostport = decoded[at+1:]
	}

	if slash := strings.IndexByte(hostport, '/'); slash >= 0 {
		hostport = hostport[:slash]
	}

	host, port, ok := parseHostPort(hostport)
	if !ok || method == "" {
		return model.Proxy{}, false
	}

	p := model.Proxy{
		Type:   model.ProxySS,
		Name:   name,
		Server: host,
		Port:   port,
		SS: &model.SSConfig{
			Cipher:   method,
			Password: password,
		},
	}
	applyCommonQuery(&p, q)
	if v := q.Get("udp-over-tcp"); v != "" {
		if b, ok := parseBool(v); ok {
			p.SS.UDPOverTCP = b
		}
	}

	if pluginRaw := q.Get("plugin"); pluginRaw != "" {
		applySSPlugin(&p, pluginRaw, q)
	}
	return p, true
}

func splitSIP002Plugin(raw string) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			cur.WriteByte('\\')
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == ';' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	return parts
}

func cutSIP002KV(seg string) (string, string, bool) {
	escaped := false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '=' {
			return seg[:i], seg[i+1:], true
		}
	}
	return "", "", false
}

func unescapeSIP002(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		b.WriteByte(c)
	}
	if escaped {
		b.WriteByte('\\')
	}
	return b.String()
}

func applySSPlugin(p *model.Proxy, pluginRaw string, q url.Values) {
	segs := splitSIP002Plugin(pluginRaw)
	opts := map[string]string{}
	name := ""
	if len(segs) > 0 {
		if _, _, hasEq := cutSIP002KV(segs[0]); !hasEq {
			name = strings.ToLower(strings.TrimSpace(unescapeSIP002(segs[0])))
			segs = segs[1:]
		}
	}
	for _, seg := range segs {
		if k, v, ok := cutSIP002KV(seg); ok {
			key := strings.TrimSpace(unescapeSIP002(k))
			val := unescapeSIP002(v)
			if key != "" {
				opts[key] = val
			}
		}
	}
	for k, vs := range q {
		if strings.HasPrefix(k, "plugin-opts.") && len(vs) > 0 {
			opts[strings.TrimPrefix(k, "plugin-opts.")] = vs[0]
		}
	}

	switch name {
	case "shadow-tls", "shadowtls":
		ver := 2
		if v := opts["version"]; v != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
				ver = n
			}
		}
		sni := opts["sni"]
		if sni == "" {
			sni = opts["host"]
		}
		p.TLS.Enabled = true
		p.TLS.ShadowTLS = &model.ShadowTLSConfig{
			Version:  ver,
			Password: opts["password"],
			SNI:      sni,
		}
		return
	case "obfs", "obfs-local", "simple-obfs":
		p.SS.Plugin = "obfs"
		if v, ok := opts["obfs"]; ok {
			if _, hasMode := opts["mode"]; !hasMode {
				opts["mode"] = v
			}
			delete(opts, "obfs")
		}
		if v, ok := opts["obfs-host"]; ok {
			if _, hasHost := opts["host"]; !hasHost {
				opts["host"] = v
			}
			delete(opts, "obfs-host")
		}
		if v, ok := opts["obfs-uri"]; ok {
			if _, hasURI := opts["uri"]; !hasURI {
				opts["uri"] = v
			}
			delete(opts, "obfs-uri")
		}
	default:
		p.SS.Plugin = name
	}
	if len(opts) > 0 {
		p.SS.PluginOpts = opts
	}
}

func parseSSR(link string) (model.Proxy, bool) {
	rest := strings.TrimPrefix(link, "ssr://")
	name := fragmentName(rest)
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}
	decoded, ok := decodeBase64(rest)
	if !ok {
		return model.Proxy{}, false
	}

	paramStr := ""
	if idx := strings.Index(decoded, "/?"); idx >= 0 {
		paramStr = decoded[idx+2:]
		decoded = decoded[:idx]
	} else if idx := strings.IndexByte(decoded, '?'); idx >= 0 {
		paramStr = decoded[idx+1:]
		decoded = decoded[:idx]
	}

	fields := strings.Split(decoded, ":")
	if len(fields) != 6 {
		return model.Proxy{}, false
	}
	host := fields[0]
	port, ok := parsePort(fields[1])
	if !ok || host == "" {
		return model.Proxy{}, false
	}
	password, ok := decodeBase64(fields[5])
	if !ok {
		return model.Proxy{}, false
	}

	q, _ := url.ParseQuery(paramStr)
	decodeParam := func(key string) string {
		v := q.Get(key)
		if v == "" {
			return ""
		}
		if d, ok := decodeBase64(v); ok {
			return d
		}
		return v
	}
	if r := decodeParam("remarks"); r != "" {
		name = r
	}

	return model.Proxy{
		Type:   model.ProxySSR,
		Name:   name,
		Server: host,
		Port:   port,
		SSR: &model.SSRConfig{
			Cipher:        fields[3],
			Password:      password,
			Protocol:      fields[2],
			ProtocolParam: decodeParam("protoparam"),
			Obfs:          fields[4],
			ObfsParam:     decodeParam("obfsparam"),
		},
	}, true
}
