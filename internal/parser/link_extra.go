package parser

import (
	"net/url"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

func parseSOCKS(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "1080"
	}
	port, ok := parsePort(portStr)
	if !ok {
		return model.Proxy{}, false
	}
	cfg := &model.SOCKS5Config{}
	if u.User != nil {
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	scheme := strings.ToLower(u.Scheme)
	p := model.Proxy{
		Type:   model.ProxySOCKS5,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		SOCKS5: cfg,
	}
	if scheme == "socks5-tls" {
		p.TLS.Enabled = true
	}
	q := u.Query()
	if v := firstQuery(q, "tls", "security"); v != "" {
		if b, ok := parseBool(v); ok {
			p.TLS.Enabled = b
		} else if strings.EqualFold(v, "tls") {
			p.TLS.Enabled = true
		}
	}
	applyTLSQuery(&p.TLS, q, "insecure", "allowInsecure", "allow_insecure")
	applyCommonQuery(&p, q)
	return p, true
}

func parseHTTPProxy(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	q := u.Query()
	isTLS := strings.EqualFold(u.Scheme, "https")
	if v := firstQuery(q, "tls", "security"); v != "" {
		if b, ok := parseBool(v); ok {
			isTLS = b
		} else if strings.EqualFold(v, "tls") {
			isTLS = true
		}
	}
	defaultPort := "80"
	if isTLS {
		defaultPort = "443"
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = defaultPort
	}
	port, ok := parsePort(portStr)
	if !ok {
		return model.Proxy{}, false
	}
	cfg := &model.HTTPConfig{}
	if u.User != nil {
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	if cfg.Username == "" {
		cfg.Username = q.Get("username")
	}
	if cfg.Password == "" {
		cfg.Password = q.Get("password")
	}
	p := model.Proxy{
		Type:   model.ProxyHTTP,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		HTTP:   cfg,
	}
	p.TLS.Enabled = isTLS
	applyTLSQuery(&p.TLS, q, "insecure", "allowInsecure", "allow_insecure")
	applyCommonQuery(&p, q)
	return p, true
}

func parseSnell(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
	}
	if psk == "" {
		psk = u.Query().Get("psk")
	}
	port, ok := parsePort(u.Port())
	if !ok || psk == "" {
		return model.Proxy{}, false
	}
	q := u.Query()
	version := 1
	if v := q.Get("version"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			version = n
		}
	}
	return model.Proxy{
		Type:   model.ProxySnell,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		Snell: &model.SnellConfig{
			PSK:      psk,
			Version:  version,
			ObfsMode: q.Get("obfs"),
			ObfsHost: q.Get("obfs-host"),
			Mode:     q.Get("mode"),
		},
	}, true
}

func parseIntList(s string) []int {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '/' || r == ';' || r == ' '
	})
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		if n, err := strconv.Atoi(strings.TrimSpace(f)); err == nil {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseStringList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseWireGuard(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	priv := ""
	if u.User != nil {
		priv = u.User.Username()
	}
	q := u.Query()
	if priv == "" {
		priv = q.Get("privatekey")
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "51820"
	}
	port, ok := parsePort(portStr)
	if !ok || priv == "" {
		return model.Proxy{}, false
	}

	cfg := &model.WireGuardConfig{
		PrivateKey:   priv,
		PublicKey:    firstQuery(q, "publickey", "public-key", "public_key"),
		PreSharedKey: firstQuery(q, "presharedkey", "preshared-key", "preshared_key"),
		AllowedIPs:   parseStringList(firstQuery(q, "allowedips", "allowed-ips", "allowed_ips")),
		Reserved:     parseIntList(q.Get("reserved")),
	}
	if cfg.PublicKey == "" {
		return model.Proxy{}, false
	}
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu > 0 {
		cfg.MTU = mtu
	}
	if ka, err := strconv.Atoi(firstQuery(q, "keepalive", "persistent-keepalive")); err == nil && ka > 0 {
		cfg.KeepAlive = ka
	}
	if dns := q.Get("dns"); dns != "" {
		cfg.DNS = strings.FieldsFunc(dns, func(r rune) bool { return r == ',' || r == ';' || r == ' ' })
	}
	if addr := q.Get("address"); addr != "" {
		for _, a := range strings.Split(addr, ",") {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			if strings.Contains(a, ":") {
				cfg.SelfIPv6 = a
			} else {
				cfg.SelfIP = a
			}
		}
	}
	if cfg.AllowedIPs == nil {
		cfg.AllowedIPs = []string{"0.0.0.0/0", "::/0"}
	}
	return model.Proxy{
		Type:      model.ProxyWireGuard,
		Name:      fragmentName(link),
		Server:    u.Hostname(),
		Port:      port,
		WireGuard: cfg,
	}, true
}
