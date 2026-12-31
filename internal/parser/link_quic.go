package parser

import (
	"net/url"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

func formatBandwidth(primary, mbps string) string {
	if v := strings.TrimSpace(primary); v != "" {
		return v
	}
	if v := strings.TrimSpace(mbps); v != "" {
		if _, err := strconv.Atoi(v); err == nil {
			return v + " Mbps"
		}
		return v
	}
	return ""
}

func parseHysteria2(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, ok := parsePort(portStr)
	if !ok {
		return model.Proxy{}, false
	}

	password := ""
	if u.User != nil {
		user := u.User.Username()
		if pw, has := u.User.Password(); has {
			if user != "" {
				password = user + ":" + pw
			} else {
				password = pw
			}
		} else {
			password = user
		}
	}
	q := u.Query()
	if password == "" {
		password = firstQuery(q, "password", "auth")
	}
	if password == "" {
		return model.Proxy{}, false
	}

	p := model.Proxy{
		Type:   model.ProxyHysteria2,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		TLS:    model.TLSConfig{Enabled: true},
		Hysteria2: &model.Hysteria2Config{
			Password: password,
		},
	}
	p.Hysteria2.Ports = firstQuery(q, "ports", "mport")
	p.Hysteria2.HopInterval = q.Get("hop-interval")
	p.Hysteria2.Obfs = q.Get("obfs")
	p.Hysteria2.ObfsPassword = q.Get("obfs-password")
	p.Hysteria2.Up = formatBandwidth(q.Get("up"), q.Get("upmbps"))
	p.Hysteria2.Down = formatBandwidth(q.Get("down"), q.Get("downmbps"))
	p.TLS.Fingerprint = q.Get("pinSHA256")
	applyTLSQuery(&p.TLS, q, "insecure", "allowInsecure")
	applyCommonQuery(&p, q)
	return p, true
}

func parseTUIC(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, ok := parsePort(portStr)
	if !ok {
		return model.Proxy{}, false
	}
	q := u.Query()
	cfg := &model.TUICConfig{}

	if u.User != nil {
		user := u.User.Username()
		if pass, has := u.User.Password(); has {
			cfg.Version = 5
			cfg.UUID = user
			cfg.Password = pass
		} else if user != "" {
			cfg.Version = 4
			cfg.Token = user
		}
	}
	if t := q.Get("token"); t != "" {
		cfg.Version = 4
		cfg.Token = t
	} else if uid := q.Get("uuid"); uid != "" {
		cfg.Version = 5
		cfg.UUID = uid
		cfg.Password = q.Get("password")
	}
	if cfg.Version == 0 {
		return model.Proxy{}, false
	}
	if cfg.Version == 5 && cfg.UUID == "" {
		return model.Proxy{}, false
	}
	if cfg.Version == 4 && cfg.Token == "" {
		return model.Proxy{}, false
	}

	cfg.CongestionController = firstQuery(q, "congestion_control", "congestion-controller")
	cfg.UDPRelayMode = firstQuery(q, "udp_relay_mode", "udp-relay-mode")
	if v := firstQuery(q, "reduce_rtt", "reduce-rtt"); v != "" {
		if b, ok := parseBool(v); ok {
			cfg.ReduceRTT = model.BoolPtr(b)
		}
	}
	cfg.Ports = firstQuery(q, "ports", "mport")
	cfg.HopInterval = q.Get("hop-interval")

	p := model.Proxy{
		Type:   model.ProxyTUIC,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		TLS:    model.TLSConfig{Enabled: true},
		TUIC:   cfg,
	}
	if sni := q.Get("sni"); sni != "" {
		p.TLS.SNI = sni
	}
	if v := firstQuery(q, "disable_sni", "disable-sni"); v != "" {
		if b, ok := parseBool(v); ok {
			p.TLS.DisableSNI = b
		}
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p.TLS.ALPN = splitALPN(alpn)
	}
	applyTLSQuery(&p.TLS, q, "allow_insecure", "allow-insecure", "insecure", "allowInsecure")
	applyCommonQuery(&p, q)
	return p, true
}
