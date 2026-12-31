package parser

import (
	"net/url"
	"strings"

	"subconverter/internal/model"
)

func parseTrojan(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Proxy{}, false
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	if password == "" {
		password = u.Query().Get("password")
	}
	port, ok := parsePort(u.Port())
	if !ok || password == "" || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	q := u.Query()
	p := model.Proxy{
		Type:   model.ProxyTrojan,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		Trojan: &model.TrojanConfig{Password: password},
	}
	applyTransportQuery(&p.Transport, q)
	switch strings.ToLower(p.Transport.Network) {
	case "", "tcp", "raw":
		p.Transport.Network = "tcp"
	case "grpc":
		p.Transport.ServiceName = firstQuery(q, "serviceName", "service_name", "path")
	}
	applyTLSQuery(&p.TLS, q, "allowInsecure", "insecure")
	if p.TLS.SNI == "" {
		if peer := q.Get("peer"); peer != "" {
			p.TLS.SNI = peer
		}
	}
	p.TLS.Enabled = true
	if sec := strings.ToLower(q.Get("security")); sec == "none" || sec == "false" {
		p.TLS.Enabled = false
	}
	if sec := strings.ToLower(q.Get("security")); sec == "reality" || q.Get("pbk") != "" {
		p.TLS.Reality = &model.RealityConfig{
			PublicKey: q.Get("pbk"),
			ShortID:   q.Get("sid"),
		}
	}
	if q.Get("pbk") != "" {
		p.TLS.Enabled = true
	}
	applyCommonQuery(&p, q)
	return p, true
}

func parseAnyTLS(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Proxy{}, false
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	if password == "" {
		password = u.Query().Get("password")
	}
	port, ok := parsePort(u.Port())
	if !ok || password == "" || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	q := u.Query()
	p := model.Proxy{
		Type:   model.ProxyAnyTLS,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		TLS:    model.TLSConfig{Enabled: true},
		AnyTLS: &model.AnyTLSConfig{Password: password},
	}
	applyTLSQuery(&p.TLS, q, "insecure", "allowInsecure")
	applyCommonQuery(&p, q)
	return p, true
}
