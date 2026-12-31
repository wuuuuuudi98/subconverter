package parser

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"subconverter/internal/model"
)

func jsonString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch val := v.(type) {
		case string:
			if val != "" {
				return val
			}
		case float64:
			return strconv.FormatFloat(val, 'f', -1, 64)
		case json.Number:
			return val.String()
		case bool:
			return strconv.FormatBool(val)
		}
	}
	return ""
}

func jsonInt(m map[string]any, key string) int {
	n, _ := strconv.Atoi(jsonString(m, key))
	return n
}

func parseVMess(link string) (model.Proxy, bool) {
	rest := strings.TrimPrefix(link, "vmess://")
	restNoFrag := rest
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		restNoFrag = rest[:idx]
	}

	if decoded, ok := decodeBase64(restNoFrag); ok {
		var m map[string]any
		if err := json.Unmarshal([]byte(decoded), &m); err == nil {
			p := vmessFromJSON(m)
			if p.Server == "" || !p.ValidPort() || p.VMess.UUID == "" {
				return model.Proxy{}, false
			}
			return p, true
		}
	}

	return parseVMessURI(link)
}

func vmessFromJSON(m map[string]any) model.Proxy {
	network := strings.ToLower(jsonString(m, "net"))
	if network == "raw" {
		network = "tcp"
	}
	tlsStr := strings.ToLower(jsonString(m, "tls"))
	p := model.Proxy{
		Type:   model.ProxyVMess,
		Name:   jsonString(m, "ps"),
		Server: jsonString(m, "add"),
		Port:   jsonInt(m, "port"),
		VMess: &model.VMessConfig{
			UUID:    jsonString(m, "id"),
			AlterID: jsonInt(m, "aid"),
			Cipher:  jsonString(m, "scy", "security"),
		},
		Transport: model.TransportConfig{
			Network: network,
			Path:    jsonString(m, "path"),
			Host:    jsonString(m, "host"),
		},
	}
	if p.VMess.Cipher == "" {
		p.VMess.Cipher = "auto"
	}
	if tlsStr == "tls" || tlsStr == "true" {
		p.TLS.Enabled = true
	}
	p.TLS.SNI = jsonString(m, "sni")
	p.TLS.ALPN = splitALPN(jsonString(m, "alpn"))
	p.TLS.ClientFingerprint = jsonString(m, "fp")
	if ai := strings.ToLower(jsonString(m, "allowInsecure", "allow_insecure")); ai != "" {
		if b, ok := parseBool(ai); ok {
			p.TLS.SkipCertVerify = model.BoolPtr(b)
		}
	}
	if p.Transport.Network == "grpc" {
		if svc := jsonString(m, "serviceName", "service_name", "path"); svc != "" {
			p.Transport.ServiceName = svc
		}
		t := strings.ToLower(jsonString(m, "type"))
		if t == "gun" || t == "multi" {
			p.Transport.GRPCMode = t
		}
	}
	if p.Transport.Host != "" {
		p.Transport.Headers = map[string]string{"Host": p.Transport.Host}
	}
	return p
}

func parseVMessURI(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Proxy{}, false
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	port, ok := parsePort(u.Port())
	if !ok || uuid == "" || strings.TrimSpace(u.Hostname()) == "" {
		return model.Proxy{}, false
	}
	q := u.Query()
	network := strings.ToLower(firstQuery(q, "type", "net"))
	if network == "raw" {
		network = "tcp"
	}
	cipher := firstQuery(q, "scy", "encryption")
	if cipher == "" {
		cipher = "auto"
	}
	aid, _ := strconv.Atoi(q.Get("aid"))
	p := model.Proxy{
		Type:   model.ProxyVMess,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		VMess: &model.VMessConfig{
			UUID:    uuid,
			AlterID: aid,
			Cipher:  cipher,
		},
		Transport: model.TransportConfig{Network: network},
	}
	applyTransportQuery(&p.Transport, q)
	if network == "grpc" {
		if sn := q.Get("serviceName"); sn != "" {
			p.Transport.ServiceName = sn
		}
		if mode := q.Get("mode"); mode != "" {
			p.Transport.GRPCMode = mode
		}
	}
	sec := strings.ToLower(firstQuery(q, "tls", "security"))
	if sec == "tls" || sec == "true" {
		p.TLS.Enabled = true
	}
	applyTLSQuery(&p.TLS, q, "allowInsecure", "insecure")
	applyCommonQuery(&p, q)
	return p, true
}

func parseVLESS(link string) (model.Proxy, bool) {
	u, err := url.Parse(link)
	if err != nil {
		return model.Proxy{}, false
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	port, ok := parsePort(u.Port())
	if !ok || uuid == "" || u.Hostname() == "" {
		return model.Proxy{}, false
	}
	q := u.Query()
	network := strings.ToLower(q.Get("type"))
	if network == "raw" {
		network = "tcp"
	}
	if network == "" {
		network = "tcp"
	}
	p := model.Proxy{
		Type:   model.ProxyVLESS,
		Name:   fragmentName(link),
		Server: u.Hostname(),
		Port:   port,
		VLESS: &model.VLESSConfig{
			UUID:       uuid,
			Flow:       q.Get("flow"),
			Encryption: q.Get("encryption"),
		},
		Transport: model.TransportConfig{Network: network},
	}
	if p.VLESS.Encryption == "" {
		p.VLESS.Encryption = "none"
	}
	applyTransportQuery(&p.Transport, q)
	p.Transport.Network = network

	switch network {
	case "grpc":
		p.Transport.ServiceName = firstQuery(q, "serviceName", "service_name", "path")
		p.Transport.GRPCMode = q.Get("mode")
		p.Transport.GRPCAuthority = q.Get("authority")
		p.Transport.Path = ""
	case "xhttp":
		p.Transport.XHTTPMode = q.Get("mode")
		p.Transport.XHTTPHost = q.Get("host")
		if p.Transport.XHTTPHost != "" {
			p.Transport.Host = ""
		}
	}

	security := strings.ToLower(q.Get("security"))
	if security == "tls" || security == "reality" {
		p.TLS.Enabled = true
	}
	if security == "reality" || q.Get("pbk") != "" {
		p.TLS.Reality = &model.RealityConfig{
			PublicKey: q.Get("pbk"),
			ShortID:   q.Get("sid"),
		}
	}
	applyTLSQuery(&p.TLS, q, "allowInsecure", "insecure")
	applyCommonQuery(&p, q)
	return p, true
}
