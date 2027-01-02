package parser

import (
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"subconverter/internal/model"
)

const (
	singBoxParseMaxBytes = 16 << 20
	singBoxParseMaxDepth = 64
	singBoxParseMaxNodes = 500_000
)

// StripJSONComments 去掉 JSON 中的 // 与 /* */ 注释，保留换行，字符串内容不动。
func StripJSONComments(raw string) (string, bool) {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		if c == '"' {
			b.WriteByte(c)
			i++
			closed := false
			for i < len(raw) {
				c = raw[i]
				b.WriteByte(c)
				i++
				if c == '\\' && i < len(raw) {
					b.WriteByte(raw[i])
					i++
					continue
				}
				if c == '"' {
					closed = true
					break
				}
			}
			if !closed {
				return "", false
			}
			continue
		}
		if c == '/' && i+1 < len(raw) {
			switch raw[i+1] {
			case '/':
				b.WriteByte(' ')
				i += 2
				for i < len(raw) && raw[i] != '\n' {
					i++
				}
				continue
			case '*':
				b.WriteByte(' ')
				i += 2
				closed := false
				for i < len(raw) {
					if raw[i] == '*' && i+1 < len(raw) && raw[i+1] == '/' {
						i += 2
						closed = true
						break
					}
					if raw[i] == '\n' {
						b.WriteByte('\n')
					}
					i++
				}
				if !closed {
					return "", false
				}
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), true
}

// ParseJSONCBounded 解析带注释的 JSON，限制字节数、嵌套深度与节点总数，保留数字字面量。
func ParseJSONCBounded(raw string, maxBytes, maxDepth, maxNodes int) (any, error) {
	errInvalid := errors.New("JSON 格式有误或超出大小、嵌套与数量限制")
	if maxBytes > 0 && len(raw) > maxBytes {
		return nil, errInvalid
	}
	clean, ok := StripJSONComments(raw)
	if !ok || (maxBytes > 0 && len(clean) > maxBytes) {
		return nil, errInvalid
	}
	depth := 0
	inStr := false
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if inStr {
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if maxDepth > 0 && depth > maxDepth {
				return nil, errInvalid
			}
		case '}', ']':
			depth--
		}
	}
	dec := json.NewDecoder(strings.NewReader(clean))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, errInvalid
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errInvalid
	}
	budget := maxNodes
	if budget <= 0 {
		budget = 1_000_000
	}
	if !countJSONBudget(v, 1, maxDepth, &budget) {
		return nil, errInvalid
	}
	return v, nil
}

func countJSONBudget(v any, depth, maxDepth int, budget *int) bool {
	if maxDepth > 0 && depth > maxDepth {
		return false
	}
	*budget = *budget - 1
	if *budget < 0 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for _, val := range x {
			if !countJSONBudget(val, depth+1, maxDepth, budget) {
				return false
			}
		}
	case []any:
		for _, val := range x {
			if !countJSONBudget(val, depth+1, maxDepth, budget) {
				return false
			}
		}
	}
	return true
}

func sbInt(v any) (int, bool) {
	var n int64
	switch x := v.(type) {
	case json.Number:
		i, err := strconv.ParseInt(string(x), 10, 32)
		if err != nil {
			f, ferr := strconv.ParseFloat(string(x), 64)
			if ferr != nil || f != float64(int64(f)) {
				return 0, false
			}
			i = int64(f)
		}
		n = i
	case float64:
		if x != float64(int64(x)) {
			return 0, false
		}
		n = int64(x)
	default:
		return 0, false
	}
	if int64(int(n)) != n {
		return 0, false
	}
	return int(n), true
}

func sbString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func sbStrings(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, true
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func sbStrMap(v any) (map[string]string, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	out := make(map[string]string, len(m))
	for k, val := range m {
		switch x := val.(type) {
		case string:
			out[k] = x
		case []any:
			if len(x) != 1 {
				return nil, false
			}
			s, ok := x[0].(string)
			if !ok {
				return nil, false
			}
			out[k] = s
		default:
			return nil, false
		}
	}
	return out, true
}

func sbZeroValue(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case string:
		return x == ""
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		return err == nil && f == 0
	case float64:
		return x == 0
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	default:
		return false
	}
}

func sbCheckAllowed(m map[string]any, allowed string) bool {
	set := make(map[string]bool, 32)
	for _, k := range strings.Fields(allowed) {
		set[k] = true
	}
	for k, v := range m {
		if !set[k] && !sbZeroValue(v) {
			return false
		}
	}
	return true
}

func sbControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] == 127 {
			return true
		}
	}
	return false
}

func sbNetworkBoth(v any) bool {
	if v == nil {
		return true
	}
	arr, ok := v.([]any)
	if !ok {
		return false
	}
	hasTCP, hasUDP := false, false
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return false
		}
		switch s {
		case "tcp":
			hasTCP = true
		case "udp":
			hasUDP = true
		default:
			return false
		}
	}
	return hasTCP && hasUDP
}

func sbMultiplexOff(v any) bool {
	if v == nil {
		return true
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	if len(m) == 0 {
		return true
	}
	en, ok := m["enabled"].(bool)
	return ok && !en
}

func sbUDPOverTCP(v any) (bool, bool) {
	if v == nil {
		return false, true
	}
	switch x := v.(type) {
	case bool:
		return x, true
	case map[string]any:
		if !sbCheckAllowed(x, "enabled version") {
			return false, false
		}
		en, _ := x["enabled"].(bool)
		if !en {
			return false, true
		}
		if verRaw, ok := x["version"]; ok {
			ver, ok := sbInt(verRaw)
			if !ok || ver != 1 {
				return false, false
			}
		}
		return true, true
	default:
		return false, false
	}
}

func sbDurationSeconds(v any) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d%time.Second != 0 {
		return 0, false
	}
	return int(d / time.Second), true
}

func sbPluginOpts(raw string) map[string]string {
	out := map[string]string{}
	var parts [32]string
	n, _ := splitDelim(raw, ';', sipPlugin, parts[:])
	for _, part := range parts[:n] {
		if k, val, ok := cutQuoted(part, '=', sipPlugin); ok {
			k = strings.TrimSpace(unescapeField(k, false))
			if k != "" {
				out[k] = unescapeField(val, false)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sbTLSMapOrNil(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func sbTLSEnabledTrue(v any) bool {
	m := sbTLSMapOrNil(v)
	if m == nil {
		return false
	}
	b, ok := m["enabled"].(bool)
	return ok && b
}

func sbTLS(m map[string]any) (model.TLSConfig, bool) {
	var t model.TLSConfig
	if m == nil {
		return t, true
	}
	if !sbCheckAllowed(m, "enabled engine disable_sni server_name insecure alpn utls reality ech") {
		return t, false
	}
	if v, ok := m["engine"]; ok {
		s, ok := sbString(v)
		if !ok || (s != "" && s != "crypto") {
			return t, false
		}
	}
	en := false
	if v, ok := m["enabled"]; ok {
		b, ok := v.(bool)
		if !ok {
			return t, false
		}
		en = b
	}
	t.Enabled = en
	if v, ok := m["disable_sni"]; ok {
		b, ok := v.(bool)
		if !ok {
			return t, false
		}
		t.DisableSNI = b
	}
	if v, ok := m["server_name"]; ok {
		s, ok := sbString(v)
		if !ok || sbControlChars(s) {
			return t, false
		}
		t.SNI = s
	}
	if v, ok := m["insecure"]; ok {
		b, ok := v.(bool)
		if !ok {
			return t, false
		}
		if b {
			t.SkipCertVerify = model.BoolPtr(true)
		}
	}
	if v, ok := m["alpn"]; ok {
		arr, ok := sbStrings(v)
		if !ok {
			return t, false
		}
		t.ALPN = arr
	}
	if v, ok := m["utls"]; ok && !sbZeroValue(v) {
		u, ok := v.(map[string]any)
		if !ok || !sbCheckAllowed(u, "enabled fingerprint") {
			return t, false
		}
		ue, _ := u["enabled"].(bool)
		fp, okFp := sbOptString(u, "fingerprint")
		if !okFp {
			return t, false
		}
		if ue {
			if fp == "" {
				return t, false
			}
			t.ClientFingerprint = fp
		}
	}
	if v, ok := m["reality"]; ok && !sbZeroValue(v) {
		r, ok := v.(map[string]any)
		if !ok || !sbCheckAllowed(r, "enabled public_key short_id") {
			return t, false
		}
		re := false
		if ev, exists := r["enabled"]; exists {
			b, ok := ev.(bool)
			if !ok {
				return t, false
			}
			re = b
		}
		if re {
			pub, _ := r["public_key"].(string)
			short, _ := sbOptString(r, "short_id")
			if pub == "" {
				return t, false
			}
			t.Reality = &model.RealityConfig{PublicKey: pub, ShortID: short}
			t.Enabled = true
		}
	}
	if v, ok := m["ech"]; ok && !sbZeroValue(v) {
		e, ok := v.(map[string]any)
		if !ok || !sbCheckAllowed(e, "enabled config") {
			return t, false
		}
		ee, _ := e["enabled"].(bool)
		if ee {
			cfg := ""
			if cv, exists := e["config"]; exists {
				if s, ok := cv.(string); ok {
					cfg = s
				} else if lines, ok := sbStrings(cv); ok {
					cfg = strings.Join(lines, "\n")
				} else {
					return t, false
				}
			}
			t.ECH = &model.ECHConfig{Enable: true, Config: cfg}
		}
	}
	return t, true
}

func sbTransport(m map[string]any) (model.TransportConfig, bool) {
	var tr model.TransportConfig
	if m == nil {
		return tr, true
	}
	typ, _ := m["type"].(string)
	switch typ {
	case "ws":
		if !sbCheckAllowed(m, "type path headers") {
			return tr, false
		}
		p, ok := sbOptString(m, "path")
		if !ok {
			return tr, false
		}
		tr.Network, tr.Path = "ws", p
		if hv, exists := m["headers"]; exists && !sbZeroValue(hv) {
			h, ok := sbStrMap(hv)
			if !ok {
				return tr, false
			}
			tr.Headers = h
			tr.Host = headerHost(h)
		}
		return tr, true
	case "http":
		if !sbCheckAllowed(m, "type host path method") {
			return tr, false
		}
		if s, ok := sbOptString(m, "method"); !ok || (s != "" && s != "GET") {
			return tr, false
		}
		p, ok := sbOptString(m, "path")
		if !ok {
			return tr, false
		}
		tr.Network, tr.Path = "http", p
		if hv, exists := m["host"]; exists {
			hosts, ok := sbStrings(hv)
			if !ok || len(hosts) > 1 {
				return tr, false
			}
			if len(hosts) == 1 {
				tr.Host = hosts[0]
			}
		}
		return tr, true
	case "httpupgrade":
		if !sbCheckAllowed(m, "type host path") {
			return tr, false
		}
		host, ok1 := sbOptString(m, "host")
		p, ok2 := sbOptString(m, "path")
		if !ok1 || !ok2 {
			return tr, false
		}
		return model.TransportConfig{Network: "httpupgrade", Host: host, Path: p}, true
	case "grpc":
		if !sbCheckAllowed(m, "type service_name") {
			return tr, false
		}
		svc, ok := sbOptString(m, "service_name")
		if !ok {
			return tr, false
		}
		return model.TransportConfig{Network: "grpc", ServiceName: svc}, true
	default:
		return tr, false
	}
}

func singBoxNonNodeOutbound(t string) bool {
	switch t {
	case "selector", "urltest", "direct", "block", "dns":
		return true
	default:
		return false
	}
}

func sbOutboundToProxy(m map[string]any) (model.Proxy, bool) {
	typ, _ := m["type"].(string)
	tag, _ := m["tag"].(string)
	server, okSrv := sbString(m["server"])
	port, okPort := sbInt(m["server_port"])
	if tag == "" || sbControlChars(tag) || !okSrv || strings.TrimSpace(server) == "" || sbControlChars(server) || !okPort || !validPort(port) {
		return model.Proxy{}, false
	}
	if !sbNetworkBoth(m["network"]) {
		return model.Proxy{}, false
	}
	p := model.Proxy{Name: tag, Server: server, Port: port}

	switch typ {
	case "shadowsocks":
		if !sbCheckAllowed(m, "type tag server server_port detour network method password plugin plugin_opts udp_over_tcp multiplex") {
			return model.Proxy{}, false
		}
		if !sbMultiplexOff(m["multiplex"]) {
			return model.Proxy{}, false
		}
		method, ok1 := sbString(m["method"])
		pass, ok2 := sbString(m["password"])
		if !ok1 || method == "" || !ok2 || (method != "none" && pass == "") {
			return model.Proxy{}, false
		}
		uot, ok := sbUDPOverTCP(m["udp_over_tcp"])
		if !ok {
			return model.Proxy{}, false
		}
		cfg := &model.SSConfig{Cipher: method, Password: pass, UDPOverTCP: uot}
		plugin, ok := sbOptString(m, "plugin")
		popts, okPopts := sbOptString(m, "plugin_opts")
		if !ok || !okPopts || (plugin == "" && popts != "") {
			return model.Proxy{}, false
		}
		switch plugin {
		case "":
		case "obfs-local", "obfs", "simple-obfs":
			cfg.Plugin, cfg.PluginOpts = "obfs", sbPluginOpts(popts)
		case "v2ray-plugin":
			cfg.Plugin, cfg.PluginOpts = "v2ray-plugin", sbPluginOpts(popts)
		default:
			return model.Proxy{}, false
		}
		p.Type, p.SS = model.ProxySS, cfg
		return p, true
	case "vmess", "vless", "trojan":
		baseAllow := "type tag server server_port detour network tls transport multiplex"
		switch typ {
		case "vmess":
			baseAllow += " uuid security alter_id packet_encoding"
		case "vless":
			baseAllow += " uuid flow packet_encoding"
		case "trojan":
			baseAllow += " password"
		}
		if !sbCheckAllowed(m, baseAllow) || !sbMultiplexOff(m["multiplex"]) {
			return model.Proxy{}, false
		}
		if tv, exists := m["tls"]; exists && tv != nil {
			tm := sbTLSMapOrNil(tv)
			if tm == nil {
				return model.Proxy{}, false
			}
			t, ok := sbTLS(tm)
			if !ok {
				return model.Proxy{}, false
			}
			p.TLS = t
		}
		if trv, exists := m["transport"]; exists && !sbZeroValue(trv) {
			trm, ok := trv.(map[string]any)
			if !ok {
				return model.Proxy{}, false
			}
			tr, ok := sbTransport(trm)
			if !ok {
				return model.Proxy{}, false
			}
			p.Transport = tr
		}
		switch typ {
		case "vmess":
			uuid, _ := m["uuid"].(string)
			sec, ok := sbOptString(m, "security")
			if !ok || uuid == "" {
				return model.Proxy{}, false
			}
			switch sec {
			case "", "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
			case "chacha20-ietf-poly1305":
				sec = "chacha20-poly1305"
			default:
				return model.Proxy{}, false
			}
			aid := 0
			if av, exists := m["alter_id"]; exists {
				var okAID bool
				aid, okAID = sbInt(av)
				if !okAID {
					return model.Proxy{}, false
				}
			}
			if pe, exists := m["packet_encoding"]; exists {
				if s, ok := pe.(string); !ok || s != "xudp" {
					return model.Proxy{}, false
				}
			}
			p.Type, p.VMess = model.ProxyVMess, &model.VMessConfig{UUID: uuid, Cipher: sec, AlterID: aid}
		case "vless":
			uuid, _ := m["uuid"].(string)
			flow, okFlow := sbOptString(m, "flow")
			if !okFlow || uuid == "" {
				return model.Proxy{}, false
			}
			if pe, exists := m["packet_encoding"]; exists {
				if s, ok := pe.(string); !ok || s != "xudp" {
					return model.Proxy{}, false
				}
			}
			p.Type, p.VLESS = model.ProxyVLESS, &model.VLESSConfig{UUID: uuid, Flow: flow}
		case "trojan":
			pass, _ := m["password"].(string)
			if pass == "" || (m["tls"] != nil && !sbTLSEnabledTrue(m["tls"])) {
				return model.Proxy{}, false
			}
			p.Type, p.Trojan, p.TLS.Enabled = model.ProxyTrojan, &model.TrojanConfig{Password: pass}, true
		}
		return p, true
	case "hysteria2":
		if !sbCheckAllowed(m, "type tag server server_port detour network password server_ports hop_interval up_mbps down_mbps obfs tls") {
			return model.Proxy{}, false
		}
		pass, _ := m["password"].(string)
		if pass == "" || (m["tls"] != nil && !sbTLSEnabledTrue(m["tls"])) {
			return model.Proxy{}, false
		}
		cfg := &model.Hysteria2Config{Password: pass}
		if uv, exists := m["up_mbps"]; exists {
			u, ok := sbInt(uv)
			if !ok || u < 0 {
				return model.Proxy{}, false
			}
			if u > 0 {
				cfg.Up = strconv.Itoa(u)
			}
		}
		if dv, exists := m["down_mbps"]; exists {
			d, ok := sbInt(dv)
			if !ok || d < 0 {
				return model.Proxy{}, false
			}
			if d > 0 {
				cfg.Down = strconv.Itoa(d)
			}
		}
		if sp, exists := m["server_ports"]; exists && !sbZeroValue(sp) {
			ports, ok := sbStrings(sp)
			if !ok || len(ports) == 0 {
				return model.Proxy{}, false
			}
			for _, pstr := range ports {
				if pstr == "" || !strings.Contains(pstr, ":") {
					return model.Proxy{}, false
				}
			}
			cfg.Ports = strings.Join(ports, ",")
		}
		if hv, exists := m["hop_interval"]; exists {
			s, ok := sbString(hv)
			if !ok || s == "" {
				return model.Proxy{}, false
			}
			cfg.HopInterval = s
		}
		if ob, exists := m["obfs"]; exists && !sbZeroValue(ob) {
			om, ok := ob.(map[string]any)
			if !ok || !sbCheckAllowed(om, "type password") {
				return model.Proxy{}, false
			}
			ot, _ := om["type"].(string)
			if ot != "salamander" {
				return model.Proxy{}, false
			}
			op, _ := sbOptString(om, "password")
			cfg.Obfs, cfg.ObfsPassword = "salamander", op
		}
		if tv, exists := m["tls"]; exists {
			t, ok := sbTLS(sbTLSMapOrNil(tv))
			if !ok {
				return model.Proxy{}, false
			}
			p.TLS = t
		}
		p.Type, p.Hysteria2, p.TLS.Enabled = model.ProxyHysteria2, cfg, true
		return p, true
	case "tuic":
		if !sbCheckAllowed(m, "type tag server server_port detour network uuid password congestion_control udp_relay_mode zero_rtt_handshake heartbeat tls") {
			return model.Proxy{}, false
		}
		uuid, _ := m["uuid"].(string)
		pass, _ := m["password"].(string)
		if uuid == "" || pass == "" || (m["tls"] != nil && !sbTLSEnabledTrue(m["tls"])) {
			return model.Proxy{}, false
		}
		cfg := &model.TUICConfig{Version: 5, UUID: uuid, Password: pass}
		var okCC, okURM bool
		cfg.CongestionController, okCC = sbOptString(m, "congestion_control")
		cfg.UDPRelayMode, okURM = sbOptString(m, "udp_relay_mode")
		if !okCC || !okURM {
			return model.Proxy{}, false
		}
		if zr, exists := m["zero_rtt_handshake"]; exists {
			b, ok := zr.(bool)
			if !ok {
				return model.Proxy{}, false
			}
			cfg.ReduceRTT = model.BoolPtr(b)
		}
		if hb, exists := m["heartbeat"]; exists {
			secs, ok := sbDurationSeconds(hb)
			if !ok || secs <= 0 {
				return model.Proxy{}, false
			}
			cfg.HeartbeatInterval = secs
		}
		if tv, exists := m["tls"]; exists {
			t, ok := sbTLS(sbTLSMapOrNil(tv))
			if !ok {
				return model.Proxy{}, false
			}
			p.TLS = t
		}
		p.Type, p.TUIC, p.TLS.Enabled = model.ProxyTUIC, cfg, true
		return p, true
	case "anytls":
		if !sbCheckAllowed(m, "type tag server server_port detour network password idle_session_check_interval idle_session_timeout min_idle_session tls") {
			return model.Proxy{}, false
		}
		pass, _ := m["password"].(string)
		if pass == "" || (m["tls"] != nil && !sbTLSEnabledTrue(m["tls"])) {
			return model.Proxy{}, false
		}
		cfg := &model.AnyTLSConfig{Password: pass}
		if v, exists := m["idle_session_check_interval"]; exists {
			secs, ok := sbDurationSeconds(v)
			if !ok {
				return model.Proxy{}, false
			}
			cfg.IdleSessionCheckInterval = secs
		}
		if v, exists := m["idle_session_timeout"]; exists {
			secs, ok := sbDurationSeconds(v)
			if !ok {
				return model.Proxy{}, false
			}
			cfg.IdleSessionTimeout = secs
		}
		if v, exists := m["min_idle_session"]; exists {
			n, ok := sbInt(v)
			if !ok {
				return model.Proxy{}, false
			}
			cfg.MinIdleSession = n
		}
		if tv, exists := m["tls"]; exists {
			t, ok := sbTLS(sbTLSMapOrNil(tv))
			if !ok {
				return model.Proxy{}, false
			}
			p.TLS = t
		}
		p.Type, p.AnyTLS, p.TLS.Enabled = model.ProxyAnyTLS, cfg, true
		return p, true
	case "ssh":
		if !sbCheckAllowed(m, "type tag server server_port detour user password private_key private_key_passphrase host_key") {
			return model.Proxy{}, false
		}
		user, _ := m["user"].(string)
		pass, _ := sbOptString(m, "password")
		if user == "" {
			return model.Proxy{}, false
		}
		cfg := &model.SSHConfig{Username: user, Password: pass}
		if pk, exists := m["private_key"]; exists {
			keys, ok := sbStrings(pk)
			if !ok || len(keys) > 1 {
				return model.Proxy{}, false
			}
			if len(keys) == 1 {
				cfg.PrivateKey = keys[0]
			}
		}
		if pass == "" && cfg.PrivateKey == "" {
			return model.Proxy{}, false
		}
		pp, okPP := sbOptString(m, "private_key_passphrase")
		if !okPP {
			return model.Proxy{}, false
		}
		cfg.PrivateKeyPassphrase = pp
		if hk, exists := m["host_key"]; exists {
			keys, ok := sbStrings(hk)
			if !ok {
				return model.Proxy{}, false
			}
			cfg.HostKeys = keys
		}
		p.Type, p.SSH = model.ProxySSH, cfg
		return p, true
	case "socks":
		if !sbCheckAllowed(m, "type tag server server_port detour version username password network") {
			return model.Proxy{}, false
		}
		if ver, exists := m["version"]; exists {
			s, ok := sbString(ver)
			if !ok || s != "5" {
				return model.Proxy{}, false
			}
		}
		u, ok1 := sbOptString(m, "username")
		pw, ok2 := sbOptString(m, "password")
		if !ok1 || !ok2 {
			return model.Proxy{}, false
		}
		p.Type, p.SOCKS5 = model.ProxySOCKS5, &model.SOCKS5Config{Username: u, Password: pw}
		return p, true
	case "http":
		if !sbCheckAllowed(m, "type tag server server_port detour username password headers tls") {
			return model.Proxy{}, false
		}
		u, ok1 := sbOptString(m, "username")
		pw, ok2 := sbOptString(m, "password")
		if !ok1 || !ok2 {
			return model.Proxy{}, false
		}
		cfg := &model.HTTPConfig{Username: u, Password: pw}
		if hv, exists := m["headers"]; exists && !sbZeroValue(hv) {
			h, ok := sbStrMap(hv)
			if !ok {
				return model.Proxy{}, false
			}
			cfg.Headers = h
		}
		if tv, exists := m["tls"]; exists && tv != nil {
			tm := sbTLSMapOrNil(tv)
			if tm == nil {
				return model.Proxy{}, false
			}
			t, ok := sbTLS(tm)
			if !ok {
				return model.Proxy{}, false
			}
			p.TLS = t
		}
		p.Type, p.HTTP = model.ProxyHTTP, cfg
		return p, true
	default:
		return model.Proxy{}, false
	}
}

func sbOptString(m map[string]any, key string) (string, bool) {
	v, exists := m[key]
	if !exists {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

// parseSingBox 识别含 outbounds 的 sing-box JSON，跳过组、内置出站与模型无法表达的节点。
func parseSingBox(raw string) (ParseResult, bool) {
	if !strings.Contains(raw, "outbounds") && !strings.Contains(raw, "endpoints") {
		return ParseResult{}, false
	}
	v, err := ParseJSONCBounded(raw, singBoxParseMaxBytes, singBoxParseMaxDepth, singBoxParseMaxNodes)
	if err != nil {
		return ParseResult{}, false
	}
	root, ok := v.(map[string]any)
	if !ok {
		return ParseResult{}, false
	}
	items, ok := root["outbounds"].([]any)
	if !ok {
		// 只有 endpoints 没有 outbounds 的完整 sing-box 配置：没有可拆出的本地节点，直接视为已识别以避免回退 parseLines 误报坏行。
		if _, hasRoute := root["route"].(map[string]any); hasRoute {
			if eps, hasEp := root["endpoints"].([]any); hasEp && len(eps) > 0 {
				return ParseResult{}, true
			}
		}
		return ParseResult{}, false
	}

	type cand struct {
		idx    int
		tag    string
		detour string
		proxy  model.Proxy
	}
	var cands []cand
	nonNode := make([]bool, len(items))
	seen := make(map[string]bool, len(items))
	groupTags := make(map[string]bool)
	groupMembers := make(map[string][]string)
	directTags := make(map[string]bool)
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := m["type"].(string)
		if singBoxNonNodeOutbound(typ) {
			nonNode[i] = true
			tag, _ := m["tag"].(string)
			if tag != "" {
				if typ == "selector" || typ == "urltest" {
					groupTags[tag] = true
					if arr, ok := m["outbounds"].([]any); ok {
						for _, v := range arr {
							if s, ok := v.(string); ok && s != "" {
								groupMembers[tag] = append(groupMembers[tag], s)
							}
						}
					}
				} else if typ == "direct" {
					directTags[tag] = true
				}
			}
			continue
		}
		p, ok := sbOutboundToProxy(m)
		tag, _ := m["tag"].(string)
		if !ok || seen[tag] {
			continue
		}
		det := ""
		if dv, exists := m["detour"]; exists && !sbZeroValue(dv) {
			s, ok := dv.(string)
			if !ok || s == "" {
				continue
			}
			det = s
		}
		seen[tag] = true
		cands = append(cands, cand{idx: i, tag: tag, detour: det, proxy: p})
	}

	// detour 指向 selector/urltest 组或 direct 出站是合法用法：这些目标不是节点名，不应因不在 alive 节点表而丢弃节点。
	nodeCandTags := make(map[string]bool, len(cands))
	for _, c := range cands {
		nodeCandTags[c.tag] = true
	}
	groupReaches := func(gTag, target string) bool {
		seenG := map[string]bool{}
		stack := []string{gTag}
		for len(stack) > 0 {
			g := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seenG[g] {
				continue
			}
			seenG[g] = true
			for _, mb := range groupMembers[g] {
				if mb == target {
					return true
				}
				if groupTags[mb] {
					stack = append(stack, mb)
				}
			}
		}
		return false
	}

	alive := make(map[string]bool, len(cands))
	for _, c := range cands {
		alive[c.tag] = true
	}
	for _, c := range cands {
		if c.detour == "" || nodeCandTags[c.detour] {
			continue
		}
		okExt := directTags[c.detour] || (groupTags[c.detour] && !groupReaches(c.detour, c.tag))
		if !okExt {
			// 目标不存在或形成 detour-成员环：不静默变直连，节点按无法解析计数进入 BadLines 提示。
			alive[c.tag] = false
		}
	}
	for changed := true; changed; {
		changed = false
		for _, c := range cands {
			if alive[c.tag] && c.detour != "" && !alive[c.detour] && !directTags[c.detour] && !groupTags[c.detour] {
				alive[c.tag] = false
				changed = true
			}
		}
	}

	adj := make(map[string][]string, len(cands))
	rev := make(map[string][]string, len(cands))
	indeg := make(map[string]int, len(cands))
	for _, c := range cands {
		if alive[c.tag] && c.detour != "" && nodeCandTags[c.detour] {
			adj[c.tag] = append(adj[c.tag], c.detour)
			rev[c.detour] = append(rev[c.detour], c.tag)
			indeg[c.detour]++
		}
	}
	queue := make([]string, 0, len(cands))
	for _, c := range cands {
		if alive[c.tag] && indeg[c.tag] == 0 {
			queue = append(queue, c.tag)
		}
	}
	for h := 0; h < len(queue); h++ {
		for _, nx := range adj[queue[h]] {
			indeg[nx]--
			if indeg[nx] == 0 {
				queue = append(queue, nx)
			}
		}
	}
	badChain := make(map[string]bool)
	var seed []string
	for _, c := range cands {
		if alive[c.tag] && indeg[c.tag] > 0 {
			badChain[c.tag] = true
			seed = append(seed, c.tag)
		}
	}
	for h := 0; h < len(seed); h++ {
		for _, up := range rev[seed[h]] {
			if !badChain[up] {
				badChain[up] = true
				seed = append(seed, up)
			}
		}
	}

	res := ParseResult{Nodes: make([]model.Proxy, 0, len(cands))}
	outIdx := make(map[int]bool, len(cands))
	for _, c := range cands {
		if alive[c.tag] && !badChain[c.tag] {
			p := c.proxy
			p.UnderlyingProxy = c.detour
			res.Nodes = append(res.Nodes, p)
			outIdx[c.idx] = true
		}
	}
	for i := range items {
		if !nonNode[i] && !outIdx[i] {
			res.BadLines++
		}
	}
	return res, true
}
