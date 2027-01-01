package parser

import (
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
)

const (
	flowArenaSize  = 32768
	maxFlowDepth   = 64
	maxYAMLDepth   = 128
	maxYAMLKVNodes = 2000000
)

var flowArena = sync.Pool{New: func() any {
	return new([flowArenaSize]kv)
}}

func parseFlowNode(raw string, arena []kv, cursor *int, node *kv, depth int) bool {
	if depth > maxFlowDepth {
		return false
	}
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || (raw[0] != '{' && raw[0] != '[') {
		node.v = unquote(raw, yamlFlow)
		return true
	}
	mapping := raw[0] == '{'
	last := raw[len(raw)-1]
	if (mapping && last != '}') || (!mapping && last != ']') {
		return false
	}
	var parts [64]string
	n, ok := splitDelim(raw[1:len(raw)-1], ',', yamlFlow, parts[:])
	if !ok || *cursor+n > len(arena) {
		return false
	}
	node.m = arena[*cursor : *cursor+n : *cursor+n]
	*cursor += n
	for i, part := range parts[:n] {
		child := &node.m[i]
		if mapping {
			key, value, ok := cutQuoted(part, ':', yamlKey)
			if !ok {
				return false
			}
			child.k, part = unquote(key, yamlFlow), value
		}
		if !parseFlowNode(part, arena, cursor, child, depth+1) {
			return false
		}
	}
	return true
}

type yamlKVWalker struct {
	budget int
	path   map[*yaml.Node]struct{}
}

func yamlNodeToKV(key string, n *yaml.Node) (kv, bool) {
	w := &yamlKVWalker{budget: maxYAMLKVNodes, path: make(map[*yaml.Node]struct{}, 64)}
	return w.toKV(key, n, 0)
}

func (w *yamlKVWalker) toKV(key string, n *yaml.Node, depth int) (kv, bool) {
	if depth > maxYAMLDepth {
		return kv{}, false
	}
	for n != nil && n.Kind == yaml.AliasNode {
		if depth > maxYAMLDepth {
			return kv{}, false
		}
		depth++
		n = n.Alias
	}
	if n == nil {
		return kv{}, false
	}
	if _, cyclic := w.path[n]; cyclic {
		return kv{}, false
	}
	w.budget--
	if w.budget < 0 {
		return kv{}, false
	}
	w.path[n] = struct{}{}
	defer delete(w.path, n)
	e := kv{k: key}
	switch n.Kind {
	case yaml.MappingNode:
		e.m = make(kvs, 0, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			child, ok := w.toKV(n.Content[i].Value, n.Content[i+1], depth+1)
			if !ok {
				return kv{}, false
			}
			e.m = append(e.m, child)
		}
	case yaml.SequenceNode:
		e.m = make(kvs, 0, len(n.Content))
		for _, item := range n.Content {
			child, ok := w.toKV("", item, depth+1)
			if !ok {
				return kv{}, false
			}
			e.m = append(e.m, child)
		}
	default:
		e.v = n.Value
	}
	return e, true
}

func clashKey(line string) string {
	key, _, ok := strings.Cut(line, ":")
	if !ok {
		return ""
	}
	key = strings.TrimSpace(key)
	key = strings.Trim(key, `"'`)
	switch key {
	case "proxies":
		return "proxies"
	case "Proxy":
		return "Proxy"
	}
	return ""
}

func parseClashYAML(raw string) (ParseResult, bool) {
	if strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return parseClashDocYAML(raw)
	}
	if (!strings.Contains(raw, "proxies") && !strings.Contains(raw, "Proxy")) || !strings.Contains(raw, ":") {
		return ParseResult{}, false
	}
	var legacy string
	triedModern := false
	recognized := false
	for rest := raw; rest != ""; {
		start := rest
		line, tail := nextLine(rest)
		rest = tail
		key := clashKey(strings.TrimSpace(line))
		if key == "" {
			continue
		}
		recognized = true
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		for rest != "" {
			next, tail := nextLine(rest)
			if next = strings.TrimRight(next, "\r"); next != "" && next[0] != ' ' && next[0] != '\t' && next[0] != '#' {
				break
			}
			rest = tail
		}
		chunk := start[:len(start)-len(rest)]
		if key == "proxies" && !triedModern {
			triedModern = true
			if res, ok := parseClashProxyChunk(chunk); ok && len(res.Nodes) > 0 {
				return res, true
			}
		} else if key == "Proxy" && legacy == "" {
			legacy = chunk
		}
		if triedModern && legacy != "" {
			break
		}
	}
	if !recognized {
		return ParseResult{}, false
	}
	if legacy != "" {
		if res, ok := parseClashProxyChunk(legacy); ok {
			return res, true
		}
	}
	return parseClashDocYAML(raw)
}

func parseClashProxyChunk(chunk string) (ParseResult, bool) {
	if strings.ContainsAny(chunk, "&*") {
		return ParseResult{}, false
	}
	header, rest := nextLine(chunk)
	_, value, _ := strings.Cut(strings.TrimSpace(header), ":")
	if value != "" && value != " []" {
		return parseClashDocYAML(chunk)
	}
	arena := flowArena.Get().(*[flowArenaSize]kv)
	cursor := 0
	defer func() {
		clear(arena[:cursor])
		flowArena.Put(arena)
	}()
	var local [256]kv
	entries := local[:0]
	for rest != "" {
		var line string
		line, rest = nextLine(rest)
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] != '-' || !strings.Contains(line, "{") {
			return parseClashDocYAML(chunk)
		}
		var node kv
		if !parseFlowNode(line[1:], arena[:], &cursor, &node, 0) || node.m == nil {
			return parseClashDocYAML(chunk)
		}
		entries = append(entries, node)
	}
	return clashResult(entries), true
}

func parseClashDocYAML(raw string) (ParseResult, bool) {
	var root yaml.Node
	if yaml.Unmarshal([]byte(raw), &root) != nil || len(root.Content) == 0 {
		return ParseResult{}, false
	}
	rootKV, ok := yamlNodeToKV("", root.Content[0])
	if !ok {
		return ParseResult{}, false
	}
	doc := rootKV.m
	list := doc.sub("proxies")
	if legacy := doc.sub("Proxy"); len(list) == 0 && legacy != nil {
		list = legacy
	}
	if list == nil {
		return ParseResult{}, false
	}
	return clashResult(list), true
}

func clashResult(list kvs) ParseResult {
	res := ParseResult{Nodes: make([]model.Proxy, 0, len(list))}
	for _, node := range list {
		res.add(parseClashProxyMap(node.m))
	}
	return res
}

func parseClashProxyMap(m kvs) (model.Proxy, bool) {
	p := model.Proxy{Name: m.str("name"), Server: strings.TrimSpace(m.str("server")), Port: m.intVal("port")}
	typ := strings.ToLower(strings.TrimSpace(m.str("type")))
	portOK := p.Server != "" && p.ValidPort()
	if typ == "" || (!portOK && typ != "wg" && typ != "wireguard") {
		return model.Proxy{}, false
	}
	applyKVCommon(&p, m, false)
	applyClashTLS(&p, m)
	switch typ {
	case "ssr", "shadowsocksr":
		cipher := strings.TrimSpace(m.str("cipher"))
		if cipher == "" {
			return model.Proxy{}, false
		}
		if cipher == "dummy" {
			cipher = "none"
		}
		p.Type, p.SSR = model.ProxySSR, &model.SSRConfig{
			Cipher: cipher, Password: m.str("password"), Protocol: m.str("protocol"), Obfs: m.str("obfs"),
			ProtocolParam: m.str("protocol-param", "protocolparam"), ObfsParam: m.str("obfs-param", "obfsparam"),
		}
	case "wg", "wireguard":
		cfg := clashWireGuard(m)
		if cfg.PrivateKey == "" || (!portOK && len(cfg.Peers) == 0) {
			return model.Proxy{}, false
		}
		p.Type, p.WireGuard = model.ProxyWireGuard, cfg
	default:
		if !configureProxy(&p, typ, m, false) {
			return model.Proxy{}, false
		}
	}
	switch p.Type {
	case model.ProxyVMess, model.ProxyVLESS, model.ProxyTrojan:
		parseClashTransport(&p, m)
	}
	return p, true
}

func clashWireGuard(m kvs) *model.WireGuardConfig {
	amnezia := m.sub("amnezia-wg-option")
	cfg := &model.WireGuardConfig{
		PrivateKey: m.str("private-key"), SelfIP: m.str("ip"), SelfIPv6: m.str("ipv6"),
		PublicKey: m.str("public-key"), PreSharedKey: m.str("pre-shared-key", "preshared-key"),
		AllowedIPs: m.strs("allowed-ips"), Reserved: m.ints("reserved"), DNS: m.strs("dns"),
		MTU: m.intVal("mtu"), KeepAlive: m.intVal("persistent-keepalive", "keepalive"),
		AmneziaWG: amnezia != nil, AmneziaWGOpts: amnezia.anyMap(),
	}
	for _, node := range m.sub("peers") {
		peer := node.m
		host, port := strings.TrimSpace(peer.str("server")), peer.intVal("port")
		if host != "" && validPort(port) {
			cfg.Peers = append(cfg.Peers, model.WireGuardPeer{
				Server: host, Port: port, PublicKey: peer.str("public-key"), PreSharedKey: peer.str("pre-shared-key", "preshared-key"),
				AllowedIPs: peer.strs("allowed-ips"), Reserved: peer.ints("reserved"), KeepAlive: peer.intVal("persistent-keepalive", "keepalive"),
			})
		}
	}
	return cfg
}

func applyClashSSPlugin(p *model.Proxy, m kvs) {
	opts := m.sub("plugin-opts")
	switch plugin := strings.ToLower(strings.TrimSpace(m.str("plugin"))); plugin {
	case "":
		setOBFS(p.SS, strings.TrimSpace(m.str("obfs")), m.str("obfs-host"), "")
	case "shadow-tls", "shadowtls":
		applyClashShadowTLS(&p.TLS, opts)
	case "obfs", "obfs-local", "simple-obfs":
		p.SS.Plugin, p.SS.PluginOpts = "obfs", normalizeOBFSOpts(opts.strMap())
	case "restls", "jls":
		p.TLS.UnsupportedOuterObfs = plugin
	default:
		p.SS.Plugin, p.SS.PluginOpts = plugin, opts.strMap()
	}
}

func applyClashTLS(p *model.Proxy, m kvs) {
	t := &p.TLS
	if ech := m.sub("ech-opts"); ech.boolean("enable", "enabled") {
		t.ECH = &model.ECHConfig{Enable: true, Config: ech.str("config")}
	}
	if ro := m.sub("reality-opts"); ro != nil {
		setReality(t, ro.str("public-key"), ro.str("short-id"), ro.str("mldsa65-verify"))
	}
	if opts := m.sub("shadow-tls-opts"); opts != nil {
		enabled := opts.boolPtr("enabled", "enable")
		if (enabled == nil || *enabled) && (opts.str("password") != "" || opts.str("sni", "host") != "") {
			applyClashShadowTLS(t, opts)
		}
	}
	for _, outer := range []string{"restls", "jls", "tlsmirror"} {
		if m.boolean(outer) || m.sub(outer+"-opts") != nil {
			t.UnsupportedOuterObfs = outer
		}
	}
}

func applyClashShadowTLS(t *model.TLSConfig, m kvs) {
	setShadowTLS(t, atoiDef(m.str("version"), 2), m.str("password"), m.str("sni", "host"))
	setStr(&t.Fingerprint, m.str("fingerprint"))
	setStr(&t.ClientFingerprint, m.str("client-fingerprint"))
	setStr(&t.ServerCertVerifyName, m.str("name-cert-verify"))
	if alpn := m.strs("alpn"); len(alpn) > 0 {
		t.ALPN = alpn
	}
	if skip := m.boolPtr("skip-cert-verify"); skip != nil {
		t.SkipCertVerify = skip
	}
	for _, e := range m {
		switch e.k {
		case "enabled", "enable", "version", "password", "sni", "host", "fingerprint", "client-fingerprint", "name-cert-verify", "alpn", "skip-cert-verify":
			continue
		}
		if t.ShadowTLS.ExtraOpts == nil {
			t.ShadowTLS.ExtraOpts = map[string]any{}
		}
		t.ShadowTLS.ExtraOpts[e.k] = scalarOrStr(e)
	}
}

func parseClashTransport(p *model.Proxy, m kvs) {
	t := &p.Transport
	t.Network = firstStr(strings.ToLower(strings.TrimSpace(m.str("network"))), "tcp")
	switch t.Network {
	case "ws", "httpupgrade":
		if ws := m.sub("ws-opts"); ws != nil {
			t.Path, t.Headers = ws.str("path"), ws.sub("headers").strMap()
			if t.Network == "ws" && ws.boolean("v2ray-http-upgrade") {
				t.Network = "httpupgrade"
			}
		} else if t.Network == "ws" {
			t.Path, t.Headers = m.str("ws-path"), m.sub("ws-headers").strMap()
		}
		t.Host = headerHost(t.Headers)
	case "grpc":
		g := m.sub("grpc-opts")
		t.ServiceName = g.str("grpc-service-name", "service-name")
		t.GRPCMode, t.GRPCAuthority = g.str("grpc-mode", "mode"), g.str("grpc-authority", "authority")
	case "h2":
		if h2 := m.sub("h2-opts"); h2 != nil {
			t.Path = h2.str("path")
			if hosts := h2.strs("host"); len(hosts) > 0 {
				t.Host = hosts[0]
			}
		}
	case "http":
		if ho := m.sub("http-opts"); ho != nil {
			if paths := ho.strs("path"); len(paths) > 0 {
				t.Path = paths[0]
			}
			headers := ho.sub("headers").strMap()
			t.Host = headerHost(headers)
		}
	case "xhttp":
		xo := m.sub("xhttp-opts")
		t.Path, t.XHTTPHost, t.Host, t.XHTTPMode = xo.str("path"), xo.str("host"), xo.str("host"), xo.str("mode")
	}
}
