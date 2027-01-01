package emit

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

//go:embed templates/singbox/*.json
var singboxTemplateFS embed.FS

func init() {
	RegisterBuiltinFS("singbox", ".json", singboxTemplateFS, "templates/singbox")
	RegisterValidator("singbox", validateSingBoxTemplate)
}

func validateSingBoxTemplate(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") {
		return fmt.Errorf("singbox template must be a JSON object")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return fmt.Errorf("invalid singbox template JSON: %w", err)
	}
	rawOut, ok := doc["outbounds"]
	if !ok {
		return fmt.Errorf("singbox template missing outbounds field")
	}
	if _, ok := rawOut.([]any); !ok {
		return fmt.Errorf("singbox template outbounds must be a JSON array")
	}
	if rawEp, exists := doc["endpoints"]; exists && rawEp != nil {
		if _, ok := rawEp.([]any); !ok {
			return fmt.Errorf("singbox template endpoints must be a JSON array")
		}
	}
	if !strings.Contains(raw, "{{OUTBOUNDS}}") {
		return fmt.Errorf("singbox template must include {{OUTBOUNDS}} placeholder")
	}
	dummyOutbounds := []map[string]any{
		{"type": "http", "tag": "dummy-node-1", "server": "127.0.0.1", "server_port": 8080},
	}
	dummyEndpoints := []map[string]any{
		{"type": "wireguard", "tag": "dummy-wg-1", "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	}
	rendered, err := renderSingBoxTemplate(raw, dummyOutbounds, dummyEndpoints, []string{"dummy-node-1", "dummy-wg-1"}, nil)
	if err != nil {
		return err
	}
	var outDoc map[string]any
	if err := json.Unmarshal([]byte(rendered), &outDoc); err != nil {
		return fmt.Errorf("singbox template renders to invalid JSON: %w", err)
	}
	outList, ok := outDoc["outbounds"].([]any)
	if !ok {
		return fmt.Errorf("singbox rendered outbounds must be a JSON array")
	}
	foundDummy := false
	for _, item := range outList {
		if m, ok := item.(map[string]any); ok && m["tag"] == "dummy-node-1" && m["type"] == "http" {
			foundDummy = true
			break
		}
	}
	if !foundDummy {
		return fmt.Errorf("singbox template must place {{OUTBOUNDS}} inside top-level outbounds array")
	}
	epList, ok := outDoc["endpoints"].([]any)
	if !ok {
		return fmt.Errorf("singbox template must preserve WireGuard endpoints array")
	}
	foundWG := false
	for _, item := range epList {
		if m, ok := item.(map[string]any); ok && m["tag"] == "dummy-wg-1" && m["type"] == "wireguard" {
			foundWG = true
			break
		}
	}
	if !foundWG {
		return fmt.Errorf("singbox template defines endpoints without {{ENDPOINTS}} placeholder")
	}
	return nil
}

func ExportSingBox(nodes []model.Proxy) (string, report.Report, error) {
	return ExportSingBoxWithTemplate(nodes, EffectiveDefaultTemplateFor("singbox"))
}

func ExportSingBoxResolved(nodes []model.Proxy, rt ResolvedTemplate) (string, report.Report, error) {
	if !rt.Valid() || rt.target != "singbox" {
		return ExportSingBoxWithTemplate(nodes, rt.name)
	}
	outbounds, endpoints, names, rep := buildSingBoxNodes(nodes)
	out, err := renderSingBoxTemplate(rt.entry.raw, outbounds, endpoints, names, &rep)
	if err != nil {
		return "", rep, err
	}
	return out, rep, nil
}

func ExportSingBoxWithModules(nodes []model.Proxy, rt ResolvedTemplate, mods TemplateModules) (string, report.Report, error) {
	if mods.IsEmpty() {
		return ExportSingBoxResolved(nodes, rt)
	}
	if !rt.Valid() || rt.target != "singbox" {
		resolved, ok := ResolveTemplateFor("singbox", rt.name)
		if !ok {
			return ExportSingBoxWithTemplate(nodes, rt.name)
		}
		rt = resolved
	}
	outbounds, endpoints, names, rep := buildSingBoxNodes(nodes)
	raw, err := renderSingBoxTemplateRaw(rt.entry.raw, outbounds, endpoints, names)
	if err != nil {
		return "", rep, err
	}
	return applySingBoxModules(raw, mods, names, &rep), rep, nil
}

func ExportSingBoxWithTemplate(nodes []model.Proxy, templateName string) (string, report.Report, error) {
	outbounds, endpoints, names, rep := buildSingBoxNodes(nodes)
	norm, ok := NormalizeTemplateFor("singbox", templateName)
	if !ok {
		return "", rep, fmt.Errorf("unknown template %q for singbox", templateName)
	}
	raw, err := readStoredTemplate("singbox", norm)
	if err != nil {
		return "", rep, err
	}
	out, err := renderSingBoxTemplate(raw, outbounds, endpoints, names, &rep)
	if err != nil {
		return "", rep, err
	}
	return out, rep, nil
}

func ExportSingBoxList(nodes []model.Proxy) (string, report.Report, error) {
	outbounds, endpoints, _, rep := buildSingBoxNodes(nodes)
	if outbounds == nil {
		outbounds = []map[string]any{}
	}
	validTags := make(map[string]bool, len(outbounds)+len(endpoints))
	for _, m := range outbounds {
		if tag, ok := m["tag"].(string); ok && tag != "" {
			validTags[tag] = true
		}
	}
	for _, m := range endpoints {
		if tag, ok := m["tag"].(string); ok && tag != "" {
			validTags[tag] = true
		}
	}
	pruneDangling := func(list []map[string]any) {
		for _, m := range list {
			d, ok := m["detour"].(string)
			if !ok {
				continue
			}
			tag, _ := m["tag"].(string)
			typ, _ := m["type"].(string)
			if d == "" || !validTags[d] || (tag != "" && d == tag) || typ == "direct" {
				delete(m, "detour")
				rep.AddDegrade("underlying_proxy_omitted")
			}
		}
	}
	pruneDangling(outbounds)
	pruneDangling(endpoints)
	doc := map[string]any{"outbounds": outbounds}
	if len(endpoints) > 0 {
		doc["endpoints"] = endpoints
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", rep, err
	}
	return string(data) + "\n", rep, nil
}

func renderSingBoxTemplate(raw string, outbounds, endpoints []map[string]any, names []string, rep *report.Report) (string, error) {
	return renderSingBoxTemplateOpt(raw, outbounds, endpoints, names, rep, true)
}

func renderSingBoxTemplateRaw(raw string, outbounds, endpoints []map[string]any, names []string) (string, error) {
	return renderSingBoxTemplateOpt(raw, outbounds, endpoints, names, nil, false)
}

func renderSingBoxTemplateOpt(raw string, outbounds, endpoints []map[string]any, names []string, rep *report.Report, sanitize bool) (string, error) {
	var doc any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return "", fmt.Errorf("invalid singbox template JSON: %w", err)
	}
	if outbounds == nil {
		outbounds = []map[string]any{}
	}
	autoNodes := names
	if len(autoNodes) == 0 {
		autoNodes = []string{"direct"}
	}
	aiNodes := filterAINodes(names)
	regionNames, aiRegionNames, grouped := matchRegions(names)
	regionGroups := make([]map[string]any, 0, len(regionNames))
	for i, rname := range regionNames {
		regionGroups = append(regionGroups, map[string]any{
			"type": "urltest", "tag": rname, "outbounds": grouped[i],
			"url": "http://www.gstatic.com/generate_204", "interval": "5m", "tolerance": 50, "idle_timeout": "30m",
		})
	}
	vals := map[string][]any{
		"{{OUTBOUNDS}}":             mapsToAny(outbounds),
		"{{ENDPOINTS}}":             mapsToAny(endpoints),
		"{{ALL_NODES}}":             stringsToAny(names),
		"{{AUTO_NODES}}":            stringsToAny(autoNodes),
		"{{AI_NODES}}":              stringsToAny(aiNodes),
		"{{REGION_GROUP_NAMES}}":    stringsToAny(regionNames),
		"{{AI_REGION_GROUP_NAMES}}": stringsToAny(aiRegionNames),
		"{{REGION_GROUPS}}":         mapsToAny(regionGroups),
	}
	expanded := expandSingBoxValue(doc, vals)
	if m, ok := expanded.(map[string]any); ok {
		ep, exists := m["endpoints"]
		if !exists {
			if len(endpoints) > 0 {
				m["endpoints"] = mapsToAny(endpoints)
			}
		} else if arr, isArr := ep.([]any); isArr && len(arr) == 0 {
			delete(m, "endpoints")
		}
		if sanitize {
			cleanSingBoxChains(m, rep)
		}
	}
	data, err := json.MarshalIndent(expanded, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

func mapsToAny(m []map[string]any) []any {
	out := make([]any, len(m))
	for i, v := range m {
		out[i] = v
	}
	return out
}

func stringsToAny(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

func expandSingBoxValue(v any, vals map[string][]any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if s, ok := val.(string); ok {
				if rep, hit := vals[s]; hit {
					out[k] = append([]any(nil), rep...)
					continue
				}
			}
			out[k] = expandSingBoxValue(val, vals)
		}
		return out
	case []any:
		out := make([]any, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				if rep, hit := vals[s]; hit {
					out = append(out, rep...)
					continue
				}
			}
			out = append(out, expandSingBoxValue(item, vals))
		}
		return out
	default:
		return v
	}
}

type singboxCand struct {
	idx      int
	orig, nm string
}

func buildSingBoxNodes(nodes []model.Proxy) ([]map[string]any, []map[string]any, []string, report.Report) {
	rep := report.New()
	dedup := newNameDeduper(len(nodes))
	cands := make([]singboxCand, 0, len(nodes))
	needChain := false
	for i, n := range nodes {
		if reason := singboxNodeInvalid(n); reason != "" {
			rep.AddSkip(reason)
			continue
		}
		orig := defaultNodeName(n, i)
		cands = append(cands, singboxCand{i, orig, dedup.dedup(orig)})
		if hasChainFlag(n) {
			needChain = true
		}
	}

	resolved := make([]model.Proxy, 0, len(cands))
	if needChain {
		entries := make([]chainEntry, len(cands))
		flagReasons := make([]string, len(cands))
		for i, c := range cands {
			entries[i] = chainEntry{i, nodes[c.idx].SourceID, c.orig, c.nm, nodes[c.idx].UnderlyingProxy}
			flagReasons[i] = chainFlagReason(nodes[c.idx])
		}
		for _, e := range resolveChains(entries, buildInputKeys(nodes), flagReasons, &rep) {
			p := nodes[cands[e.idx].idx]
			p.Name, p.UnderlyingProxy = cands[e.idx].nm, e.up
			resolved = append(resolved, p)
		}
	} else {
		for _, c := range cands {
			p := nodes[c.idx]
			p.Name = c.nm
			resolved = append(resolved, p)
		}
	}

	outbounds := make([]map[string]any, 0, len(resolved))
	endpoints := make([]map[string]any, 0, 1)
	names := make([]string, 0, len(resolved))
	for _, p := range resolved {
		if p.Type == model.ProxyWireGuard {
			endpoints = append(endpoints, singboxWireGuardEndpoint(p))
			names = append(names, p.Name)
			rep.AddExported()
			continue
		}
		ob := buildSingBoxOutbound(&rep, p)
		if ob == nil {
			continue
		}
		outbounds = append(outbounds, ob)
		names = append(names, p.Name)
		rep.AddExported()
	}
	return outbounds, endpoints, names, rep
}

func singboxNodeInvalid(n model.Proxy) string {
	if strings.TrimSpace(n.TLS.Fingerprint) != "" {
		return "cert_pinning_not_supported"
	}
	if n.Type == model.ProxyWireGuard {
		cfg := n.WireGuard
		if cfg == nil || strings.TrimSpace(cfg.PrivateKey) == "" {
			return "missing_private_key"
		}
		if cfg.AmneziaWG || len(cfg.AmneziaWGOpts) > 0 {
			return "amneziawg_not_supported"
		}
		if len(cfg.Peers) > 0 {
			for _, p := range cfg.Peers {
				if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
					return "invalid_port"
				}
				if strings.TrimSpace(p.PublicKey) == "" {
					return "missing_public_key"
				}
			}
			return ""
		}
		if strings.TrimSpace(n.Server) == "" || !n.ValidPort() {
			return "invalid_port"
		}
		if strings.TrimSpace(cfg.PublicKey) == "" {
			return "missing_public_key"
		}
		return ""
	}
	if r := checkServerPort(n, false); r != "" {
		return r
	}
	if hasLineControlChar(n.Server) {
		return "invalid_control_char"
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return "unsupported_outer_obfs"
	}
	if n.TLS.ShadowTLS != nil {
		return "shadow_tls_not_supported"
	}
	if n.TLS.Reality != nil && n.TLS.ECH != nil && n.TLS.ECH.Enable {
		return "ech_reality_conflict"
	}
	switch n.Type {
	case model.ProxySS:
		if n.SS == nil || strings.TrimSpace(n.SS.Cipher) == "" {
			return "missing_cipher"
		}
		if n.SS.Cipher != "none" && n.SS.Password == "" {
			return "missing_password"
		}
	case model.ProxyVMess:
		if n.VMess == nil || strings.TrimSpace(n.VMess.UUID) == "" {
			return "missing_uuid"
		}
	case model.ProxyVLESS:
		if n.VLESS == nil || strings.TrimSpace(n.VLESS.UUID) == "" {
			return "missing_uuid"
		}
		if enc := strings.TrimSpace(n.VLESS.Encryption); enc != "" && enc != "none" {
			return "singbox_vless_encryption_unsupported"
		}
	case model.ProxyTrojan:
		if n.Trojan == nil || n.Trojan.Password == "" {
			return "missing_password"
		}
		if n.Trojan.SSOptsEnabled {
			return "trojan_ss_opts_unsupported"
		}
	case model.ProxyHysteria2:
		if n.Hysteria2 == nil || n.Hysteria2.Password == "" {
			return "missing_password"
		}
		if n.Hysteria2.RealmOpts {
			return "hy2_realm_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(n.Hysteria2.Obfs))
		if obfs == "gecko" {
			return "singbox_hy2_gecko_unsupported"
		}
		if obfs != "" && obfs != "salamander" {
			return "singbox_hy2_obfs_unsupported"
		}
	case model.ProxyTUIC:
		if n.TUIC == nil {
			return "missing_tuic_credentials"
		}
		ver := n.TUIC.Version
		if ver == 0 {
			ver = 5
			if n.TUIC.Token != "" && n.TUIC.UUID == "" {
				ver = 4
			}
		}
		if ver == 4 {
			return "singbox_tuic_v4_unsupported"
		}
		if ver != 5 || n.TUIC.UUID == "" || n.TUIC.Password == "" {
			return "missing_tuic_credentials"
		}
	case model.ProxyAnyTLS:
		if n.AnyTLS == nil || n.AnyTLS.Password == "" {
			return "missing_password"
		}
	case model.ProxySSH:
		if n.SSH == nil || n.SSH.Username == "" {
			return "missing_username"
		}
		if n.SSH.Password == "" && n.SSH.PrivateKey == "" {
			return "ssh_missing_auth"
		}
	case model.ProxySOCKS5:
		if n.TLS.Enabled {
			return "singbox_socks_tls_unsupported"
		}
	case model.ProxyHTTP:
	case model.ProxySSR, model.ProxySnell, model.ProxyTrustTunnel, model.ProxyHysteria, model.ProxyMASQUE, model.ProxyTailscale:
		return "unsupported_protocol"
	default:
		return "unsupported_protocol"
	}
	return ""
}

func buildSingBoxOutbound(rep *report.Report, n model.Proxy) map[string]any {
	m := map[string]any{
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
	}
	if n.UnderlyingProxy != "" {
		m["detour"] = n.UnderlyingProxy
	}
	forceTLS := false
	switch n.Type {
	case model.ProxySS:
		m["type"] = "shadowsocks"
		cfg := orDefault(n.SS)
		m["method"] = cfg.Cipher
		m["password"] = cfg.Password
		if cfg.Plugin != "" {
			p := strings.ToLower(strings.TrimSpace(cfg.Plugin))
			switch {
			case isSSOBFSPlugin(p):
				m["plugin"] = "obfs-local"
				mode, host, uri := extractSSOBFS(cfg.PluginOpts)
				parts := make([]string, 0, 4)
				for _, kv := range [3][2]string{{"obfs", mode}, {"obfs-host", host}, {"obfs-uri", uri}} {
					if kv[1] != "" {
						parts = append(parts, kv[0]+"="+escapeSIP002Plugin(kv[1]))
					}
				}
				if len(parts) > 0 {
					m["plugin_opts"] = strings.Join(parts, ";")
				}
			case p == "v2ray-plugin":
				m["plugin"] = "v2ray-plugin"
				if opts := singboxSortedOpts(cfg.PluginOpts); opts != "" {
					m["plugin_opts"] = opts
				}
			default:
				rep.AddDegrade("ss_plugin_omitted")
			}
		}
		if cfg.UDPOverTCP {
			m["udp_over_tcp"] = true
		}
		return m
	case model.ProxyVMess:
		m["type"] = "vmess"
		cfg := orDefault(n.VMess)
		m["uuid"] = cfg.UUID
		m["alter_id"] = cfg.AlterID
		switch c := strings.ToLower(strings.TrimSpace(cfg.Cipher)); c {
		case "":
		case "chacha20-ietf-poly1305":
			m["security"] = "chacha20-poly1305"
		case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305":
			m["security"] = c
		default:
			rep.AddDegrade("vmess_security_omitted")
		}
		if t := singboxTransport(n.Transport, rep); t != nil {
			m["transport"] = t
		}
	case model.ProxyVLESS:
		m["type"] = "vless"
		cfg := orDefault(n.VLESS)
		m["uuid"] = cfg.UUID
		if cfg.Flow != "" {
			m["flow"] = cfg.Flow
		}
		if t := singboxTransport(n.Transport, rep); t != nil {
			m["transport"] = t
		}
	case model.ProxyTrojan:
		m["type"] = "trojan"
		m["password"] = n.Trojan.Password
		forceTLS = true
		if t := singboxTransport(n.Transport, rep); t != nil {
			m["transport"] = t
		}
	case model.ProxyHysteria2:
		m["type"] = "hysteria2"
		cfg := orDefault(n.Hysteria2)
		m["password"] = cfg.Password
		forceTLS = true
		if up := parseSingBoxMbps(cfg.Up); up > 0 {
			m["up_mbps"] = up
		}
		if down := parseSingBoxMbps(cfg.Down); down > 0 {
			m["down_mbps"] = down
		}
		if cfg.Obfs != "" {
			m["obfs"] = map[string]any{"type": "salamander", "password": cfg.ObfsPassword}
		}
		if ports := singboxPortsList(cfg.Ports); len(ports) > 0 {
			m["server_ports"] = ports
		}
		if hi := singboxSecondsDuration(cfg.HopInterval); hi != "" {
			m["hop_interval"] = hi
		}
	case model.ProxyTUIC:
		m["type"] = "tuic"
		cfg := orDefault(n.TUIC)
		m["uuid"] = cfg.UUID
		m["password"] = cfg.Password
		if cfg.CongestionController != "" {
			m["congestion_control"] = cfg.CongestionController
		}
		if cfg.UDPRelayMode != "" {
			m["udp_relay_mode"] = cfg.UDPRelayMode
		}
		if cfg.ReduceRTT != nil {
			m["zero_rtt_handshake"] = *cfg.ReduceRTT
		}
		if cfg.HeartbeatInterval > 0 {
			m["heartbeat"] = strconv.Itoa(cfg.HeartbeatInterval) + "s"
		}
		forceTLS = true
	case model.ProxyAnyTLS:
		m["type"] = "anytls"
		cfg := orDefault(n.AnyTLS)
		m["password"] = cfg.Password
		forceTLS = true
		if cfg.IdleSessionCheckInterval > 0 {
			m["idle_session_check_interval"] = strconv.Itoa(cfg.IdleSessionCheckInterval) + "s"
		}
		if cfg.IdleSessionTimeout > 0 {
			m["idle_session_timeout"] = strconv.Itoa(cfg.IdleSessionTimeout) + "s"
		}
		if cfg.MinIdleSession != 0 {
			m["min_idle_session"] = cfg.MinIdleSession
		}
	case model.ProxySSH:
		m["type"] = "ssh"
		cfg := orDefault(n.SSH)
		m["user"] = cfg.Username
		if cfg.Password != "" {
			m["password"] = cfg.Password
		}
		if cfg.PrivateKey != "" {
			m["private_key"] = []string{cfg.PrivateKey}
		}
		if cfg.PrivateKeyPassphrase != "" {
			m["private_key_passphrase"] = cfg.PrivateKeyPassphrase
		}
		if len(cfg.HostKeys) > 0 {
			m["host_key"] = cfg.HostKeys
		}
		return m
	case model.ProxySOCKS5:
		m["type"] = "socks"
		m["version"] = "5"
		if cfg := n.SOCKS5; cfg != nil {
			if cfg.Username != "" {
				m["username"] = cfg.Username
			}
			if cfg.Password != "" {
				m["password"] = cfg.Password
			}
		}
		return m
	case model.ProxyHTTP:
		m["type"] = "http"
		if cfg := n.HTTP; cfg != nil {
			if cfg.Username != "" {
				m["username"] = cfg.Username
			}
			if cfg.Password != "" {
				m["password"] = cfg.Password
			}
			if len(cfg.Headers) > 0 {
				m["headers"] = cfg.Headers
			}
		}
		forceTLS = n.TLS.Enabled
	default:
		return nil
	}

	if n.TLS.Enabled || n.TLS.Reality != nil || forceTLS {
		m["tls"] = singboxTLSConfig(n.TLS, forceTLS)
	}
	return m
}

func singboxTLSConfig(t model.TLSConfig, force bool) map[string]any {
	m := map[string]any{"enabled": t.Enabled || t.Reality != nil || force}
	if !t.DisableSNI && t.SNI != "" {
		m["server_name"] = t.SNI
	}
	if t.SkipCertVerify != nil && *t.SkipCertVerify {
		m["insecure"] = true
	}
	if len(t.ALPN) > 0 {
		m["alpn"] = t.ALPN
	}
	if t.ClientFingerprint != "" {
		m["utls"] = map[string]any{"enabled": true, "fingerprint": t.ClientFingerprint}
	} else if t.Reality != nil {
		m["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
	}
	if r := t.Reality; r != nil {
		rel := map[string]any{"enabled": true, "public_key": r.PublicKey}
		if r.ShortID != "" {
			rel["short_id"] = r.ShortID
		}
		m["reality"] = rel
	} else if e := t.ECH; e != nil && e.Enable {
		ech := map[string]any{"enabled": true}
		if strings.Contains(e.Config, "BEGIN") {
			lines := strings.Split(e.Config, "\n")
			pemLines := make([]string, 0, len(lines))
			for _, ln := range lines {
				if s := strings.TrimSpace(ln); s != "" {
					pemLines = append(pemLines, s)
				}
			}
			if len(pemLines) > 0 {
				ech["config"] = pemLines
			}
		}
		m["ech"] = ech
	}
	return m
}

func singboxTransport(tr model.TransportConfig, rep *report.Report) map[string]any {
	netName := tr.NormalizedNetwork()
	switch netName {
	case "tcp":
		return nil
	case "ws":
		m := map[string]any{"type": "ws"}
		if tr.Path != "" {
			m["path"] = tr.Path
		}
		if h := singboxWSHeaders(tr); len(h) > 0 {
			m["headers"] = h
		}
		return m
	case "grpc":
		m := map[string]any{"type": "grpc"}
		if svc := firstNonEmpty(tr.ServiceName, tr.Path); svc != "" {
			m["service_name"] = svc
		}
		return m
	case "httpupgrade":
		m := map[string]any{"type": "httpupgrade"}
		if tr.Path != "" {
			m["path"] = tr.Path
		}
		if tr.Host != "" {
			m["host"] = tr.Host
		}
		return m
	case "h2", "http":
		m := map[string]any{"type": "http"}
		if tr.Path != "" {
			m["path"] = tr.Path
		}
		if tr.Host != "" {
			m["host"] = []string{tr.Host}
		}
		return m
	default:
		rep.AddDegrade("transport_omitted")
		return nil
	}
}

func singboxWSHeaders(tr model.TransportConfig) map[string][]string {
	out := make(map[string][]string, len(tr.Headers)+1)
	for k, v := range tr.Headers {
		out[k] = []string{v}
	}
	if tr.Host != "" {
		hasHost := false
		for k := range out {
			if strings.EqualFold(k, "Host") {
				hasHost = true
				break
			}
		}
		if !hasHost {
			out["Host"] = []string{tr.Host}
		}
	}
	return out
}

func singboxSortedOpts(opts map[string]string) string {
	if len(opts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(opts))
	for k := range opts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if opts[k] != "" {
			parts = append(parts, escapeSIP002Plugin(k)+"="+escapeSIP002Plugin(opts[k]))
		}
	}
	return strings.Join(parts, ";")
}

func parseSingBoxMbps(s string) int {
	s = strings.TrimSpace(s)
	end := 0
	for end < len(s) && ((s[end] >= '0' && s[end] <= '9') || s[end] == '.') {
		end++
	}
	if end == 0 {
		return 0
	}
	f, err := strconv.ParseFloat(s[:end], 64)
	if err != nil || f <= 0 {
		return 0
	}
	return int(f)
}

func singboxPortsList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if strings.Contains(p, ":") {
			out = append(out, p)
		} else if strings.Contains(p, "-") {
			out = append(out, strings.ReplaceAll(p, "-", ":"))
		} else {
			out = append(out, p+":"+p)
		}
	}
	return out
}

func singboxSecondsDuration(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	allDigits := true
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return s + "s"
	}
	return s
}

func cidrWithMask(ip, mask string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" || strings.Contains(ip, "/") {
		return ip
	}
	return ip + mask
}

func singboxWireGuardEndpoint(n model.Proxy) map[string]any {
	cfg := orDefault(n.WireGuard)
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1408
	}
	m := map[string]any{
		"type":        "wireguard",
		"tag":         n.Name,
		"mtu":         mtu,
		"private_key": model.NormalizeWireGuardKey(cfg.PrivateKey),
	}
	if n.UnderlyingProxy != "" {
		m["detour"] = n.UnderlyingProxy
	}
	var addr []string
	if v := cidrWithMask(cfg.SelfIP, "/32"); v != "" {
		addr = append(addr, v)
	}
	if v := cidrWithMask(cfg.SelfIPv6, "/128"); v != "" {
		addr = append(addr, v)
	}
	if len(addr) > 0 {
		m["address"] = addr
	}

	defAllowed := cfg.AllowedIPs
	if len(defAllowed) == 0 {
		defAllowed = []string{"0.0.0.0/0", "::/0"}
	}
	makePeer := func(addrHost string, port int, pub, psk string, allowed []string, keepalive int, reserved []int) map[string]any {
		pm := map[string]any{
			"address":    addrHost,
			"port":       port,
			"public_key": model.NormalizeWireGuardKey(pub),
		}
		if psk != "" {
			pm["pre_shared_key"] = model.NormalizeWireGuardKey(psk)
		}
		if len(allowed) == 0 {
			allowed = defAllowed
		}
		pm["allowed_ips"] = allowed
		if keepalive > 0 {
			pm["persistent_keepalive_interval"] = keepalive
		}
		if len(reserved) > 0 {
			pm["reserved"] = reserved
		}
		return pm
	}

	peers := make([]map[string]any, 0, max(len(cfg.Peers), 1))
	if len(cfg.Peers) > 0 {
		for _, p := range cfg.Peers {
			psk := firstNonEmpty(p.PreSharedKey, cfg.PreSharedKey)
			keepalive := p.KeepAlive
			if keepalive == 0 {
				keepalive = cfg.KeepAlive
			}
			reserved := p.Reserved
			if len(reserved) == 0 {
				reserved = cfg.Reserved
			}
			peers = append(peers, makePeer(p.Server, p.Port, p.PublicKey, psk, p.AllowedIPs, keepalive, reserved))
		}
	} else {
		peers = append(peers, makePeer(n.Server, n.Port, cfg.PublicKey, cfg.PreSharedKey, defAllowed, cfg.KeepAlive, cfg.Reserved))
	}
	m["peers"] = peers
	return m
}

func singboxOutboundsOf(m map[string]any) ([]string, bool) {
	raw, ok := m["outbounds"]
	if !ok {
		return nil, false
	}
	switch arr := raw.(type) {
	case []any:
		out := make([]string, 0, len(arr))
		for _, v := range arr {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out, true
	case []string:
		return arr, true
	default:
		return nil, false
	}
}

func cleanSingBoxChains(doc map[string]any, rep *report.Report) {
	var items []map[string]any
	obArr, _ := doc["outbounds"].([]any)
	for _, v := range obArr {
		if m, ok := v.(map[string]any); ok {
			items = append(items, m)
		}
	}
	epArr, _ := doc["endpoints"].([]any)
	for _, v := range epArr {
		if m, ok := v.(map[string]any); ok {
			items = append(items, m)
		}
	}
	if len(items) == 0 {
		return
	}

	validTags := make(map[string]bool, len(items))
	knownGroups := make(map[string]bool)
	groupMaps := make(map[string]map[string]any)
	origMembers := make(map[string][]string)
	groupOrder := make([]string, 0)
	itemByTag := make(map[string]map[string]any, len(items))
	itemOrder := make([]string, 0, len(items))
	for _, m := range items {
		if tag, ok := m["tag"].(string); ok && tag != "" {
			validTags[tag] = true
			if _, exists := itemByTag[tag]; !exists {
				itemByTag[tag] = m
				itemOrder = append(itemOrder, tag)
			}
		}
	}
	for _, m := range obArrMapItems(obArr) {
		tag, hasTag := m["tag"].(string)
		members, isGroup := singboxOutboundsOf(m)
		if hasTag && tag != "" && isGroup {
			knownGroups[tag] = true
			groupMaps[tag] = m
			origMembers[tag] = append([]string(nil), members...)
			groupOrder = append(groupOrder, tag)
		}
	}

	for _, m := range items {
		d, ok := m["detour"].(string)
		if !ok {
			continue
		}
		tag, _ := m["tag"].(string)
		typ, _ := m["type"].(string)
		if d == "" || !validTags[d] || (tag != "" && d == tag) || typ == "direct" {
			delete(m, "detour")
			if rep != nil {
				rep.AddDegrade("underlying_proxy_omitted")
			}
		}
	}

	reaches := func(adj map[string][]string, start, target string) bool {
		if start == target {
			return true
		}
		seen := map[string]bool{start: true}
		queue := []string{start}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, nx := range adj[cur] {
				if nx == target {
					return true
				}
				if !seen[nx] {
					seen[nx] = true
					queue = append(queue, nx)
				}
			}
		}
		return false
	}

	applyGroupMembers := func(gm map[string]any, next []string) {
		switch gm["outbounds"].(type) {
		case []string:
			gm["outbounds"] = next
		default:
			arr := make([]any, len(next))
			for i, s := range next {
				arr[i] = s
			}
			gm["outbounds"] = arr
		}
		if dflt, ok := gm["default"].(string); ok && dflt != "" {
			found := false
			for _, s := range next {
				if s == dflt {
					found = true
					break
				}
			}
			if !found {
				if len(next) > 0 {
					gm["default"] = next[0]
				} else {
					delete(gm, "default")
				}
			}
		}
	}

	for range items {
		fullAdj := make(map[string][]string, len(items))
		for _, g := range groupOrder {
			fullAdj[g] = append(fullAdj[g], origMembers[g]...)
		}
		for _, tag := range itemOrder {
			if d, ok := itemByTag[tag]["detour"].(string); ok && d != "" {
				fullAdj[tag] = append(fullAdj[tag], d)
			}
		}

		pruned := make(map[string][]string, len(groupOrder))
		emptiedGroup := ""
		for _, g := range groupOrder {
			members := origMembers[g]
			next := make([]string, 0, len(members))
			for _, mb := range members {
				if !knownGroups[mb] && reaches(fullAdj, mb, g) {
					continue
				}
				next = append(next, mb)
			}
			if len(members) > 0 && len(next) == 0 {
				emptiedGroup = g
				break
			}
			pruned[g] = next
		}

		if emptiedGroup != "" {
			victim := ""
			for _, tag := range itemOrder {
				d, ok := itemByTag[tag]["detour"].(string)
				if !ok || d == "" {
					continue
				}
				if reaches(fullAdj, tag, emptiedGroup) && reaches(fullAdj, emptiedGroup, tag) {
					if knownGroups[d] {
						victim = tag
						break
					}
					if victim == "" {
						victim = tag
					}
				}
			}
			if victim == "" {
				break
			}
			delete(itemByTag[victim], "detour")
			if rep != nil {
				rep.AddDegrade("underlying_proxy_omitted")
			}
			continue
		}

		prunedAdj := make(map[string][]string, len(items))
		for _, g := range groupOrder {
			prunedAdj[g] = append(prunedAdj[g], pruned[g]...)
		}
		for _, tag := range itemOrder {
			if d, ok := itemByTag[tag]["detour"].(string); ok && d != "" {
				prunedAdj[tag] = append(prunedAdj[tag], d)
			}
		}
		victim := ""
		for _, tag := range itemOrder {
			d, ok := itemByTag[tag]["detour"].(string)
			if !ok || d == "" {
				continue
			}
			if reaches(prunedAdj, d, tag) {
				if knownGroups[d] {
					victim = tag
					break
				}
				if victim == "" {
					victim = tag
				}
			}
		}
		if victim != "" {
			delete(itemByTag[victim], "detour")
			if rep != nil {
				rep.AddDegrade("underlying_proxy_omitted")
			}
			continue
		}

		for _, g := range groupOrder {
			applyGroupMembers(groupMaps[g], pruned[g])
		}
		return
	}
}

func obArrMapItems(arr []any) []map[string]any {
	out := make([]map[string]any, 0, len(arr))
	for _, v := range arr {
		if m, ok := v.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
