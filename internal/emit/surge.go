package emit

import (
	"encoding/base64"
	"strconv"
	"strings"

	"subconverter/internal/model"
	"subconverter/internal/report"
)

const (
	wgSectionPlaceholder = "__WG_SECTION_NAME__"
	ksNamePlaceholder    = "__KS_ENTRY_NAME__"
)

type surgeWireGuardBlock struct {
	sectionName string
	lines       []string
}

type surgeNodeResult struct {
	args     []string
	wgLines  []string
	pem      string
	degrades []string
}

type surgeNodesBuild struct {
	proxyLines    []string
	exportedNames []string
	wgBlocks      []surgeWireGuardBlock
	keystoreLines map[string]string
	keystoreOrder []string
}

func buildSurgeNodes(nodes []model.Proxy, policy surgePolicy, listOnly bool) (surgeNodesBuild, report.Report) {
	rep := report.New()
	out := surgeNodesBuild{keystoreLines: make(map[string]string)}

	inputNames := make(map[string]int, len(nodes))
	for i, n := range nodes {
		inputNames[defaultNodeName(n, i)]++
	}

	type candidate struct {
		idx      int
		origName string
		name     string
		node     model.Proxy
		res      surgeNodeResult
	}

	usedProxyNames := make(map[string]bool)
	var cands []candidate

	for i, n := range nodes {
		baseName := defaultNodeName(n, i)
		res, reason := buildSurgeNode(policy, n)
		if reason != "" {
			rep.AddSkip(reason)
			continue
		}
		if listOnly {
			if res.wgLines != nil {
				rep.AddSkip("surge_list_wireguard_unsupported")
				continue
			}
			if res.pem != "" {
				rep.AddSkip("surge_list_keystore_unsupported")
				continue
			}
		}
		proxyName := dedupName(baseName, usedProxyNames)
		cands = append(cands, candidate{idx: i, origName: baseName, name: proxyName, node: n, res: res})
	}

	// Fixed-point validation and rewrite of underlying-proxy references within this batch.
	for {
		exportedByOrig := make(map[string][]string, len(cands))
		exportedFinal := make(map[string]bool, len(cands))
		for _, c := range cands {
			exportedByOrig[c.origName] = append(exportedByOrig[c.origName], c.name)
			exportedFinal[c.name] = true
		}
		changed := false
		kept := make([]candidate, 0, len(cands))
		for _, c := range cands {
			up := c.node.UnderlyingProxy
			if up == "" || inputNames[up] == 0 {
				kept = append(kept, c)
				continue
			}
			finals := exportedByOrig[up]
			if len(finals) == 1 {
				if finals[0] != up {
					c.node.UnderlyingProxy = finals[0]
					if rebuilt, reason := buildSurgeNode(policy, c.node); reason == "" {
						c.res = rebuilt
					}
				}
				kept = append(kept, c)
			} else if len(finals) > 1 {
				rep.AddSkip("underlying_proxy_ambiguous")
				changed = true
			} else if exportedFinal[up] {
				kept = append(kept, c)
			} else {
				rep.AddSkip("underlying_proxy_missing")
				changed = true
			}
		}
		cands = kept
		if !changed {
			break
		}
	}

	usedWGSections := make(map[string]bool)
	usedKeystores := make(map[string]bool)
	keystoreByPEM := make(map[string]string)

	for _, c := range cands {
		args := append([]string(nil), c.res.args...)

		wgSecName := ""
		if c.res.wgLines != nil {
			secBase := sanitizeToken(c.origName, "wireguard")
			wgSecName = dedupName(secBase, usedWGSections)
			out.wgBlocks = append(out.wgBlocks, surgeWireGuardBlock{sectionName: wgSecName, lines: c.res.wgLines})
		}

		ksEntryName := ""
		if c.res.pem != "" {
			ksName, ok := keystoreByPEM[c.res.pem]
			if !ok {
				ksBase := "ssh-" + sanitizeToken(c.origName, strconv.Itoa(c.idx+1))
				ksName = dedupName(ksBase, usedKeystores)
				keystoreByPEM[c.res.pem] = ksName
				out.keystoreLines[ksName] = ksName + " = type=openssh-private-key, base64=" + base64.StdEncoding.EncodeToString([]byte(c.res.pem))
				out.keystoreOrder = append(out.keystoreOrder, ksName)
			}
			ksEntryName = ksName
		}

		for j, a := range args {
			if strings.Contains(a, wgSectionPlaceholder) {
				a = strings.ReplaceAll(a, wgSectionPlaceholder, surgeValue(wgSecName))
			}
			if strings.Contains(a, ksNamePlaceholder) {
				a = strings.ReplaceAll(a, ksNamePlaceholder, surgeValue(ksEntryName))
			}
			args[j] = a
		}

		line := surgePolicyName(c.name) + " = " + strings.Join(args, ", ")
		out.proxyLines = append(out.proxyLines, line)
		out.exportedNames = append(out.exportedNames, c.name)
		rep.AddExported()
		for _, d := range c.res.degrades {
			rep.AddDegrade(d)
		}
	}

	return out, rep
}

func writeSurgeAuxSections(b *strings.Builder, nb surgeNodesBuild) {
	if len(nb.wgBlocks) > 0 {
		for _, blk := range nb.wgBlocks {
			b.WriteString("\n[WireGuard ")
			b.WriteString(blk.sectionName)
			b.WriteString("]\n")
			for _, l := range blk.lines {
				b.WriteString(l)
				b.WriteString("\n")
			}
		}
	}

	if len(nb.keystoreOrder) > 0 {
		b.WriteString("\n[Keystore]\n")
		for _, name := range nb.keystoreOrder {
			b.WriteString(nb.keystoreLines[name])
			b.WriteString("\n")
		}
	}
}

func ExportSurgeList(nodes []model.Proxy, ver model.SurgeVer) (string, report.Report) {
	nb, rep := buildSurgeNodes(nodes, surgePolicyFor(ver), true)
	var b strings.Builder
	for _, l := range nb.proxyLines {
		b.WriteString(l)
		b.WriteString("\n")
	}
	return b.String(), rep
}

func ExportSurge(nodes []model.Proxy, ver model.SurgeVer, managedLine string) (string, report.Report) {
	nb, rep := buildSurgeNodes(nodes, surgePolicyFor(ver), false)

	var b strings.Builder
	if strings.TrimSpace(managedLine) != "" {
		b.WriteString(strings.TrimSpace(managedLine))
		b.WriteString("\n\n")
	}

	b.WriteString("[General]\n")
	b.WriteString("loglevel = notify\n")
	b.WriteString("dns-server = 223.5.5.5, 119.29.29.29\n\n")

	b.WriteString("[Proxy]\n")
	for _, l := range nb.proxyLines {
		b.WriteString(l)
		b.WriteString("\n")
	}
	b.WriteString("\n")

	b.WriteString("[Proxy Group]\n")
	groupItems := []string{"select", "DIRECT"}
	for _, name := range nb.exportedNames {
		groupItems = append(groupItems, surgeValue(name))
	}
	b.WriteString("Proxy = " + strings.Join(groupItems, ", ") + "\n\n")

	b.WriteString("[Rule]\n")
	b.WriteString("GEOIP,CN,DIRECT\n")
	b.WriteString("FINAL,Proxy\n")

	writeSurgeAuxSections(&b, nb)

	return b.String(), rep
}

func buildSurgeNode(p surgePolicy, n model.Proxy) (surgeNodeResult, string) {
	res := surgeNodeResult{}

	hasMultiPeerWG := n.Type == model.ProxyWireGuard && n.WireGuard != nil && len(n.WireGuard.Peers) > 0
	if !hasMultiPeerWG {
		if strings.TrimSpace(n.Server) == "" {
			return res, "missing_server"
		}
		if hasLineControlChar(n.Server) {
			return res, "invalid_control_char"
		}
		if hasSurgeDelimiter(n.Server) {
			return res, "invalid_server"
		}
		if !n.ValidPort() {
			return res, "invalid_port"
		}
	}
	if hasSurgeControlFields(n) {
		return res, "invalid_control_char"
	}
	if n.TLS.ShadowTLS != nil && len(n.TLS.ShadowTLS.ExtraOpts) > 0 {
		return res, "shadow_tls_extra_opts_unsupported"
	}
	if reason := p.protocolSkipReason(n.Type); reason != "" {
		return res, reason
	}
	if strings.TrimSpace(n.TLS.UnsupportedOuterObfs) != "" {
		return res, "unsupported_outer_obfs"
	}
	if n.TLS.ShadowTLS != nil &&
		n.Type != model.ProxySS && n.Type != model.ProxyTrojan &&
		n.Type != model.ProxySnell && n.Type != model.ProxyAnyTLS {
		return res, "shadow_tls_not_supported"
	}
	if n.Type != model.ProxyVLESS && n.TLS.Reality != nil {
		return res, "reality_not_supported"
	}
	if n.TLS.ECH != nil && n.TLS.ECH.Enable && n.TLS.Reality != nil {
		return res, "ech_reality_conflict"
	}

	endpointArgs := []string{strings.TrimSpace(n.Server), strconv.Itoa(n.Port)}

	switch n.Type {
	case model.ProxySS:
		cfg := n.SS
		if cfg == nil {
			cfg = &model.SSConfig{}
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		if !ssCipherWhitelist[cipher] {
			return res, "ss_cipher"
		}
		if cipher != "none" && strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}

		plugin := strings.ToLower(strings.TrimSpace(cfg.Plugin))
		st := n.TLS.ShadowTLS
		switch plugin {
		case "", "shadow-tls":
		case "obfs", "obfs-local", "simple-obfs":
		default:
			return res, "ss_plugin"
		}

		args := append([]string{"ss"}, endpointArgs...)
		args = append(args, surgeParam("encrypt-method", cipher))
		if cipher != "none" || cfg.Password != "" {
			args = append(args, surgeParam("password", cfg.Password))
		}

		if plugin == "obfs" || plugin == "obfs-local" || plugin == "simple-obfs" {
			mode := strings.ToLower(strings.TrimSpace(cfg.PluginOpts["mode"]))
			if mode == "" {
				mode = strings.ToLower(strings.TrimSpace(cfg.PluginOpts["obfs"]))
			}
			if mode != "http" && mode != "tls" {
				return res, "ss_unsupported_obfs_mode"
			}
			args = append(args, surgeParam("obfs", mode))
			host := cfg.PluginOpts["host"]
			if host == "" {
				host = cfg.PluginOpts["obfs-host"]
			}
			if host != "" {
				args = append(args, surgeParam("obfs-host", host))
			}
			uri := cfg.PluginOpts["uri"]
			if uri == "" {
				uri = cfg.PluginOpts["obfs-uri"]
			}
			if uri == "" {
				uri = cfg.PluginOpts["path"]
			}
			if uri != "" {
				args = append(args, surgeParam("obfs-uri", uri))
			}
		}

		if plugin == "shadow-tls" && st == nil {
			st = &model.ShadowTLSConfig{
				Password: cfg.PluginOpts["password"],
				SNI:      cfg.PluginOpts["sni"],
			}
			if v, err := strconv.Atoi(cfg.PluginOpts["version"]); err == nil {
				st.Version = v
			}
		}
		if st != nil {
			stArgs, ok := surgeShadowTLSArgs(st, n.TLS.SNI)
			if !ok {
				return res, "shadow_tls_v3_missing_sni"
			}
			args = append(args, stArgs...)
		}

		if cfg.UDPOverTCP {
			res.degrades = append(res.degrades, "ss_udp_over_tcp_omitted")
		}
		if cfg.UDPPort > 0 {
			args = append(args, surgeParam("udp-port", strconv.Itoa(cfg.UDPPort)))
		}
		if n.UDP != nil && *n.UDP {
			args = append(args, "udp-relay=true")
		}
		tlsArgs, reason := surgeTLSArgs(p, n, n.TLS.Enabled, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyVMess:
		cfg := n.VMess
		if cfg == nil {
			cfg = &model.VMessConfig{}
		}
		if cfg.AlterID != 0 {
			return res, "vmess_alter_id"
		}
		if strings.TrimSpace(cfg.UUID) == "" {
			return res, "missing_uuid"
		}
		cipher := strings.ToLower(strings.TrimSpace(cfg.Cipher))
		switch cipher {
		case "", "auto":
			cipher = "aes-128-gcm"
		case "chacha20-poly1305":
			cipher = "chacha20-ietf-poly1305"
		case "aes-128-gcm", "chacha20-ietf-poly1305":
		default:
			return res, "vmess_cipher_unsupported"
		}
		net := n.Transport.NormalizedNetwork()
		if ok, reason := p.vmessTransportAllowed(net); !ok {
			return res, reason
		}

		args := append([]string{"vmess"}, endpointArgs...)
		args = append(args,
			surgeParam("username", cfg.UUID),
			"tls="+formatBool(n.TLS.Enabled),
			"vmess-aead=true",
			surgeParam("encrypt-method", cipher),
		)
		args = appendWSArgs(args, n.Transport, net)
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyVLESS:
		cfg := n.VLESS
		if cfg == nil {
			cfg = &model.VLESSConfig{}
		}
		if strings.TrimSpace(cfg.UUID) == "" {
			return res, "missing_uuid"
		}
		flow := strings.TrimSpace(cfg.Flow)
		if flow != "" && flow != "xtls-rprx-vision" && flow != "xtls-rprx-vision-udp443" {
			return res, "vless_flow_unsupported"
		}
		reality := n.TLS.Reality != nil
		if reality && strings.TrimSpace(n.TLS.Reality.PublicKey) == "" {
			return res, "reality_missing_public_key"
		}
		net := n.Transport.NormalizedNetwork()
		if ok, reason := p.vlessComboAllowed(net, n.TLS.Enabled || reality, reality, flow, cfg.Encryption); !ok {
			return res, reason
		}

		args := append([]string{"vless"}, endpointArgs...)
		args = append(args, surgeParam("username", cfg.UUID))
		if flow != "" {
			args = append(args, surgeParam("flow", flow))
		}
		if enc := strings.TrimSpace(cfg.Encryption); enc != "" && !strings.EqualFold(enc, "none") {
			args = append(args, surgeParam("encryption", enc))
		}
		if n.TLS.Enabled {
			args = append(args, "tls=true")
		}
		if reality {
			r := n.TLS.Reality
			args = append(args, surgeParam("reality-public-key", r.PublicKey))
			if r.ShortID != "" {
				args = append(args, surgeParam("reality-short-id", r.ShortID))
			}
			if r.MLDSA65Verify != "" {
				args = append(args, surgeParam("reality-mldsa65-verify", r.MLDSA65Verify))
			}
		}
		switch net {
		case "ws", "httpupgrade":
			args = appendWSArgs(args, n.Transport, net)
		case "grpc":
			args = append(args, "grpc=true")
			svc := n.Transport.ServiceName
			if svc == "" {
				svc = n.Transport.Path
			}
			if svc != "" {
				args = append(args, surgeParam("grpc-service-name", svc))
			}
			if n.Transport.GRPCMode != "" {
				args = append(args, surgeParam("grpc-mode", n.Transport.GRPCMode))
			}
			if n.Transport.GRPCAuthority != "" {
				args = append(args, surgeParam("grpc-authority", n.Transport.GRPCAuthority))
			}
		case "xhttp":
			args = append(args, "xhttp=true")
			if n.Transport.Path != "" {
				args = append(args, surgeParam("xhttp-path", n.Transport.Path))
			}
			host := n.Transport.XHTTPHost
			if host == "" {
				host = n.Transport.Host
			}
			if host != "" {
				args = append(args, surgeParam("xhttp-host", host))
			}
			if n.Transport.XHTTPMode != "" {
				args = append(args, surgeParam("xhttp-mode", n.Transport.XHTTPMode))
			}
		}
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyTrojan:
		cfg := n.Trojan
		if cfg == nil {
			cfg = &model.TrojanConfig{}
		}
		if strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}
		if cfg.SSOptsEnabled {
			return res, "trojan_ss_opts_unsupported"
		}
		net := n.Transport.NormalizedNetwork()
		if ok, reason := p.trojanTransportAllowed(net); !ok {
			return res, reason
		}
		args := append([]string{"trojan"}, endpointArgs...)
		args = append(args, surgeParam("password", cfg.Password))
		args = appendWSArgs(args, n.Transport, net)
		if n.TLS.ShadowTLS != nil {
			stArgs, ok := surgeShadowTLSArgs(n.TLS.ShadowTLS, n.TLS.SNI)
			if !ok {
				return res, "shadow_tls_v3_missing_sni"
			}
			args = append(args, stArgs...)
		}
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxySnell:
		cfg := n.Snell
		if cfg == nil {
			cfg = &model.SnellConfig{}
		}
		if strings.TrimSpace(cfg.PSK) == "" {
			return res, "missing_psk"
		}
		version := cfg.Version
		if version == 0 {
			version = 1
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.ObfsMode))
		mode := strings.TrimSpace(cfg.Mode)
		if ok, reason := p.snellAllowed(version, obfs, mode); !ok {
			return res, reason
		}

		args := append([]string{"snell"}, endpointArgs...)
		args = append(args, surgeParam("psk", cfg.PSK), "version="+strconv.Itoa(version))
		if obfs != "" {
			args = append(args, surgeParam("obfs", obfs))
			if cfg.ObfsHost != "" {
				args = append(args, surgeParam("obfs-host", cfg.ObfsHost))
			}
		}
		if v6mode := p.snellModeOutput(version, mode); v6mode != "" {
			args = append(args, surgeParam("mode", v6mode))
		} else if mode != "" && version < 6 {
			res.degrades = append(res.degrades, "snell_mode_omitted")
		}
		if cfg.UserKey != "" {
			res.degrades = append(res.degrades, "snell_userkey_omitted")
		}
		if st := n.TLS.ShadowTLS; st != nil {
			stArgs, ok := surgeShadowTLSArgs(st, n.TLS.SNI)
			if !ok {
				return res, "shadow_tls_v3_missing_sni"
			}
			args = append(args, stArgs...)
		}
		tlsArgs, reason := surgeTLSArgs(p, n, false, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyHTTP:
		keyword := "http"
		if n.TLS.Enabled {
			keyword = "https"
		}
		args := append([]string{keyword}, endpointArgs...)
		if n.HTTP != nil {
			if n.HTTP.Username != "" {
				args = append(args, surgeParam("username", n.HTTP.Username))
			}
			if n.HTTP.Password != "" {
				args = append(args, surgeParam("password", n.HTTP.Password))
			}
			if h := surgeHeaderList(n.HTTP.Headers); h != "" {
				args = append(args, "headers="+h)
			}
		}
		if n.UDP != nil && *n.UDP {
			res.degrades = append(res.degrades, "http_udp_unsupported")
		}
		tlsArgs, reason := surgeTLSArgs(p, n, n.TLS.Enabled, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxySOCKS5:
		keyword := "socks5"
		if n.TLS.Enabled {
			keyword = "socks5-tls"
		}
		args := append([]string{keyword}, endpointArgs...)
		if n.SOCKS5 != nil {
			if n.SOCKS5.Username != "" {
				args = append(args, surgeParam("username", n.SOCKS5.Username))
			}
			if n.SOCKS5.Password != "" {
				args = append(args, surgeParam("password", n.SOCKS5.Password))
			}
		}
		if n.UDP != nil && *n.UDP {
			args = append(args, "udp-relay=true")
		}
		tlsArgs, reason := surgeTLSArgs(p, n, n.TLS.Enabled, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyHysteria2:
		cfg := n.Hysteria2
		if cfg == nil {
			cfg = &model.Hysteria2Config{}
		}
		if strings.TrimSpace(cfg.Password) == "" {
			return res, "missing_password"
		}
		if cfg.RealmOpts {
			return res, "hy2_realm_unsupported"
		}
		obfs := strings.ToLower(strings.TrimSpace(cfg.Obfs))
		if ok, reason := p.hy2OBFSAllowed(obfs); !ok {
			return res, reason
		}
		hop := surgePortHopping(cfg.Ports)
		if hop != "" && n.UnderlyingProxy != "" {
			return res, "port_hopping_underlying_conflict"
		}

		args := append([]string{"hysteria2"}, endpointArgs...)
		args = append(args, surgeParam("password", cfg.Password))
		if obfs != "" {
			if cfg.ObfsPassword == "" {
				return res, "hy2_obfs_missing_password"
			}
			switch obfs {
			case "salamander":
				args = append(args, surgeParam("salamander-password", cfg.ObfsPassword))
			case "gecko":
				args = append(args, surgeParam("gecko-password", cfg.ObfsPassword))
			default:
				return res, "hy2_obfs_unsupported"
			}
		}
		if hop != "" {
			args = append(args, surgeParam("port-hopping", hop))
		}
		args = appendHopInterval(args, cfg.HopInterval, &res.degrades, "hy2_hop_interval_range_omitted")
		if cfg.Up != "" {
			res.degrades = append(res.degrades, "hy2_up_omitted")
		}
		if bw := extractBandwidthNumber(cfg.Down); bw != "" {
			args = append(args, surgeParam("download-bandwidth", bw))
		}
		if cfg.ECN != nil {
			args = append(args, "ecn="+formatBool(*cfg.ECN))
		}
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, false)...)
		res.args = args

	case model.ProxyTUIC:
		cfg := n.TUIC
		if cfg == nil {
			cfg = &model.TUICConfig{}
		}
		verTUIC := cfg.Version
		if verTUIC == 0 {
			if cfg.Token != "" && cfg.UUID == "" {
				verTUIC = 4
			} else {
				verTUIC = 5
			}
		}
		hop := surgePortHopping(cfg.Ports)
		if hop != "" && n.UnderlyingProxy != "" {
			return res, "port_hopping_underlying_conflict"
		}
		var args []string
		if verTUIC == 4 {
			if cfg.Token == "" {
				return res, "missing_token"
			}
			args = append([]string{"tuic"}, endpointArgs...)
			args = append(args, surgeParam("token", cfg.Token))
		} else if verTUIC == 5 {
			if cfg.UUID == "" || cfg.Password == "" {
				return res, "missing_tuic_credentials"
			}
			args = append([]string{"tuic-v5"}, endpointArgs...)
			args = append(args, surgeParam("uuid", cfg.UUID), surgeParam("password", cfg.Password))
		} else {
			return res, "tuic_version_unsupported"
		}
		if hop != "" {
			args = append(args, surgeParam("port-hopping", hop))
		}
		args = appendHopInterval(args, cfg.HopInterval, &res.degrades, "tuic_hop_interval_range_omitted")
		if cfg.CongestionController != "" {
			res.degrades = append(res.degrades, "tuic_congestion_controller_omitted")
		}
		if cfg.UDPRelayMode != "" {
			res.degrades = append(res.degrades, "tuic_udp_relay_mode_omitted")
		}
		if cfg.ReduceRTT != nil {
			res.degrades = append(res.degrades, "tuic_reduce_rtt_omitted")
		}
		if cfg.HeartbeatInterval != 0 {
			res.degrades = append(res.degrades, "tuic_heartbeat_omitted")
		}
		if cfg.RequestTimeout != 0 {
			res.degrades = append(res.degrades, "tuic_timeout_omitted")
		}
		if cfg.ECN != nil {
			args = append(args, "ecn="+formatBool(*cfg.ECN))
		}
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyAnyTLS:
		cfg := n.AnyTLS
		if cfg == nil {
			cfg = &model.AnyTLSConfig{}
		}
		if cfg.Password == "" {
			return res, "missing_password"
		}
		args := append([]string{"anytls"}, endpointArgs...)
		args = append(args, surgeParam("password", cfg.Password))
		if cfg.Reuse != nil {
			args = append(args, "reuse="+formatBool(*cfg.Reuse))
		}
		if cfg.IdleSessionCheckInterval != 0 || cfg.IdleSessionTimeout != 0 || cfg.MinIdleSession != 0 {
			res.degrades = append(res.degrades, "anytls_idle_params_omitted")
		}
		if st := n.TLS.ShadowTLS; st != nil {
			stArgs, ok := surgeShadowTLSArgs(st, n.TLS.SNI)
			if !ok {
				return res, "shadow_tls_v3_missing_sni"
			}
			args = append(args, stArgs...)
		}
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyTrustTunnel:
		cfg := n.TrustTunnel
		if cfg == nil {
			cfg = &model.TrustTunnelConfig{}
		}
		args := append([]string{"trust-tunnel"}, endpointArgs...)
		if cfg.Username != "" {
			args = append(args, surgeParam("username", cfg.Username))
		}
		if cfg.Password != "" {
			args = append(args, surgeParam("password", cfg.Password))
		}
		if cfg.QUIC {
			args = append(args, "h3=true")
		}
		tlsArgs, reason := surgeTLSArgs(p, n, true, &res.degrades)
		if reason != "" {
			return res, reason
		}
		args = append(args, tlsArgs...)
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	case model.ProxyWireGuard:
		cfg := n.WireGuard
		if cfg == nil {
			cfg = &model.WireGuardConfig{}
		}
		if cfg.AmneziaWG {
			return res, "amneziawg_not_supported"
		}
		if cfg.PrivateKey == "" {
			return res, "missing_private_key"
		}
		if hasLineControlChar(cfg.PrivateKey) {
			return res, "invalid_control_char"
		}
		if hasSurgeWGKeyDelimiter(cfg.PrivateKey) {
			return res, "invalid_wireguard_field"
		}
		selfIP := stripCIDR(cfg.SelfIP)
		selfIPv6 := stripCIDR(cfg.SelfIPv6)
		if selfIP == "" && selfIPv6 == "" {
			return res, "wireguard_missing_self_ip"
		}
		if hasLineControlChar(selfIP) || hasLineControlChar(selfIPv6) {
			return res, "invalid_control_char"
		}
		if hasSurgeDelimiter(selfIP) || hasSurgeDelimiter(selfIPv6) {
			return res, "invalid_wireguard_field"
		}
		for _, d := range cfg.DNS {
			if hasLineControlChar(d) {
				return res, "invalid_control_char"
			}
			if hasSurgeDelimiter(d) {
				return res, "invalid_wireguard_field"
			}
		}
		mtu := cfg.MTU
		if mtu != 0 && (mtu < 576 || mtu > 1420) {
			mtu = 1280
			res.degrades = append(res.degrades, "wireguard_mtu_defaulted")
		}
		if mtu == 0 {
			mtu = 1280
		}

		wgLines := []string{
			"private-key = " + cfg.PrivateKey,
			"mtu = " + strconv.Itoa(mtu),
		}
		if selfIP != "" {
			wgLines = append(wgLines, "self-ip = "+selfIP)
		}
		if selfIPv6 != "" {
			wgLines = append(wgLines, "self-ip-v6 = "+selfIPv6)
		}
		if len(cfg.DNS) > 0 {
			wgLines = append(wgLines, "dns-server = "+strings.Join(cfg.DNS, ", "))
		}

		type peerSpec struct {
			host      string
			port      int
			pub       string
			psk       string
			allowed   []string
			reserved  []int
			keepAlive int
		}
		var peers []peerSpec
		if len(cfg.Peers) > 0 {
			for _, p := range cfg.Peers {
				if strings.TrimSpace(p.Server) == "" || p.Port < 1 || p.Port > 65535 {
					return res, "invalid_port"
				}
				ps := peerSpec{
					host:      p.Server,
					port:      p.Port,
					pub:       firstNonEmpty(p.PublicKey, cfg.PublicKey),
					psk:       firstNonEmpty(p.PreSharedKey, cfg.PreSharedKey),
					allowed:   p.AllowedIPs,
					reserved:  p.Reserved,
					keepAlive: p.KeepAlive,
				}
				if len(ps.allowed) == 0 {
					ps.allowed = cfg.AllowedIPs
				}
				if len(ps.reserved) == 0 {
					ps.reserved = cfg.Reserved
				}
				if ps.keepAlive == 0 {
					ps.keepAlive = cfg.KeepAlive
				}
				peers = append(peers, ps)
			}
		} else {
			peers = append(peers, peerSpec{
				host:      n.Server,
				port:      n.Port,
				pub:       cfg.PublicKey,
				psk:       cfg.PreSharedKey,
				allowed:   cfg.AllowedIPs,
				reserved:  cfg.Reserved,
				keepAlive: cfg.KeepAlive,
			})
		}
		for _, ps := range peers {
			if ps.pub == "" {
				return res, "missing_public_key"
			}
			if hasLineControlChar(ps.host) || hasLineControlChar(ps.pub) || hasLineControlChar(ps.psk) {
				return res, "invalid_control_char"
			}
			if hasSurgeDelimiter(ps.host) || hasSurgeWGKeyDelimiter(ps.pub) || hasSurgeWGKeyDelimiter(ps.psk) {
				return res, "invalid_wireguard_field"
			}
			for _, a := range ps.allowed {
				if hasLineControlChar(a) {
					return res, "invalid_control_char"
				}
			}
			allowed := ps.allowed
			if len(allowed) == 0 {
				allowed = []string{"0.0.0.0/0", "::/0"}
			}
			parts := []string{
				"public-key = " + ps.pub,
				"allowed-ips = " + escapeQuoted(strings.Join(allowed, ", ")),
				"endpoint = " + surgeEndpoint(ps.host, ps.port),
			}
			if ps.psk != "" {
				parts = append(parts, "preshared-key = "+ps.psk)
			}
			if ps.keepAlive > 0 {
				parts = append(parts, "keepalive = "+strconv.Itoa(ps.keepAlive))
			}
			if len(ps.reserved) > 0 {
				parts = append(parts, "client-id = "+joinIntsSlash(ps.reserved))
			}
			wgLines = append(wgLines, "peer = ("+strings.Join(parts, ", ")+")")
		}

		if n.InterfaceName != "" {
			res.degrades = append(res.degrades, "interface_omitted")
		}
		args := []string{"wireguard", "section-name=" + wgSectionPlaceholder}
		args = append(args, commonSurgeArgs(n, false)...)
		res.args = args
		res.wgLines = wgLines

	case model.ProxySSH:
		cfg := n.SSH
		if cfg == nil {
			cfg = &model.SSHConfig{}
		}
		if cfg.Username == "" {
			return res, "missing_username"
		}
		if cfg.PrivateKeyPassphrase != "" {
			return res, "ssh_key_passphrase_unsupported"
		}
		if cfg.Password == "" && cfg.PrivateKey == "" {
			return res, "ssh_missing_auth"
		}
		args := append([]string{"ssh"}, endpointArgs...)
		args = append(args, surgeParam("username", cfg.Username))
		if cfg.Password != "" {
			args = append(args, surgeParam("password", cfg.Password))
		}
		if cfg.PrivateKey != "" {
			args = append(args, "private-key="+ksNamePlaceholder)
			res.pem = cfg.PrivateKey
		}
		if len(cfg.HostKeys) > 0 {
			args = append(args, surgeParam("server-fingerprint", strings.Join(cfg.HostKeys, ", ")))
		}
		res.degrades = append(res.degrades, commonSurgeDegrades(n)...)
		args = append(args, commonSurgeArgs(n, true)...)
		res.args = args

	default:
		return res, p.defaultSkipReason
	}

	return res, ""
}

func appendWSArgs(args []string, t model.TransportConfig, net string) []string {
	switch net {
	case "ws", "httpupgrade":
		args = append(args, "ws=true")
		if net == "httpupgrade" {
			args = append(args, "ws-http-upgrade=true")
		}
		if t.Path != "" {
			args = append(args, surgeParam("ws-path", t.Path))
		}
		if h := surgeWSHeaders(t.Host, t.Headers); h != "" {
			args = append(args, "ws-headers="+h)
		}
	}
	return args
}

func appendHopInterval(args []string, interval string, degrades *[]string, rangeReason string) []string {
	iv := strings.TrimSpace(interval)
	if iv == "" {
		return args
	}
	if strings.Contains(iv, "-") {
		*degrades = append(*degrades, rangeReason)
		return args
	}
	return append(args, surgeParam("port-hopping-interval", iv))
}

func extractBandwidthNumber(s string) string {
	fields := strings.Fields(strings.TrimSpace(s))
	if len(fields) == 0 {
		return ""
	}
	tok := fields[0]
	start := -1
	end := -1
	for i, r := range tok {
		if (r >= '0' && r <= '9') || r == '.' {
			if start < 0 {
				start = i
			}
			end = i + 1
		} else if start >= 0 {
			break
		}
	}
	if start < 0 {
		return ""
	}
	num := tok[start:end]
	if _, err := strconv.ParseFloat(num, 64); err != nil {
		return ""
	}
	return num
}

func surgeShadowTLSArgs(st *model.ShadowTLSConfig, fallbackSNI string) ([]string, bool) {
	if st == nil {
		return nil, true
	}
	ver := st.Version
	if ver == 0 {
		ver = 2
	}
	sni := st.SNI
	if sni == "" {
		sni = fallbackSNI
	}
	if ver == 3 && strings.TrimSpace(sni) == "" {
		return nil, false
	}
	var args []string
	args = append(args, "shadow-tls-version="+strconv.Itoa(ver))
	if st.Password != "" {
		args = append(args, surgeParam("shadow-tls-password", st.Password))
	}
	if ver == 3 {
		args = append(args, surgeParam("shadow-tls-sni", sni))
	}
	return args, true
}

func surgeTLSArgs(p surgePolicy, n model.Proxy, allowSNI bool, degrades *[]string) ([]string, string) {
	var args []string
	t := n.TLS
	isReality := t.Reality != nil

	if t.DisableSNI {
		args = append(args, "sni=off")
	} else if allowSNI && t.SNI != "" {
		args = append(args, surgeParam("sni", t.SNI))
	}
	if t.SkipCertVerify != nil && !isReality {
		args = append(args, "skip-cert-verify="+formatBool(*t.SkipCertVerify))
	}
	if t.Fingerprint != "" && !isReality {
		fp := strings.TrimSpace(t.Fingerprint)
		if len(fp) >= 7 && strings.EqualFold(fp[:7], "sha256:") {
			fp = fp[7:]
		}
		fp = strings.ToLower(strings.ReplaceAll(fp, ":", ""))
		args = append(args, surgeParam("server-cert-fingerprint-sha256", fp))
	}

	if len(t.ALPN) > 0 {
		if p.emitALPN {
			args = append(args, surgeParam("alpn", strings.Join(t.ALPN, ",")))
		} else if !isDefaultALPN(n.Type, t.ALPN) {
			*degrades = append(*degrades, "surge5_alpn_omitted")
		}
	}

	if t.ServerCertVerifyName != "" {
		if p.emitCertVerifyName {
			args = append(args, surgeParam("server-cert-verify-name", t.ServerCertVerifyName))
		} else {
			*degrades = append(*degrades, "surge5_cert_verify_name_omitted")
		}
	}
	if t.ClientFingerprint != "" {
		if p.emitClientFingerprint {
			args = append(args, surgeParam("client-fingerprint", surgeClientFingerprint(t.ClientFingerprint)))
		} else {
			*degrades = append(*degrades, "surge5_client_fingerprint_omitted")
		}
	}
	if t.ECH != nil && t.ECH.Enable {
		if isReality {
			return nil, "ech_reality_conflict"
		}
		if p.emitECH {
			if t.ECH.Config != "" {
				args = append(args, surgeParam("ech-config", t.ECH.Config))
			}
		} else {
			*degrades = append(*degrades, "surge5_ech_omitted")
		}
	}

	return args, ""
}

func isDefaultALPN(pt model.ProxyType, alpn []string) bool {
	if len(alpn) != 1 {
		return false
	}
	return alpn[0] == "h3" && (pt == model.ProxyHysteria2 || pt == model.ProxyTUIC)
}

func commonSurgeDegrades(n model.Proxy) []string {
	var d []string
	if n.SMux {
		d = append(d, "smux_omitted")
	}
	if n.MPTCP {
		d = append(d, "mptcp_omitted")
	}
	if n.RoutingMark != 0 {
		d = append(d, "routing_mark_omitted")
	}
	return d
}

func commonSurgeArgs(n model.Proxy, allowInterface bool) []string {
	var args []string
	if n.TFO != nil {
		args = append(args, "tfo="+formatBool(*n.TFO))
	}
	if n.UnderlyingProxy != "" {
		args = append(args, surgeParam("underlying-proxy", n.UnderlyingProxy))
	}
	if ipver := surgeIPVersion(n.IPVersion); ipver != "" {
		args = append(args, "ip-version="+ipver)
	}
	if allowInterface && n.InterfaceName != "" {
		args = append(args, surgeParam("interface", n.InterfaceName))
	}
	return args
}

func hasSurgeControlFields(n model.Proxy) bool {
	if hasLineControlChar(n.Name) || hasLineControlChar(n.UnderlyingProxy) || hasLineControlChar(n.InterfaceName) ||
		hasLineControlChar(n.TLS.SNI) || hasLineControlChar(n.TLS.ClientFingerprint) || hasLineControlChar(n.TLS.Fingerprint) ||
		hasLineControlChar(n.TLS.ServerCertVerifyName) {
		return true
	}
	for _, a := range n.TLS.ALPN {
		if hasLineControlChar(a) {
			return true
		}
	}
	if n.TLS.ECH != nil && hasLineControlChar(n.TLS.ECH.Config) {
		return true
	}
	if n.TLS.Reality != nil && (hasLineControlChar(n.TLS.Reality.PublicKey) || hasLineControlChar(n.TLS.Reality.ShortID) || hasLineControlChar(n.TLS.Reality.MLDSA65Verify)) {
		return true
	}
	if n.TLS.ShadowTLS != nil && (hasLineControlChar(n.TLS.ShadowTLS.Password) || hasLineControlChar(n.TLS.ShadowTLS.SNI)) {
		return true
	}
	if hasLineControlChar(n.Transport.Path) || hasLineControlChar(n.Transport.Host) || hasLineControlChar(n.Transport.ServiceName) ||
		hasLineControlChar(n.Transport.GRPCMode) || hasLineControlChar(n.Transport.GRPCAuthority) ||
		hasLineControlChar(n.Transport.XHTTPHost) || hasLineControlChar(n.Transport.XHTTPMode) {
		return true
	}
	for k, v := range n.Transport.Headers {
		if hasLineControlChar(k) || hasLineControlChar(v) {
			return true
		}
	}
	if n.SS != nil {
		if hasLineControlChar(n.SS.Cipher) || hasLineControlChar(n.SS.Password) || hasLineControlChar(n.SS.Plugin) {
			return true
		}
		for k, v := range n.SS.PluginOpts {
			if hasLineControlChar(k) || hasLineControlChar(v) {
				return true
			}
		}
	}
	if n.VMess != nil && (hasLineControlChar(n.VMess.UUID) || hasLineControlChar(n.VMess.Cipher)) {
		return true
	}
	if n.VLESS != nil && (hasLineControlChar(n.VLESS.UUID) || hasLineControlChar(n.VLESS.Flow) || hasLineControlChar(n.VLESS.Encryption)) {
		return true
	}
	if n.Trojan != nil && hasLineControlChar(n.Trojan.Password) {
		return true
	}
	if n.Snell != nil && (hasLineControlChar(n.Snell.PSK) || hasLineControlChar(n.Snell.ObfsMode) || hasLineControlChar(n.Snell.ObfsHost) || hasLineControlChar(n.Snell.Mode)) {
		return true
	}
	if n.HTTP != nil {
		if hasLineControlChar(n.HTTP.Username) || hasLineControlChar(n.HTTP.Password) {
			return true
		}
		for k, v := range n.HTTP.Headers {
			if hasLineControlChar(k) || hasLineControlChar(v) {
				return true
			}
		}
	}
	if n.SOCKS5 != nil && (hasLineControlChar(n.SOCKS5.Username) || hasLineControlChar(n.SOCKS5.Password)) {
		return true
	}
	if n.Hysteria2 != nil && (hasLineControlChar(n.Hysteria2.Password) || hasLineControlChar(n.Hysteria2.Ports) || hasLineControlChar(n.Hysteria2.HopInterval) || hasLineControlChar(n.Hysteria2.ObfsPassword)) {
		return true
	}
	if n.TUIC != nil && (hasLineControlChar(n.TUIC.Token) || hasLineControlChar(n.TUIC.UUID) || hasLineControlChar(n.TUIC.Password) || hasLineControlChar(n.TUIC.Ports) || hasLineControlChar(n.TUIC.HopInterval)) {
		return true
	}
	if n.AnyTLS != nil && hasLineControlChar(n.AnyTLS.Password) {
		return true
	}
	if n.SSH != nil {
		if hasLineControlChar(n.SSH.Username) || hasLineControlChar(n.SSH.Password) {
			return true
		}
		for _, hk := range n.SSH.HostKeys {
			if hasLineControlChar(hk) {
				return true
			}
		}
	}
	if n.TrustTunnel != nil && (hasLineControlChar(n.TrustTunnel.Username) || hasLineControlChar(n.TrustTunnel.Password)) {
		return true
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
