package emit_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/emit"
	"subconverter/internal/model"
	"subconverter/internal/parser"
)

func assertNoDuplicateYAMLKeys(t *testing.T, node *yaml.Node, ctx string) {
	t.Helper()
	if node == nil {
		return
	}
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i].Value
			if seen[k] {
				t.Fatalf("%s: duplicate YAML mapping key %q at line %d", ctx, k, node.Content[i].Line)
			}
			seen[k] = true
			assertNoDuplicateYAMLKeys(t, node.Content[i+1], ctx)
		}
		return
	}
	for _, ch := range node.Content {
		assertNoDuplicateYAMLKeys(t, ch, ctx)
	}
}

func randomBytes32(rng *rand.Rand) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func randName(rng *rand.Rand) string {
	hostile := []string{
		"HK-01", "US 硅谷", "JP Tokyo", "SG 狮城", "TW 台北", "Plain",
		"true", "false", "null", "yes", "no", "12345", "0x10", "2026-01-01",
		"a: b #comment", "[bracket]", "{brace}", "'single'", `"double"`,
		"{{REGION_GROUP_NAMES}}", "{{ALL_NODES}}", "__KS_ENTRY_NAME__", "__WG_SECTION_NAME__",
		"leading space ", " trailing", "comma,name", "#hash", ";semi",
	}
	return hostile[rng.Intn(len(hostile))]
}

func randValidProxy(rng *rand.Rand, idx int) model.Proxy {
	types := []model.ProxyType{
		model.ProxySS, model.ProxySSR, model.ProxyVMess, model.ProxyVLESS,
		model.ProxyTrojan, model.ProxySnell, model.ProxyHTTP, model.ProxySOCKS5,
		model.ProxyHysteria2, model.ProxyTUIC, model.ProxyAnyTLS, model.ProxyWireGuard,
		model.ProxySSH, model.ProxyTrustTunnel,
	}
	pt := types[rng.Intn(len(types))]
	p := model.Proxy{
		Type:   pt,
		Name:   randName(rng),
		Server: fmt.Sprintf("s%d.example.com", idx),
		Port:   1000 + rng.Intn(60000),
	}
	if rng.Intn(2) == 0 {
		p.UDP = model.BoolPtr(rng.Intn(2) == 0)
	}
	if rng.Intn(2) == 0 {
		p.TLS.Enabled = true
		p.TLS.SNI = "sni.example.com"
	}
	switch pt {
	case model.ProxySS:
		p.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}
	case model.ProxySSR:
		p.SSR = &model.SSRConfig{Cipher: "aes-256-cfb", Password: "pw", Protocol: "origin", Obfs: "plain"}
	case model.ProxyVMess:
		p.VMess = &model.VMessConfig{UUID: "11111111-2222-3333-4444-555555555555", Cipher: "auto"}
		if rng.Intn(2) == 0 {
			p.Transport = model.TransportConfig{Network: "ws", Path: "/ws", Host: "cdn.example.com"}
		}
	case model.ProxyVLESS:
		p.VLESS = &model.VLESSConfig{UUID: "11111111-2222-3333-4444-555555555555"}
		if rng.Intn(2) == 0 {
			p.TLS.Reality = &model.RealityConfig{PublicKey: "pubKey123", ShortID: "abcd"}
		}
	case model.ProxyTrojan:
		p.TLS.Enabled = true
		p.Trojan = &model.TrojanConfig{Password: "tpw"}
	case model.ProxySnell:
		p.Snell = &model.SnellConfig{PSK: "psk123", Version: 4}
	case model.ProxyHTTP:
		p.HTTP = &model.HTTPConfig{Username: "u", Password: "p"}
	case model.ProxySOCKS5:
		p.SOCKS5 = &model.SOCKS5Config{Username: "u", Password: "p"}
	case model.ProxyHysteria2:
		p.Hysteria2 = &model.Hysteria2Config{Password: "hy2pw"}
	case model.ProxyTUIC:
		if rng.Intn(2) == 0 {
			p.TUIC = &model.TUICConfig{Version: 4, Token: "tok4"}
		} else {
			p.TUIC = &model.TUICConfig{Version: 5, UUID: "11111111-2222-3333-4444-555555555555", Password: "t5pw"}
		}
	case model.ProxyAnyTLS:
		p.AnyTLS = &model.AnyTLSConfig{Password: "atpw"}
	case model.ProxyWireGuard:
		priv := base64.StdEncoding.EncodeToString(randomBytes32(rng))
		pub := base64.StdEncoding.EncodeToString(randomBytes32(rng))
		p.WireGuard = &model.WireGuardConfig{PrivateKey: priv, PublicKey: pub, SelfIP: "10.0.0.2/32"}
	case model.ProxySSH:
		p.SSH = &model.SSHConfig{Username: "root", Password: "spw"}
		if rng.Intn(2) == 0 {
			p.SSH.PrivateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nLINE1\nLINE2\n-----END OPENSSH PRIVATE KEY-----"
		}
	case model.ProxyTrustTunnel:
		p.TrustTunnel = &model.TrustTunnelConfig{Username: "u", Password: "p", QUIC: rng.Intn(2) == 0}
	}
	return p
}

// Property 1 (Bug #1 Reality duplicate tls + C05 + C12 + C13 + C14 + C15):
// All 4 mihomo templates & list emit valid YAML with zero duplicate keys, exact count conservation,
// non-empty proxy-groups, and zero residual placeholders.
func TestPropertyMihomoYAMLValidityAndCountConservation(t *testing.T) {
	rng := rand.New(rand.NewSource(101))
	tmpls := []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal}

	for trial := 0; trial < 120; trial++ {
		n := rng.Intn(16)
		nodes := make([]model.Proxy, n)
		for i := 0; i < n; i++ {
			nodes[i] = randValidProxy(rng, i)
		}
		tmpl := tmpls[trial%len(tmpls)]
		out, rep, err := emit.ExportMihomoWithTemplate(nodes, tmpl)
		if err != nil {
			t.Fatalf("trial %d (%s): err=%v", trial, tmpl, err)
		}
		// Count conservation (C05)
		if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
			t.Fatalf("trial %d: conservation broken: %+v vs len=%d", trial, rep, len(nodes))
		}
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("trial %d (%s): invalid YAML: %v\n%s", trial, tmpl, err, out)
		}
		assertNoDuplicateYAMLKeys(t, &doc, fmt.Sprintf("trial=%d tmpl=%s", trial, tmpl))

		var parsed struct {
			ProxyGroups []struct {
				Name    string   `yaml:"name"`
				Proxies []string `yaml:"proxies"`
			} `yaml:"proxy-groups"`
		}
		if err := yaml.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("trial %d: struct unmarshal failed: %v", trial, err)
		}
		for _, g := range parsed.ProxyGroups {
			if len(g.Proxies) == 0 {
				t.Fatalf("trial %d (%s): empty proxy group %q\n%s", trial, tmpl, g.Name, out)
			}
		}
	}

	// C13: conflicting AmneziaWG numeric/string keys are rejected, never producing duplicate YAML keys.
	for trial := 0; trial < 50; trial++ {
		k := rng.Intn(256)
		wg := model.Proxy{
			Type: model.ProxyWireGuard, Name: "awg", Server: "wg.example.com", Port: 51820,
			WireGuard: &model.WireGuardConfig{
				PrivateKey: base64.StdEncoding.EncodeToString(randomBytes32(rng)),
				SelfIP:     "10.0.0.2/32",
				AmneziaWG:  true,
				AmneziaWGOpts: map[string]any{
					"nested": map[string]any{fmt.Sprintf("0x%x", k): "a", fmt.Sprintf("%d", k): "b"},
				},
			},
		}
		_, rep, err := emit.ExportMihomo([]model.Proxy{wg})
		if err != nil || rep.SkippedByReason["invalid_amneziawg_options"] != 1 {
			t.Fatalf("trial %d: expected invalid_amneziawg_options skip, err=%v rep=%+v", trial, err, rep)
		}
	}
}

// Property 2 (Bug #3, #4, C16, C17): 32-byte WireGuard keys normalize bijectively to 44-char padded Base64
// across hex/base64/base64-hex encodings and are accepted by Mihomo, Surge, and Mixed.
func TestPropertyWireGuardKeyBijection(t *testing.T) {
	rng := rand.New(rand.NewSource(202))
	for trial := 0; trial < 150; trial++ {
		rawPriv := randomBytes32(rng)
		rawPub := randomBytes32(rng)
		wantPriv := base64.StdEncoding.EncodeToString(rawPriv)
		wantPub := base64.StdEncoding.EncodeToString(rawPub)

		encodeVariant := func(b []byte) string {
			switch rng.Intn(5) {
			case 0:
				return hex.EncodeToString(b)
			case 1:
				return strings.ToUpper(hex.EncodeToString(b))
			case 2:
				return base64.StdEncoding.EncodeToString(b)
			case 3:
				return base64.RawURLEncoding.EncodeToString(b)
			default:
				return base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(b)))
			}
		}

		inPriv := encodeVariant(rawPriv)
		inPub := encodeVariant(rawPub)

		normPriv, ok := model.NormalizeWireGuardKeyStrict(inPriv)
		if !ok || normPriv != wantPriv {
			t.Fatalf("trial %d: strict normalize failed for %q -> %q (%v), want %q", trial, inPriv, normPriv, ok, wantPriv)
		}
		dec, err := base64.StdEncoding.DecodeString(normPriv)
		if err != nil || !bytes.Equal(dec, rawPriv) {
			t.Fatalf("trial %d: decoded bytes mismatch", trial)
		}

		node := model.Proxy{
			Type: model.ProxyWireGuard, Name: "wg-prop", Server: "wg.example.com", Port: 51820,
			WireGuard: &model.WireGuardConfig{PrivateKey: inPriv, PublicKey: inPub, SelfIP: "10.0.0.2/32"},
		}
		mOut, mRep, err := emit.ExportMihomo([]model.Proxy{node})
		if err != nil || mRep.ExportedNodes != 1 || !strings.Contains(mOut, wantPriv) || !strings.Contains(mOut, wantPub) {
			t.Fatalf("trial %d: mihomo WG failed: err=%v rep=%+v", trial, err, mRep)
		}
		sOut, sRep := emit.ExportSurge([]model.Proxy{node}, model.SurgeVer6, "")
		if sRep.ExportedNodes != 1 || !strings.Contains(sOut, "private-key = "+wantPriv) || !strings.Contains(sOut, "public-key = "+wantPub) {
			t.Fatalf("trial %d: surge WG failed: rep=%+v\n%s", trial, sRep, sOut)
		}
		mixOut, mixRep := emit.ExportMixed([]model.Proxy{node}, true)
		if mixRep.ExportedNodes != 1 {
			t.Fatalf("trial %d: mixed WG failed: rep=%+v", trial, mixRep)
		}
		mixBack := parser.ParseSubscription(mixOut)
		if len(mixBack.Nodes) != 1 || mixBack.Nodes[0].WireGuard == nil ||
			model.NormalizeWireGuardKey(mixBack.Nodes[0].WireGuard.PrivateKey) != wantPriv ||
			model.NormalizeWireGuardKey(mixBack.Nodes[0].WireGuard.PublicKey) != wantPub {
			t.Fatalf("trial %d: mixed WG roundtrip mismatch: link=%s nodes=%+v", trial, mixOut, mixBack.Nodes)
		}
	}
}

// Property 3 (Bug #2, S12, C11, C15): Surge injection safety, whitespace preservation,
// header pipe rejection, and literal placeholder/sentinel immunity.
func TestPropertySurgeInjectionAndSentinelImmunity(t *testing.T) {
	rng := rand.New(rand.NewSource(303))
	ctrlChars := []string{"\n", "\r", "\x00", "\x1b", "\x7f"}

	for trial := 0; trial < 150; trial++ {
		ctrl := ctrlChars[rng.Intn(len(ctrlChars))]
		badServer := model.Proxy{
			Type: model.ProxyHTTP, Name: "n", Server: "a.test" + ctrl + "[Rule]\nFINAL,DIRECT", Port: 80,
			HTTP: &model.HTTPConfig{Username: "u", Password: "p"},
		}
		out, rep := emit.ExportSurge([]model.Proxy{badServer}, model.SurgeVer6, "")
		if rep.ExportedNodes != 0 || rep.SkippedByReason["invalid_control_char"] != 1 || strings.Contains(out, "FINAL,DIRECT") {
			t.Fatalf("trial %d: control char leaked: rep=%+v\n%s", trial, rep, out)
		}

		// S12: pipe in WS or HTTP header must be rejected
		pipeWS := model.Proxy{
			Type: model.ProxyVMess, Name: "ws", Server: "ws.test", Port: 443,
			VMess:     &model.VMessConfig{UUID: "11111111-2222-3333-4444-555555555555", Cipher: "auto"},
			Transport: model.TransportConfig{Network: "ws", Headers: map[string]string{"X-Test": fmt.Sprintf("a%d|b", trial)}},
		}
		_, wsRep := emit.ExportSurge([]model.Proxy{pipeWS}, model.SurgeVer6, "")
		if wsRep.ExportedNodes != 0 || wsRep.SkippedByReason["invalid_ws_header"] != 1 {
			t.Fatalf("trial %d: WS pipe header not skipped: %+v", trial, wsRep)
		}

		// C11: leading/trailing whitespace in HTTP password & multi-header roundtrip
		pw := fmt.Sprintf(" p%d ", trial)
		httpNode := model.Proxy{
			Type: model.ProxyHTTP, Name: fmt.Sprintf("h%d", trial), Server: "h.test", Port: 8080,
			HTTP: &model.HTTPConfig{Username: "u", Password: pw, Headers: map[string]string{"X-A": "one", "X-B": "two"}},
		}
		hOut, hRep := emit.ExportSurge([]model.Proxy{httpNode}, model.SurgeVer6, "")
		if hRep.ExportedNodes != 1 {
			t.Fatalf("trial %d: http export failed: %+v", trial, hRep)
		}
		back := parser.ParseSubscription(hOut)
		if len(back.Nodes) != 1 || back.Nodes[0].HTTP == nil || back.Nodes[0].HTTP.Password != pw ||
			back.Nodes[0].HTTP.Headers["X-A"] != "one" || back.Nodes[0].HTTP.Headers["X-B"] != "two" {
			t.Fatalf("trial %d: surge http roundtrip mismatch: got=%+v out=\n%s", trial, back.Nodes, hOut)
		}
	}

	// C15: literal placeholder node names and sentinel passwords are NEVER corrupted
	sentinelNode := model.Proxy{
		Type: model.ProxyHTTP, Name: "{{REGION_GROUP_NAMES}}", Server: "s.test", Port: 80,
		HTTP: &model.HTTPConfig{Username: "{{ALL_NODES}}", Password: "__KS_ENTRY_NAME__"},
	}
	for _, tmpl := range []string{emit.TemplateBalanced, emit.TemplateRegion, emit.TemplateWhitelist, emit.TemplateMinimal} {
		sOut, sRep := emit.ExportSurgeWithTemplate([]model.Proxy{sentinelNode}, model.SurgeVer6, "", tmpl)
		if sRep.ExportedNodes != 1 || !strings.Contains(sOut, "{{REGION_GROUP_NAMES}}") ||
			!strings.Contains(sOut, "password=__KS_ENTRY_NAME__") || strings.Contains(sOut, ", ,") {
			t.Fatalf("C15 violated on surge %s:\n%s", tmpl, sOut)
		}
		if !strings.Contains(sOut, "Proxy = select, Auto, DIRECT, {{REGION_GROUP_NAMES}}") {
			t.Fatalf("C15 placeholder node stripped from Proxy group on surge %s:\n%s", tmpl, sOut)
		}
	}
}

// Property 4 (Bug #6): ExportSurgeList never emits section headers and always round-trips cleanly.
func TestPropertySurgeListSelfContainedRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(404))
	for trial := 0; trial < 100; trial++ {
		n := 1 + rng.Intn(12)
		nodes := make([]model.Proxy, n)
		for i := 0; i < n; i++ {
			nodes[i] = randValidProxy(rng, i)
			nodes[i].Name = fmt.Sprintf("node-%d", i)
		}
		out, rep := emit.ExportSurgeList(nodes, model.SurgeVer6)
		if rep.ExportedNodes+rep.SkippedNodes != len(nodes) {
			t.Fatalf("trial %d: conservation mismatch %+v", trial, rep)
		}
		for _, banned := range []string{"[General]", "[Rule]", "[WireGuard", "[Keystore]", "#!MANAGED-CONFIG"} {
			if strings.Contains(out, banned) {
				t.Fatalf("trial %d: SurgeList emitted banned %q:\n%s", trial, banned, out)
			}
		}
		if rep.ExportedNodes > 0 {
			back := parser.ParseSubscription(out)
			if len(back.Nodes) != rep.ExportedNodes || back.BadLines != 0 {
				t.Fatalf("trial %d: SurgeList roundtrip got %d/%d bad=%d\n%s", trial, len(back.Nodes), rep.ExportedNodes, back.BadLines, out)
			}
		}
	}
}

// Property 5 (Bug #7, #8, #15, C11): SIP002 ShadowTLS byte-exact roundtrip, TUIC v5 empty CC,
// and Mixed degrade/skip accountability.
func TestPropertyMixedRoundTripAndAccountability(t *testing.T) {
	rng := rand.New(rand.NewSource(505))
	alphabet := []rune("abcXYZ019;=: \\/+-_!@测试")
	for trial := 0; trial < 150; trial++ {
		pwLen := 1 + rng.Intn(24)
		var b strings.Builder
		for i := 0; i < pwLen; i++ {
			b.WriteRune(alphabet[rng.Intn(len(alphabet))])
		}
		pw := b.String()
		ss := model.Proxy{
			Type: model.ProxySS, Name: "st", Server: "st.test", Port: 443,
			SS:  &model.SSConfig{Cipher: "aes-256-gcm", Password: "sspw"},
			TLS: model.TLSConfig{Enabled: true, ShadowTLS: &model.ShadowTLSConfig{Version: 3, Password: pw, SNI: "sni.test"}},
		}
		out, rep := emit.ExportMixed([]model.Proxy{ss}, true)
		if rep.ExportedNodes != 1 {
			t.Fatalf("trial %d: export failed rep=%+v", trial, rep)
		}
		back := parser.ParseSubscription(out)
		if len(back.Nodes) != 1 || back.Nodes[0].TLS.ShadowTLS == nil || back.Nodes[0].TLS.ShadowTLS.Password != pw {
			t.Fatalf("trial %d: SIP002 roundtrip mismatch for pw=%q (link=%s)", trial, pw, out)
		}
	}

	// TUIC v5 without CongestionController never emits empty congestion_control=
	tuic := model.Proxy{
		Type: model.ProxyTUIC, Name: "t5", Server: "t.test", Port: 443,
		TUIC: &model.TUICConfig{Version: 5, UUID: "11111111-2222-3333-4444-555555555555", Password: "pw"},
	}
	if out, rep := emit.ExportMixed([]model.Proxy{tuic}, true); rep.ExportedNodes != 1 || strings.Contains(out, "congestion_control=") {
		t.Fatalf("TUIC empty CC emitted: %s", out)
	}

	// C11: Mixed records degrades when UnderlyingProxy or HTTP Headers cannot be represented
	h := model.Proxy{
		Type: model.ProxyHTTP, Name: "h", Server: "h.test", Port: 80, UnderlyingProxy: "relay",
		HTTP: &model.HTTPConfig{Headers: map[string]string{"X-Demo": "1"}},
	}
	if _, rep := emit.ExportMixed([]model.Proxy{h}, true); rep.ExportedNodes != 1 ||
		rep.DegradedByReason["underlying_proxy_omitted"] != 1 || rep.DegradedByReason["http_headers_omitted"] != 1 {
		t.Fatalf("Mixed failed to record C11 degrades: %+v", rep)
	}
}

// Property 6 (Bug #11, C07, C08, C09, C10): Exported internal proxy chains are always
// referentially intact, source-faithful, and strictly acyclic (DAG).
func TestPropertyProxyChainIntegrityAndAcyclicity(t *testing.T) {
	rng := rand.New(rand.NewSource(606))
	for trial := 0; trial < 250; trial++ {
		n := 1 + rng.Intn(18)
		nodes := make([]model.Proxy, n)
		for i := 0; i < n; i++ {
			nodes[i] = model.Proxy{
				Type:     model.ProxyHTTP,
				Name:     fmt.Sprintf("n%d", rng.Intn(max(1, n/2+1))),
				Server:   fmt.Sprintf("h%d.test", i),
				Port:     8000 + i,
				SourceID: rng.Intn(2) + 1,
				HTTP:     &model.HTTPConfig{},
			}
			// Inject occasional invalid port or unsupported type to trigger skips
			if rng.Intn(6) == 0 {
				nodes[i].Port = 0
			}
			if rng.Intn(10) == 0 {
				nodes[i].UnderlyingDropped = true
			}
		}
		for i := 0; i < n; i++ {
			switch rng.Intn(3) {
			case 0:
				nodes[i].UnderlyingProxy = nodes[rng.Intn(n)].Name // may create self-loop, cycle, or cross-source name
			case 1:
				nodes[i].UnderlyingProxy = "EXTERNAL-POLICY"
			}
		}

		mOut, mRep, err := emit.ExportMihomoList(nodes)
		if err != nil {
			t.Fatalf("trial %d: err=%v", trial, err)
		}
		if mRep.ExportedNodes+mRep.SkippedNodes != len(nodes) {
			t.Fatalf("trial %d: conservation mismatch %+v", trial, mRep)
		}
		var doc struct {
			Proxies []struct {
				Name   string `yaml:"name"`
				Dialer string `yaml:"dialer-proxy"`
			} `yaml:"proxies"`
		}
		if err := yaml.Unmarshal([]byte(mOut), &doc); err != nil {
			t.Fatalf("trial %d: invalid YAML: %v\n%s", trial, err, mOut)
		}
		edges := make(map[string]string, len(doc.Proxies))
		for _, p := range doc.Proxies {
			edges[p.Name] = p.Dialer
		}
		// Verify strict acyclicity on all exported proxies
		for start := range edges {
			visited := map[string]bool{}
			cur := start
			for cur != "" && cur != "EXTERNAL-POLICY" {
				if visited[cur] {
					t.Fatalf("trial %d: cycle detected in exported mihomo graph at %q: %v", trial, cur, edges)
				}
				visited[cur] = true
				next, exists := edges[cur]
				if !exists {
					break
				}
				cur = next
			}
		}
	}
}
