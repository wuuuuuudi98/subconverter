package parser_test

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"subconverter/internal/model"
	"subconverter/internal/parser"
)

// Property 1 (C02): Plain URI lists with [Proxy]/[Keystore]/[WireGuard ...] inside #fragment
// are never misclassified as empty Surge configs.
func TestPropertyURIListBracketFragmentNotSwallowed(t *testing.T) {
	rng := rand.New(rand.NewSource(701))
	traps := []string{"[Proxy]", "[Keystore]", "[WireGuard x]", "[Rule]", "a = ss, 1.1.1.1, 80"}
	for trial := 0; trial < 120; trial++ {
		n := 2 + rng.Intn(8)
		var b strings.Builder
		for i := 0; i < n; i++ {
			trap := traps[rng.Intn(len(traps))]
			fmt.Fprintf(&b, "http://h%d.example.test:%d#Node-%d-%s\n", i, 8000+i, i, trap)
		}
		res := parser.ParseSubscription(b.String())
		if len(res.Nodes) != n || res.BadLines != 0 {
			t.Fatalf("trial %d: got %d nodes bad=%d, want %d/0\n%s", trial, len(res.Nodes), res.BadLines, n, b.String())
		}
	}
}

// Property 2 (C03, C04): Flow-style Clash YAML, empty proxies: [] fallback to Proxy:,
// and strict rejection of non-integer float ports.
func TestPropertyClashFlowFallbackAndFloatPortRejection(t *testing.T) {
	rng := rand.New(rand.NewSource(702))
	for trial := 0; trial < 100; trial++ {
		port := 1 + rng.Intn(65534)
		// Flow-style root mapping (C03)
		flowDoc := fmt.Sprintf("{proxies: [{name: n%d, type: http, server: a%d.test, port: %d}]}", trial, trial, port)
		res := parser.ParseSubscription(flowDoc)
		if len(res.Nodes) != 1 || res.Nodes[0].Port != port {
			t.Fatalf("trial %d: flow clash failed: %+v", trial, res)
		}

		// Empty proxies: [] with non-empty legacy Proxy: (C03)
		dualDoc := fmt.Sprintf("proxies: []\nProxy:\n  - {name: legacy%d, type: http, server: b.test, port: %d}\n", trial, port)
		resDual := parser.ParseSubscription(dualDoc)
		if len(resDual.Nodes) != 1 || resDual.Nodes[0].Name != fmt.Sprintf("legacy%d", trial) {
			t.Fatalf("trial %d: empty proxies fallback failed: %+v", trial, resDual)
		}

		// Non-integer float port must be rejected (C04)
		frac := 1 + rng.Intn(9)
		floatDoc := fmt.Sprintf("proxies:\n  - {name: bad, type: http, server: c.test, port: %d.%d}\n", port, frac)
		resFloat := parser.ParseSubscription(floatDoc)
		if len(resFloat.Nodes) != 0 || resFloat.BadLines != 1 {
			t.Fatalf("trial %d: float port %d.%d was not rejected: %+v", trial, port, frac, resFloat)
		}
	}
}

// Property 3 (Bug #16): Shadowrocket Base64-encoded VLESS links decode losslessly.
func TestPropertyShadowrocketBase64VLESS(t *testing.T) {
	rng := rand.New(rand.NewSource(703))
	for trial := 0; trial < 100; trial++ {
		uuid := fmt.Sprintf("%08x-2222-3333-4444-%012x", rng.Uint32(), rng.Uint64()&0xffffffffffff)
		host := fmt.Sprintf("vl%d.example.com", trial)
		port := 1000 + rng.Intn(60000)
		sni := fmt.Sprintf("sni%d.example.com", trial)
		raw := fmt.Sprintf("auto:%s@%s:%d", uuid, host, port)
		enc := base64.StdEncoding.EncodeToString([]byte(raw))
		link := fmt.Sprintf("vless://%s?tls=1&sni=%s&obfs=websocket&path=/ws%d#SR-%d", enc, sni, trial, trial)

		p, ok := parser.ParseLink(link)
		if !ok || p.Type != model.ProxyVLESS || p.Server != host || p.Port != port ||
			p.VLESS == nil || p.VLESS.UUID != uuid || !p.TLS.Enabled || p.TLS.SNI != sni ||
			p.Transport.NormalizedNetwork() != "ws" {
			t.Fatalf("trial %d: Shadowrocket VLESS mismatch: ok=%v p=%+v", trial, ok, p)
		}
	}
}

// Property 4 (Bug #4, #5): Surge single-line multi-peer WireGuard and hex Keystore normalization.
func TestPropertySurgeMultiPeerAndHexKeystore(t *testing.T) {
	rng := rand.New(rand.NewSource(704))
	for trial := 0; trial < 80; trial++ {
		rawPriv := make([]byte, 32)
		for i := range rawPriv {
			rawPriv[i] = byte(rng.Intn(256))
		}
		hexPriv := hex.EncodeToString(rawPriv)
		wantPriv := base64.StdEncoding.EncodeToString(rawPriv)

		k := 1 + rng.Intn(5)
		peers := make([]string, k)
		wantPubs := make([]string, k)
		for j := 0; j < k; j++ {
			rawPub := make([]byte, 32)
			for b := range rawPub {
				rawPub[b] = byte(rng.Intn(256))
			}
			wantPubs[j] = base64.StdEncoding.EncodeToString(rawPub)
			peers[j] = fmt.Sprintf(`(public-key = %s, allowed-ips = "0.0.0.0/0, ::/0", endpoint = p%d.test:%d)`, wantPubs[j], j, 51820+j)
		}

		conf := fmt.Sprintf("[Proxy]\nwg = wireguard, section-name=sec1\n\n[WireGuard sec1]\nprivate-key-keystore-name = ks1\nself-ip = 10.0.0.2\npeer = %s\n\n[Keystore]\nks1 = type=wireguard-private-key, key=%s\n",
			strings.Join(peers, ", "), hexPriv)
		res := parser.ParseSubscription(conf)
		if len(res.Nodes) != 1 || res.Nodes[0].WireGuard == nil {
			t.Fatalf("trial %d: parse failed: %+v", trial, res)
		}
		wg := res.Nodes[0].WireGuard
		if wg.PrivateKey != wantPriv {
			t.Fatalf("trial %d: priv=%q want %q", trial, wg.PrivateKey, wantPriv)
		}
		if k == 1 {
			if res.Nodes[0].Server != "p0.test" || res.Nodes[0].Port != 51820 || wg.PublicKey != wantPubs[0] {
				t.Fatalf("trial %d single-peer mismatch: node=%+v wg=%+v", trial, res.Nodes[0], wg)
			}
		} else {
			if len(wg.Peers) != k {
				t.Fatalf("trial %d: got %d peers, want %d", trial, len(wg.Peers), k)
			}
			for j := 0; j < k; j++ {
				if wg.Peers[j].PublicKey != wantPubs[j] || wg.Peers[j].Port != 51820+j {
					t.Fatalf("trial %d peer %d mismatch: %+v", trial, j, wg.Peers[j])
				}
			}
		}
	}
}

// Property 5 (Bug #9): Clash ShadowTLS plugin-opts.skip-cert-verify always takes precedence over top-level.
func TestPropertyClashShadowTLSCertPrecedence(t *testing.T) {
	states := []string{"", "true", "false"}
	for _, top := range states {
		for _, sub := range states {
			var b strings.Builder
			b.WriteString("proxies:\n  - name: st\n    type: ss\n    server: st.test\n    port: 443\n    cipher: aes-256-gcm\n    password: pw\n    plugin: shadow-tls\n")
			if top != "" {
				b.WriteString("    skip-cert-verify: " + top + "\n")
			}
			b.WriteString("    plugin-opts:\n      host: h.test\n      password: stpw\n      version: 3\n")
			if sub != "" {
				b.WriteString("      skip-cert-verify: " + sub + "\n")
			}
			res := parser.ParseSubscription(b.String())
			if len(res.Nodes) != 1 {
				t.Fatalf("top=%q sub=%q: parse failed %+v", top, sub, res)
			}
			got := res.Nodes[0].TLS.SkipCertVerify
			wantStr := sub
			if wantStr == "" {
				wantStr = top
			}
			if wantStr == "" {
				if got != nil {
					t.Fatalf("top=%q sub=%q: got %v, want nil", top, sub, *got)
				}
			} else {
				want := wantStr == "true"
				if got == nil || *got != want {
					t.Fatalf("top=%q sub=%q: got %v, want %v", top, sub, got, want)
				}
			}
		}
	}
}

// Property 6 (C01): ParseSubscription is deterministic, panic-free, and unpacks at most 1 Base64 layer.
func TestPropertyParserDeterminismAndBoundedBase64(t *testing.T) {
	rng := rand.New(rand.NewSource(706))
	samples := []string{
		"http://a.test:80#ok",
		"proxies:\n  - {name: a, type: http, server: a.test, port: 80}\n",
		"[Proxy]\na = http, a.test, 80\n",
		`{"servers":[{"server":"a.test","server_port":8388,"password":"pw","method":"aes-256-gcm"}]}`,
		"not-a-valid-line\n###\n",
	}
	for trial := 0; trial < 100; trial++ {
		s := samples[rng.Intn(len(samples))]
		if rng.Intn(2) == 0 {
			s = base64.StdEncoding.EncodeToString([]byte(s))
		}
		r1 := parser.ParseSubscription(s)
		r2 := parser.ParseSubscription(s)
		if !reflect.DeepEqual(r1, r2) {
			t.Fatalf("trial %d: non-deterministic parse: %+v vs %+v", trial, r1, r2)
		}
	}
	// Double-encoded Base64 MUST NOT be recursively unpacked beyond 1 layer (C01)
	once := base64.StdEncoding.EncodeToString([]byte("http://a.test:80#ok"))
	twice := base64.StdEncoding.EncodeToString([]byte(once))
	if res := parser.ParseSubscription(twice); len(res.Nodes) != 0 {
		t.Fatalf("double-base64 was unpacked beyond depth 1: %+v", res)
	}
}
