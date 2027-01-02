package parser_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"subconverter/internal/emit"
	"subconverter/internal/model"
	"subconverter/internal/parser"
)

func TestQuanXOfficialSampleAndTLSVerification(t *testing.T) {
	raw := `[general]
server_check_url = http://www.google.com/generate_204

[SERVER_LOCAL]
; shadowssocks commented = ignored
;shadowsocks=commented.example.com:80, method=aes-128-gcm, password=pw, tag=commented
# hash comment
// slash comment
shadowsocks=example.com:80, method=2022-blake3-aes-128-gcm, password=BJDBGeLKx/JbEACCSN5rRg==, udp-relay=true, tag=ss2022
shadowsocks=example.com:443, method=chacha20, password=pwd, obfs=tls, obfs-host=apple.com, fast-open=false, udp-relay=false, tag=ss-obfs-tls
shadowsocks=example.com:443, method=chacha20, password=pwd, obfs=over-tls, obfs-host=your.certificate.sni.name, tls-verification=true, tag=ss-tls
shadowsocks=example.com:443, method=chacha20, password=pwd, obfs=over-tls, obfs-host=apple.com, reality-base64-pubkey=k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk, reality-hex-shortid=0123456789abcdef, tag=ss-reality
shadowsocks=example.com:80, method=chacha20, password=pwd, ssr-protocol=auth_chain_b, ssr-protocol-param=def, obfs=tls1.2_ticket_fastauth, obfs-host=apple.com, tag=ssr
shadowsocks=example.com:443, method=chacha20, password=pwd, obfs=over-tls, obfs-host=apple.com, tls-verification=true,tls-pubkey-sha256=eb5ec6684564fd0d04975903ed75342d1b9fdc2096ea54b4cf8caf4740f4ae25, tag=ss-pubkey-pin
shadowsocks=example.com:80, method=aes-128-gcm, password=pwd, obfs=ws, obfs-uri=/ws, tag=ss-ws
vmess=example.com:80, method=chacha20-poly1305, password=23ad6b10-8d1a-40f7-8ad0-e3e35cd32291, aead=false, obfs=ws, obfs-host=example.com, obfs-uri=/ws, tag="vmess, ws"
vless=example.com:443, method=none, password=23ad6b10-8d1a-40f7-8ad0-e3e35cd32291, obfs=over-tls, obfs-host=apple.com, reality-base64-pubkey=k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk, reality-hex-shortid=0123456789abcdef, vless-flow=xtls-rprx-vision, tag=vless-reality
http=example.com:80, username=name, password=pwd, fast-open=false, udp-relay=false, tag=http-01
http=example.com:443, username=name, password=pwd, over-tls=true, tls-host=example.com, tls-alpn=02:68:32:08:68:74:74:70:2f:31:2e:31, tag=http-alpn
socks5=example.com:443, username=name, password=pwd, over-tls=true, tls-host=example.com, tls-verification=false, tag=socks5-tls
trojan=192.168.1.1:443, password=pwd, obfs=wss, obfs-host=example.com, obfs-uri=/path, udp-relay=true, tag=trojan-wss
anytls=example.com:443, password=pwd, over-tls=true, tls-host=apple.com, udp-relay=true, tag=anytls-std
hysteria2=example.com:443, password=pwd, port-hopping=20000-50000, port-hopping-interval=30, tls-host=apple.com, tag=hy2-hop
mieru=example.com:443, username=name, password=pwd, tag=mieru

[policy]
static = mygroup, ss2022, http-01

[filter_local]
host, www.example.com, proxy
`
	res := parser.ParseSubscription(raw)
	// 16 行有效节点配置：13 个解析成功，3 个跳过（pubkey-pin / ss obfs=ws / mieru）
	if len(res.Nodes) != 13 || res.BadLines != 3 {
		t.Fatalf("QX official got nodes=%d bad=%d, want 13/3", len(res.Nodes), res.BadLines)
	}
	byName := map[string]model.Proxy{}
	for _, n := range res.Nodes {
		byName[n.Name] = n
	}
	// tls-verification 省略时默认不校验证书
	if p := byName["ss2022"]; p.Type != model.ProxySS || p.TLS.SkipCertVerify != nil {
		t.Errorf("plain ss should not enable TLS verify flag: %+v", p.TLS)
	}
	if p := byName["trojan-wss"]; p.TLS.SkipCertVerify == nil || !*p.TLS.SkipCertVerify {
		t.Errorf("omitted tls-verification on TLS node must map to SkipCertVerify=true, got %+v", p.TLS.SkipCertVerify)
	}
	if p := byName["hy2-hop"]; p.Hysteria2.HopInterval != "30" || p.Hysteria2.Ports != "20000-50000" || p.TLS.SkipCertVerify == nil || !*p.TLS.SkipCertVerify {
		t.Errorf("hy2 official mismatch: %+v tls=%+v", p.Hysteria2, p.TLS.SkipCertVerify)
	}
	if p := byName["ss-tls"]; p.TLS.SkipCertVerify == nil || *p.TLS.SkipCertVerify || p.TLS.SNI != "your.certificate.sni.name" {
		t.Errorf("tls-verification=true mismatch: %+v", p.TLS)
	}
	if p := byName["socks5-tls"]; p.TLS.SkipCertVerify == nil || !*p.TLS.SkipCertVerify {
		t.Errorf("tls-verification=false mismatch: %+v", p.TLS)
	}
	if p := byName["ss-reality"]; p.TLS.Reality == nil || p.TLS.Reality.ShortID != "0123456789abcdef" || !p.TLS.Enabled {
		t.Errorf("ss reality mismatch: %+v", p.TLS)
	}
	if p := byName["ssr"]; p.Type != model.ProxySSR || p.SSR.Protocol != "auth_chain_b" || p.SSR.ObfsParam != "apple.com" || p.SS != nil {
		t.Errorf("ssr detection mismatch: %+v", p.SSR)
	}
	if p := byName["vmess, ws"]; p.VMess == nil || p.VMess.Cipher != "chacha20-ietf-poly1305" || p.VMess.AlterID != 1 || p.Transport.Path != "/ws" {
		t.Errorf("quoted tag / vmess mismatch: %+v", p)
	}
	if p := byName["http-alpn"]; p.TLS.ALPN == nil || len(p.TLS.ALPN) != 2 || p.TLS.ALPN[0] != "h2" || p.TLS.ALPN[1] != "http/1.1" {
		t.Errorf("colon hex tls-alpn decode mismatch: %+v", p.TLS.ALPN)
	}
	if _, exists := byName["commented"]; exists {
		t.Errorf("commented node was parsed")
	}

	// tls-verification 域名写法与 tls-alpn 无冒号写法
	domain := "trojan=example.com:443, password=pwd, over-tls=true, tls-verification=verify.example.com, tls-alpn=02683208687474702f312e31, tag=t1"
	rd := parser.ParseSubscription(domain)
	if len(rd.Nodes) != 1 || rd.BadLines != 0 {
		t.Fatalf("bare QX domain tls-verification failed: %+v", rd)
	}
	tn := rd.Nodes[0]
	if tn.TLS.SkipCertVerify == nil || *tn.TLS.SkipCertVerify || tn.TLS.ServerCertVerifyName != "verify.example.com" || len(tn.TLS.ALPN) != 2 || tn.TLS.ALPN[0] != "h2" {
		t.Errorf("domain tls-verification mismatch: %+v", tn.TLS)
	}

	// Base64 完整配置与纯节点列表
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	rb := parser.ParseSubscription(b64)
	if len(rb.Nodes) != len(res.Nodes) || rb.BadLines != res.BadLines {
		t.Errorf("base64 QX mismatch: got %d/%d want %d/%d", len(rb.Nodes), rb.BadLines, len(res.Nodes), res.BadLines)
	}
}

func TestQuanXSkipAndBadLines(t *testing.T) {
	raw := `[server_local]
;disabled=1, tag=disabled
direct
reject
vmess=example.com:443, method=none, tag=no-password
vless=example.com:443, method=aes-128-gcm, password=uuid, tag=bad-vless-method
hysteria2=example.com:443, password=pw, salamander-password=a, gecko-password=b, tag=both-obfs
trojan=example.com:badport, password="SUPER_SECRET_QX_PW, over-tls=true, tag=badport
shadowsocks=example.com:443, method=aes-128-gcm, password=SUPER_SECRET_QX_PW2, udp-over-tcp=sp.v2, tag=uot-ver
http=example.com:0, tag=bad-port
http=example.com:8080, tag=good-http
`
	res := parser.ParseSubscription(raw)
	// 6 个跳过节点计入 BadLines，good-http 成功；direct/reject/注释行不计 BadLines
	if len(res.Nodes) != 1 || res.BadLines != 6 {
		t.Fatalf("QX skip accounting got nodes=%d bad=%d, want 1/6 (nodes=%+v)", len(res.Nodes), res.BadLines, res.Nodes)
	}
	if res.Nodes[0].Name != "good-http" || res.Nodes[0].Port != 8080 {
		t.Errorf("good-http mismatch: %+v", res.Nodes[0])
	}
	if strings.Contains(fmt.Sprintf("%+v", res), "SUPER_SECRET_QX_PW") {
		t.Errorf("QX failed result leaked password")
	}
}

func TestQuanXRawQuoteValues(t *testing.T) {
	raw := "[server_local]\n" +
		`hysteria2=h.example.com:443, password="leading", tag=q1` + "\n" +
		`trojan=h2.example.com:443, password="mid"quote, tag="comma, in tag", over-tls=true` + "\n"
	res := parser.ParseSubscription(raw)
	if len(res.Nodes) != 2 || res.BadLines != 0 {
		t.Fatalf("raw quote QX got %d nodes bad=%d", len(res.Nodes), res.BadLines)
	}
	// QX 原生值不包引号，非逗号字段的首尾 " 是值本身的一部分
	if res.Nodes[0].Hysteria2.Password != `"leading"` || res.Nodes[0].Name != "q1" {
		t.Errorf("q1 password mismatch: got %q", res.Nodes[0].Hysteria2.Password)
	}
	if res.Nodes[1].Trojan.Password != `"mid"quote` || res.Nodes[1].Name != "comma, in tag" {
		t.Errorf("q2 password/tag mismatch: pw=%q name=%q", res.Nodes[1].Trojan.Password, res.Nodes[1].Name)
	}
}

func TestQuanXRoundTripWithEmit(t *testing.T) {
	uuid := "23ad6b10-8d1a-40f7-8ad0-e3e35cd32291"
	realityPK := "k4Uxez0sjl8bKaZH2Vgi8-WDFshML51QkxKFLWFIONk"

	nodes := []model.Proxy{
		{
			Type: model.ProxySS, Name: "ss-plain", Server: "ss1.example.com", Port: 8388,
			SS: &model.SSConfig{Cipher: "2022-blake3-aes-128-gcm", Password: "BJDBGeLKx/JbEACCSN5rRg=="}, UDP: model.BoolPtr(true), TFO: model.BoolPtr(true),
		},
		{
			Type: model.ProxySS, Name: "ss-obfs-http", Server: "ss2.example.com", Port: 80,
			SS: &model.SSConfig{
				Cipher: "aes-256-gcm", Password: "pw2", UDPOverTCP: true,
				Plugin: "obfs", PluginOpts: map[string]string{"mode": "http", "host": "apple.com", "uri": "/resource/file"},
			},
		},
		{
			Type: model.ProxySS, Name: "ss-over-tls", Server: "ss3.example.com", Port: 443,
			SS: &model.SSConfig{Cipher: "chacha20-ietf-poly1305", Password: "pw3"},
			TLS: model.TLSConfig{
				Enabled: true, SNI: "tls.example.com", SkipCertVerify: model.BoolPtr(true),
				Fingerprint: "b0088370d6c8e02d6e38c443abf81be2aaf1e18f00435aaf0b39852c338f7aaa",
				ALPN:        []string{"h2", "http/1.1"},
			},
		},
		{
			Type: model.ProxySSR, Name: "ssr-node", Server: "ssr.example.com", Port: 8389,
			SSR: &model.SSRConfig{Cipher: "aes-128-cfb", Password: "ssrpw", Protocol: "auth_aes128_md5", ProtocolParam: "param1", Obfs: "plain"},
			UDP: model.BoolPtr(true),
		},
		{
			Type: model.ProxyVMess, Name: "vmess-tcp-aead", Server: "vm1.example.com", Port: 80,
			VMess: &model.VMessConfig{UUID: uuid, Cipher: "aes-128-gcm", AlterID: 0}, Transport: model.TransportConfig{Network: "tcp"},
		},
		{
			Type: model.ProxyVMess, Name: "vmess-non-aead", Server: "vm2.example.com", Port: 80,
			VMess: &model.VMessConfig{UUID: uuid, Cipher: "none", AlterID: 2}, Transport: model.TransportConfig{Network: "tcp"},
		},
		{
			Type: model.ProxyVMess, Name: "vmess-wss", Server: "vm3.example.com", Port: 443,
			VMess:     &model.VMessConfig{UUID: uuid, Cipher: "chacha20-ietf-poly1305"},
			Transport: model.TransportConfig{Network: "ws", Path: "/ws", Host: "ws.example.com"},
			TLS:       model.TLSConfig{Enabled: true, SNI: "ws.example.com", SkipCertVerify: model.BoolPtr(false), ALPN: []string{"http/1.1"}},
		},
		{
			Type: model.ProxyVMess, Name: "vmess-http", Server: "vm4.example.com", Port: 80,
			VMess:     &model.VMessConfig{UUID: uuid, Cipher: "aes-128-gcm"},
			Transport: model.TransportConfig{Network: "http", Path: "/http", Host: "http.example.com"},
		},
		{
			Type: model.ProxyVLESS, Name: "vless-reality", Server: "vl1.example.com", Port: 443,
			VLESS:     &model.VLESSConfig{UUID: uuid, Flow: "xtls-rprx-vision"},
			Transport: model.TransportConfig{Network: "tcp"},
			TLS:       model.TLSConfig{Enabled: true, SNI: "vl1.example.com", SkipCertVerify: model.BoolPtr(false), Reality: &model.RealityConfig{PublicKey: realityPK, ShortID: "0123456789abcdef"}},
		},
		{
			Type: model.ProxyVLESS, Name: "vless-ws", Server: "vl2.example.com", Port: 80,
			VLESS:     &model.VLESSConfig{UUID: uuid},
			Transport: model.TransportConfig{Network: "ws", Path: "/vless", Host: "vl2.example.com"},
		},
		{
			Type: model.ProxyTrojan, Name: "trojan-tls", Server: "tj1.example.com", Port: 443,
			Trojan: &model.TrojanConfig{Password: "tjpw"},
			TLS:    model.TLSConfig{Enabled: true, SNI: "tj.example.com", SkipCertVerify: model.BoolPtr(true)},
		},
		{
			Type: model.ProxyTrojan, Name: "trojan-wss", Server: "tj2.example.com", Port: 443,
			Trojan:    &model.TrojanConfig{Password: "tjpw2"},
			Transport: model.TransportConfig{Network: "ws", Path: "/path", Host: "apple.com"},
			TLS:       model.TLSConfig{Enabled: true, SNI: "apple.com", SkipCertVerify: model.BoolPtr(false)},
		},
		{
			Type: model.ProxyHTTP, Name: "http-auth", Server: "h1.example.com", Port: 80,
			HTTP: &model.HTTPConfig{Username: "name", Password: "pwd"},
		},
		{
			Type: model.ProxyHTTP, Name: "http-tls", Server: "h2.example.com", Port: 443,
			HTTP: &model.HTTPConfig{Username: "name", Password: "pwd"},
			TLS:  model.TLSConfig{Enabled: true, SNI: "h2.example.com", SkipCertVerify: model.BoolPtr(false), ALPN: []string{"h2", "http/1.1"}},
		},
		{
			Type: model.ProxySOCKS5, Name: "socks5-udp", Server: "s1.example.com", Port: 80,
			SOCKS5: &model.SOCKS5Config{Username: "u", Password: "p"}, UDP: model.BoolPtr(true), TFO: model.BoolPtr(true),
		},
		{
			Type: model.ProxySOCKS5, Name: "socks5-tls", Server: "s2.example.com", Port: 443,
			SOCKS5: &model.SOCKS5Config{Username: "u", Password: "p"},
			TLS:    model.TLSConfig{Enabled: true, SNI: "s2.example.com", SkipCertVerify: model.BoolPtr(true)},
		},
		{
			Type: model.ProxyHysteria2, Name: "hy2-salamander", Server: "hy1.example.com", Port: 443,
			Hysteria2: &model.Hysteria2Config{Password: "pw", Obfs: "salamander", ObfsPassword: "obfskey", Down: "100", Ports: "20000-50000", HopInterval: "30"},
			TLS:       model.TLSConfig{Enabled: true, SNI: "hy.example.com", SkipCertVerify: model.BoolPtr(false)},
		},
		{
			Type: model.ProxyHysteria2, Name: "hy2-gecko", Server: "hy2.example.com", Port: 443,
			Hysteria2: &model.Hysteria2Config{Password: "pw", Obfs: "gecko", ObfsPassword: "geckokey"},
			TLS:       model.TLSConfig{Enabled: true, SkipCertVerify: model.BoolPtr(true)},
		},
		{
			Type: model.ProxyAnyTLS, Name: "anytls-tls", Server: "at1.example.com", Port: 443,
			AnyTLS: &model.AnyTLSConfig{Password: "pw"},
			TLS:    model.TLSConfig{Enabled: true, SNI: "apple.com", SkipCertVerify: model.BoolPtr(false)},
		},
		{
			Type: model.ProxyAnyTLS, Name: "anytls-reality", Server: "at2.example.com", Port: 443,
			AnyTLS: &model.AnyTLSConfig{Password: "pw2"},
			TLS:    model.TLSConfig{Enabled: true, SNI: "apple.com", SkipCertVerify: model.BoolPtr(false), Reality: &model.RealityConfig{PublicKey: realityPK, ShortID: "0123456789abcdef"}},
		},
	}

	// AlterID=2 在 emit 中表现为 aead=false，解析后为 1；改用 1 使模型往返值一致
	nodes[5].VMess.AlterID = 1

	t.Run("bare list roundtrip", func(t *testing.T) {
		out, rep := emit.ExportQuanXList(nodes)
		if rep.ExportedNodes != len(nodes) || rep.SkippedNodes != 0 {
			t.Fatalf("ExportQuanXList report=%+v want %d exported", rep, len(nodes))
		}
		back := parser.ParseSubscription(out)
		if len(back.Nodes) != len(nodes) || back.BadLines != 0 {
			t.Fatalf("QX list roundtrip nodes=%d bad=%d want %d/0\nout:\n%s\nnodes=%+v", len(back.Nodes), back.BadLines, len(nodes), out, back.Nodes)
		}
		out2, _ := emit.ExportQuanXList(back.Nodes)
		if out2 != out {
			t.Errorf("QX re-emit mismatch:\nfirst:\n%s\nsecond:\n%s", out, out2)
		}
	})

	t.Run("full config roundtrip and field checks", func(t *testing.T) {
		out, rep := emit.ExportQuanX(nodes, "")
		if rep.ExportedNodes != len(nodes) || rep.SkippedNodes != 0 {
			t.Fatalf("ExportQuanX report=%+v", rep)
		}
		back := parser.ParseSubscription(out)
		if len(back.Nodes) != len(nodes) || back.BadLines != 0 {
			t.Fatalf("QX full roundtrip nodes=%d bad=%d want %d/0\nout:\n%s", len(back.Nodes), back.BadLines, len(nodes), out)
		}
		out2, _ := emit.ExportQuanX(back.Nodes, "")
		if out2 != out {
			t.Errorf("QX full re-emit mismatch:\nfirst:\n%s\nsecond:\n%s", out, out2)
		}

		byName := map[string]model.Proxy{}
		for _, n := range back.Nodes {
			byName[n.Name] = n
		}
		if p := byName["ss-plain"]; p.Type != model.ProxySS || p.SS.Cipher != "2022-blake3-aes-128-gcm" || !boolVal(p.UDP) || !boolVal(p.TFO) || p.TLS.SkipCertVerify != nil {
			t.Errorf("ss plain mismatch: %+v", p)
		}
		if p := byName["ss-obfs-http"]; p.SS.Plugin != "obfs" || p.SS.PluginOpts["host"] != "apple.com" || p.SS.PluginOpts["uri"] != "/resource/file" || !p.SS.UDPOverTCP {
			t.Errorf("ss obfs mismatch: %+v", p.SS)
		}
		if p := byName["ss-over-tls"]; !p.TLS.Enabled || !boolVal(p.TLS.SkipCertVerify) || len(p.TLS.ALPN) != 2 || p.TLS.ALPN[1] != "http/1.1" || p.TLS.SNI != "tls.example.com" {
			t.Errorf("ss over-tls mismatch: %+v tls=%+v", p.SS, p.TLS)
		}
		if p := byName["ssr-node"]; p.Type != model.ProxySSR || p.SSR.Protocol != "auth_aes128_md5" || p.SSR.Obfs != "plain" {
			t.Errorf("ssr mismatch: %+v", p.SSR)
		}
		if p := byName["vmess-non-aead"]; p.VMess.AlterID != 1 || p.VMess.Cipher != "none" {
			t.Errorf("vmess aead=false mismatch: %+v", p.VMess)
		}
		if p := byName["vmess-wss"]; p.Transport.NormalizedNetwork() != "ws" || p.Transport.Host != "ws.example.com" || p.Transport.Path != "/ws" || p.VMess.Cipher != "chacha20-ietf-poly1305" || boolVal(p.TLS.SkipCertVerify) {
			t.Errorf("vmess wss mismatch: %+v transport=%+v", p.VMess, p.Transport)
		}
		if p := byName["vless-reality"]; p.TLS.Reality == nil || p.TLS.Reality.PublicKey != realityPK || p.TLS.Reality.ShortID != "0123456789abcdef" || p.VLESS.Flow != "xtls-rprx-vision" {
			t.Errorf("vless reality mismatch: %+v", p)
		}
		if p := byName["trojan-tls"]; p.Type != model.ProxyTrojan || !p.TLS.Enabled || p.TLS.SNI != "tj.example.com" || !boolVal(p.TLS.SkipCertVerify) {
			t.Errorf("trojan tls mismatch: %+v", p)
		}
		if p := byName["trojan-wss"]; p.Transport.NormalizedNetwork() != "ws" || p.Transport.Path != "/path" || p.TLS.SNI != "apple.com" {
			t.Errorf("trojan wss mismatch: %+v transport=%+v", p, p.Transport)
		}
		if p := byName["hy2-salamander"]; p.Hysteria2.Obfs != "salamander" || p.Hysteria2.Ports != "20000-50000" || p.Hysteria2.HopInterval != "30" || p.Hysteria2.Down != "100" {
			t.Errorf("hy2 mismatch: %+v", p.Hysteria2)
		}
		if p := byName["anytls-reality"]; p.Type != model.ProxyAnyTLS || p.TLS.Reality == nil || p.TLS.Reality.ShortID != "0123456789abcdef" {
			t.Errorf("anytls reality mismatch: %+v", p)
		}
	})
}
