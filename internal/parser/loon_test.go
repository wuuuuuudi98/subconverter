package parser_test

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"subconverter/internal/emit"
	"subconverter/internal/model"
	"subconverter/internal/parser"
)

func boolVal(p *bool) bool { return p != nil && *p }

func TestLoonOfficialConfigExamples(t *testing.T) {
	raw := `# Loon 示例配置片段（含虚构参数）
[General]
proxy-test-url = http://bing.com/generate_204

[Proxy]
DIRECT = direct
REJECT = REJECT
SS = Shadowsocks,example.com,8388,aes-128-gcm,"password",fast-open=false,udp=true,block-quic=true
SS-Obfs = Shadowsocks,example.com,443,aes-128-gcm,"password",obfs-name=tls,obfs-host=www.microsoft.com,fast-open=true,udp=true
SS-ShadowTLS = Shadowsocks,example.com,443,2022-blake3-aes-128-gcm,"MDEyMzQ1Njc4OWFiY2RlZg==",shadow-tls-password=shadow-password,shadow-tls-sni=www.apple.com,shadow-tls-version=3,udp-port=8389,fast-open=false,udp=true,udp-over-tcp=true
SSR = ShadowsocksR,example.com,8389,aes-256-cfb,"password",protocol=auth_aes128_sha1,protocol-param=1000:password,obfs=tls1.2_ticket_auth,obfs-param=www.microsoft.com
HTTP = HTTP,example.com,8080,username,"pass,word",always-use-connect=true,ip-mode=dual
HTTPS = HTTPS,example.com,443,"user,name","password",sni=example.com,skip-cert-verify=false
SOCKS5 = SOCKS5,example.com,1080,username,"password",udp=true
VMess = VMess,example.com,443,aes-128-gcm,"52396e06-041a-4cc2-be5c-8525eb457809",transport=ws,alterId=0,path=/ws,host=cdn.example.com,over-tls=true,sni=example.com
VMess-gRPC = VMess,example.com,443,aes-128-gcm,"52396e06-041a-4cc2-be5c-8525eb457809",transport=grpc,alterId=0,grpc-service-name=vmess,grpc-mode=gun,over-tls=false
VLESS = VLESS,example.com,443,"52396e06-041a-4cc2-be5c-8525eb457809",transport=ws,path=/ws,host=cdn.example.com,over-tls=true
VLESS-Reality = VLESS,example.com,443,"52396e06-041a-4cc2-be5c-8525eb457809",transport=tcp,flow=xtls-rprx-vision,public-key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",short-id=0123456789abcdef,over-tls=true,sni=www.apple.com
Trojan = Trojan,example.com,443,"password",transport=ws,path=/ws,host=cdn.example.com,sni=example.com,skip-cert-verify=false
Trojan-XHTTP = Trojan,example.com,443,"password",transport=xhttp,alpn=h2,xhttp-mode=stream-one,path=/xhttp,host=example.com,sni=example.com
Snell-psk = Snell,example.com,6162,psk="example-psk",version=5,obfs=http,obfs-host=cdn.example.com,udp=true
WireGuard = WireGuard,interface-ip=192.0.2.2,interface-ipv6=2001:db8::2,private-key="qF22B3ezOhWGJA4SHwQSsgMa9d6mPGHyFdZMaDTae2E=",mtu=1280,dns=192.0.2.1,dnsv6=2001:db8::1,keepalive=45,peers=[{public-key="JFuTIJEcFnt8R04UnAE5o2WfIPJUsumSxsD2ayXzoWY=",preshared-key="yVNv5K05AwVnWaR4OB8BlMX3jJlkS74aKlYC3PD95IE=",allowed-ips="0.0.0.0/0,::/0",endpoint=example.com:51820}],udp=true
Hysteria2 = Hysteria2,example.com,443,"password",sni=example.com,salamander-password=obfs-password,server-ports="443,8443-8450",hop-interval=30,alpn="h3",udp=true,download-bandwidth=100
AnyTLS = AnyTLS,example.com,443,"password",sni=www.apple.com,public-key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",short-id=164168844958a16d,idle-session-timeout=30,udp=true
Mieru = Mieru,example.com,8443,"username","password",udp=true
Tailscale = Tailscale,hostname=loon-phone,udp=true
Custom = Custom,192.0.2.10,6152,script-path=custom-protocol.js
SplitDL = VLESS,up.example.com,443,"52396e06-041a-4cc2-be5c-8525eb457809",transport=xhttp,xhttp-download-server=down.example.com,xhttp-download-port=443

[Proxy Group]
PROXY = select,SS,HTTPS,DIRECT,url=http://www.gstatic.com/generate_204,interval=600

[Proxy Chain]
Chain = SS,HTTPS,udp=true

[Rule]
DOMAIN-SUFFIX,example.com,PROXY
FINAL,PROXY
`
	res := parser.ParseSubscription(raw)
	// 17 个受支持节点 + 4 个模型无法表达或关键参数超出的节点（Mieru/Tailscale/Custom/SplitDL）
	if len(res.Nodes) != 17 || res.BadLines != 4 {
		t.Fatalf("Loon official example nodes=%d bad=%d, want 17/4 (names=%v)", len(res.Nodes), res.BadLines, nodeNames(res.Nodes))
	}
	byName := map[string]model.Proxy{}
	for _, p := range res.Nodes {
		byName[p.Name] = p
	}
	if p := byName["HTTP"]; p.HTTP.Username != "username" || p.HTTP.Password != "pass,word" || p.IPVersion != "dual" {
		t.Errorf("HTTP official mismatch: %+v ip=%q", p.HTTP, p.IPVersion)
	}
	if p := byName["HTTPS"]; p.Type != model.ProxyHTTP || !p.TLS.Enabled || p.HTTP.Username != "user,name" || boolVal(p.TLS.SkipCertVerify) {
		t.Errorf("HTTPS official mismatch: %+v tls=%+v", p.HTTP, p.TLS)
	}
	if p := byName["Snell-psk"]; p.Snell == nil || p.Snell.PSK != "example-psk" || p.Snell.Version != 5 || p.Snell.ObfsHost != "cdn.example.com" {
		t.Errorf("Snell official mismatch: %+v", p.Snell)
	}
	if p := byName["WireGuard"]; p.WireGuard == nil || p.WireGuard.SelfIPv6 != "2001:db8::2" || len(p.WireGuard.DNS) != 2 || p.WireGuard.KeepAlive != 45 || p.Port != 51820 || len(p.WireGuard.AllowedIPs) != 2 {
		t.Errorf("WireGuard official mismatch: %+v", p.WireGuard)
	}
	if p := byName["VMess"]; p.VMess.AlterID != 0 || p.VMess.UUID != "52396e06-041a-4cc2-be5c-8525eb457809" || !p.TLS.Enabled || p.Transport.Path != "/ws" {
		t.Errorf("VMess official mismatch: %+v %+v", p.VMess, p.Transport)
	}
	if p := byName["VLESS-Reality"]; p.TLS.Reality == nil || p.VLESS.Flow != "xtls-rprx-vision" {
		t.Errorf("VLESS Reality official mismatch: %+v", p)
	}

	// Base64 包裹的完整 Loon 配置
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	resB64 := parser.ParseSubscription(b64)
	if len(resB64.Nodes) != 17 || resB64.BadLines != 4 {
		t.Errorf("base64 Loon config nodes=%d bad=%d, want 17/4", len(resB64.Nodes), resB64.BadLines)
	}
}

func TestLoonSurgeDisambiguation(t *testing.T) {
	t.Run("surge full config unchanged", func(t *testing.T) {
		surgeConf := `[General]
loglevel = notify

[Proxy]
ss1 = ss, s.example.com, 8388, encrypt-method=aes-256-gcm, password=pw1, udp-relay=true, tfo=true
vm1 = vmess, vm.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, encrypt-method=chacha20-ietf-poly1305, tls=true, ws=true, ws-path=/ws, ws-headers="Host: c.example.com"
vl1 = vless, vl.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, tls=true, reality-public-key=rpk, reality-short-id=abcd, flow=xtls-rprx-vision
tj1 = trojan, tj.example.com, 443, password=tjpw, skip-cert-verify=true
hy1 = hysteria2, hy.example.com, 443, password=hypw, port-hopping=443;8000-9000
sn1 = snell, sn.example.com, 443, psk=psk1, version=4
http1 = http, h.example.com, 8080, huser, hpass
tuic1 = tuic, t5.example.com, 8443, token=tok4
wg1 = wireguard, section-name=wgsec
D = direct
R = reject

[Proxy Group]
Proxy = select, ss1, vm1, DIRECT

[WireGuard wgsec]
private-key = wgprivkey1
self-ip = 10.0.0.2
peer = (public-key = wgpub1, allowed-ips = "0.0.0.0/0, ::/0", endpoint = 1.2.3.4:51820)

[Rule]
DOMAIN-SUFFIX,example.com,Proxy
FINAL,Proxy
`
		res := parser.ParseSubscription(surgeConf)
		if len(res.Nodes) != 9 || res.BadLines != 0 {
			t.Fatalf("Surge config nodes=%d bad=%d, want 9/0", len(res.Nodes), res.BadLines)
		}
		byName := map[string]model.Proxy{}
		for _, n := range res.Nodes {
			byName[n.Name] = n
		}
		if byName["ss1"].Type != model.ProxySS || !boolVal(byName["ss1"].UDP) || !boolVal(byName["ss1"].TFO) {
			t.Errorf("Surge ss changed: %+v", byName["ss1"])
		}
		if byName["vm1"].Transport.Host != "c.example.com" || !byName["vm1"].TLS.Enabled {
			t.Errorf("Surge vmess changed: %+v", byName["vm1"])
		}
		if byName["vl1"].TLS.Reality == nil || byName["vl1"].TLS.Reality.PublicKey != "rpk" {
			t.Errorf("Surge vless changed: %+v", byName["vl1"])
		}
		if byName["wg1"].Type != model.ProxyWireGuard || byName["wg1"].Port != 51820 || byName["wg1"].WireGuard.PrivateKey != "wgprivkey1" {
			t.Errorf("Surge wg changed: %+v", byName["wg1"])
		}
		if byName["tuic1"].Type != model.ProxyTUIC {
			t.Errorf("Surge tuic changed: %+v", byName["tuic1"])
		}
	})

	t.Run("ambiguous lines fall back by syntax", func(t *testing.T) {
		// 纯 Surge 特征参数的 http 行与 Loon 特征参数的 http 行
		surgeBare := `s1 = http, a.example.com, 8080, u1, p1, tfo=true
s2 = socks5, b.example.com, 1080, username=u2, password=p2, udp-relay=true`
		rs := parser.ParseSubscription(surgeBare)
		if len(rs.Nodes) != 2 || rs.BadLines != 0 || !boolVal(rs.Nodes[0].TFO) || !boolVal(rs.Nodes[1].UDP) {
			t.Fatalf("Surge bare http/socks5 got %+v", rs)
		}

		loonBare := `Shadow = Shadowsocks, l.example.com, 8388, aes-128-gcm, "pw,1", udp=true, fast-open=true
VL = VLESS, l2.example.com, 443, "123e4567-e89b-12d3-a456-426614174000", transport=ws, path=/p, host=h.example.com
H = https, l3.example.com, 443, "u", "p", ip-mode=prefer-v6`
		rl := parser.ParseSubscription(loonBare)
		if len(rl.Nodes) != 3 || rl.BadLines != 0 {
			t.Fatalf("Loon bare list got %d nodes bad=%d", len(rl.Nodes), rl.BadLines)
		}
		if rl.Nodes[0].Type != model.ProxySS || rl.Nodes[0].SS.Password != "pw,1" || !boolVal(rl.Nodes[0].UDP) {
			t.Errorf("Loon bare SS mismatch: %+v", rl.Nodes[0])
		}
		if rl.Nodes[1].Type != model.ProxyVLESS || rl.Nodes[1].VLESS.UUID != "123e4567-e89b-12d3-a456-426614174000" || rl.Nodes[1].Transport.Host != "h.example.com" {
			t.Errorf("Loon bare VLESS mismatch: %+v", rl.Nodes[1])
		}
		if rl.Nodes[2].IPVersion != "ipv6-prefer" || rl.Nodes[2].HTTP.Username != "u" {
			t.Errorf("Loon bare HTTPS mismatch: %+v", rl.Nodes[2])
		}

		// 仅有纯歧义 http 行且无 Loon 特征时，回退 Surge 结果与 Loon 一致
		plainHTTP := "h1 = http, a.example.com, 8080, u, p\nh2 = https, b.example.com, 443, u2, \"p,2\""
		rh := parser.ParseSubscription(plainHTTP)
		if len(rh.Nodes) != 2 || rh.BadLines != 0 || rh.Nodes[1].HTTP.Password != "p,2" || !rh.Nodes[1].TLS.Enabled {
			t.Fatalf("plain http bare got %+v", rh)
		}

		// 混合列表：Surge 写法行与 Loon 写法行各自按语法解析
		mixed := `s = ss, s.example.com, 8388, encrypt-method=aes-128-gcm, password=pw
l = Shadowsocks, l.example.com, 8388, aes-128-gcm, "pw"
tuic-node = tuic, t.example.com, 8443, token=tok`
		rm := parser.ParseSubscription("[Proxy]\n" + mixed)
		if len(rm.Nodes) != 3 || rm.BadLines != 0 {
			t.Fatalf("mixed [Proxy] got %d nodes bad=%d", len(rm.Nodes), rm.BadLines)
		}
	})

	t.Run("existing surge direct reject and bad lines behavior", func(t *testing.T) {
		bare := "node-a = ss, a.example.com, 8388, encrypt-method=aes-256-gcm, password=pwa\nnode-c = invalid-proto, c.example.com, 80"
		res := parser.ParseSubscription(bare)
		if len(res.Nodes) != 1 || res.BadLines != 1 {
			t.Errorf("Surge bare regression: %+v", res)
		}
		emptySurge := "[Proxy]\n"
		resE := parser.ParseSubscription(emptySurge)
		if len(resE.Nodes) != 0 || resE.BadLines != 0 {
			t.Errorf("empty Surge [Proxy] regression: %+v", resE)
		}
	})
}

func TestLoonSkipsAndMalformedLines(t *testing.T) {
	lines := []string{
		`badport = Shadowsocks,example.com,99999,aes-128-gcm,"pw"`,
		`nopass = Shadowsocks,example.com,443,aes-256-gcm,""`,
		`badobfs = Shadowsocks,example.com,443,aes-128-gcm,"pw",obfs-name=ws`,
		`encmode = VLESS,example.com,443,"uuid",encryption-mode=native,encryption-public-keys=abc`,
		`unclosed = Shadowsocks,example.com,443,aes-128-gcm,"SUPER_SECRET_PW`,
		`extra = Shadowsocks,example.com,443,aes-128-gcm,"SUPER_SECRET_PW"]]`,
		`noeq line with SUPER_SECRET_PW`,
		`mieru1 = Mieru,example.com,8443,"u","SUPER_SECRET_PW"`,
		`badpeer = WireGuard,interface-ip=10.0.0.2,private-key="pk",peers=[{public-key="pub",endpoint=bad-host}]`,
		`nopk = WireGuard,interface-ip=10.0.0.2,peers=[{public-key="pub",endpoint=h.example.com:51820}]`,
	}
	res := parser.ParseSubscription("[Proxy]\n" + strings.Join(lines, "\n"))
	if len(res.Nodes) != 0 || res.BadLines != len(lines) {
		t.Fatalf("malformed Loon got nodes=%d bad=%d, want 0/%d (%+v)", len(res.Nodes), res.BadLines, len(lines), res.Nodes)
	}
	if strings.Contains(fmt.Sprintf("%+v", res), "SUPER_SECRET_PW") {
		t.Errorf("failed parse result leaked password")
	}

	// 大小写混合与协议关键字大小写
	upper := "[PROXY]\nA = sHaDoWsOcKs, Example.COM, 8388, AES-128-GCM, \"Pw\"\nB = vMeSs, m.example.com, 443, AUTO, \"u-id\", TRANSPORT=WS\n"
	ru := parser.ParseSubscription(upper)
	if len(ru.Nodes) != 2 || ru.BadLines != 0 || ru.Nodes[0].SS.Cipher != "aes-128-gcm" || ru.Nodes[1].Transport.NormalizedNetwork() != "ws" {
		t.Errorf("case-insensitive Loon parse mismatch: %+v bad=%d", ru.Nodes, ru.BadLines)
	}
	// 协议名大小写不敏感但 keys 大小写也不敏感（kvs key 已 lower）
	upper2 := "[Proxy]\nB = VMess,m.example.com,443,AUTO,\"u-id\",transport=WS,alterId=0\n"
	ru2 := parser.ParseSubscription(upper2)
	if len(ru2.Nodes) != 1 || ru2.Nodes[0].VMess.AlterID != 0 || ru2.Nodes[0].VMess.Cipher != "auto" {
		t.Errorf("mixed-case Loon VMess mismatch: %+v", ru2)
	}
}

func TestLoonMaliciousInputsLinearAndSafe(t *testing.T) {
	hexSecret := hex.EncodeToString([]byte("secret"))
	inputs := []string{
		"[Proxy]\n" + strings.Repeat("a = Shadowsocks,h,443,aes-128-gcm,", 20000) + "\"" + hexSecret,
		"[Proxy]\nw = WireGuard,private-key=\"k\",peers=[" + strings.Repeat("[{a=\"b\",", 50000),
		"[Proxy]\n" + strings.Repeat("x = ss,h,1,encrypt-method=aes-128-gcm,password=SUPER_SECRET_PW", 2) + strings.Repeat(",\"\\", 50000),
		"[Proxy]\n" + strings.Repeat("`~~~ = {{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{", 10000),
		"[server_local]\n" + strings.Repeat("shadowsocks=host:port, method=, password=\"unclosed", 10000),
	}
	for i, in := range inputs {
		r1 := parser.ParseSubscription(in)
		r2 := parser.ParseSubscription(in)
		if fmt.Sprintf("%d/%d", len(r1.Nodes), r1.BadLines) != fmt.Sprintf("%d/%d", len(r2.Nodes), r2.BadLines) {
			t.Errorf("input %d non-deterministic", i)
		}
	}
	// 超长但合法的行不应因字段过多截断成错误节点（超出单节点字段上限记为 BadLines）
	tooManyFields := "n = Shadowsocks,h.example.com,443,aes-128-gcm,\"pw\"" + strings.Repeat(",k=v", 500)
	res := parser.ParseSubscription("[Proxy]\n" + tooManyFields)
	if len(res.Nodes) != 0 || res.BadLines != 1 {
		t.Errorf("too many fields got %d/%d, want 0/1", len(res.Nodes), res.BadLines)
	}
}

func nodeNames(nodes []model.Proxy) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n.Name)
	}
	return out
}

func TestLoonShortLinesAndSurfboardSafety(t *testing.T) {
	raw := "[Proxy]\nshort1 = Shadowsocks\nshort2 = VMess,example.com\nshort3 = Trojan,example.com\ndirect\nD = DIRECT\ngood = Shadowsocks,g.example.com,443,aes-128-gcm,\"pw\"\n"
	res := parser.ParseSubscription(raw)
	if len(res.Nodes) != 1 || res.BadLines != 3 || res.Nodes[0].Name != "good" {
		t.Fatalf("short Loon lines got nodes=%d bad=%d, want 1/3", len(res.Nodes), res.BadLines)
	}

	// Surfboard / Surge 写法（encrypt-method、username=、psk=、section-name=）不被 Loon 抢走
	sb := `[Proxy]
sb-ss = ss, sb.example.com, 8388, encrypt-method=aes-128-gcm, password=pw, udp-relay=true
sb-vm = vmess, sbvm.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, encrypt-method=chacha20-ietf-poly1305, vmess-aead=true
sb-sn = snell, sbsn.example.com, 443, psk=pskv, version=3, obfs=tls, obfs-host=obfs.example.com
`
	rs := parser.ParseSubscription(sb)
	if len(rs.Nodes) != 3 || rs.BadLines != 0 {
		t.Fatalf("Surfboard config got nodes=%d bad=%d", len(rs.Nodes), rs.BadLines)
	}
	if rs.Nodes[0].SS.Cipher != "aes-128-gcm" || !boolVal(rs.Nodes[0].UDP) || rs.Nodes[2].Snell.Version != 3 || rs.Nodes[2].Snell.ObfsMode != "tls" {
		t.Errorf("Surfboard fields changed: %+v", rs.Nodes)
	}
}

func testWGKey(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestLoonRoundTripWithEmit(t *testing.T) {
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	realityPK := "LgJ9bNTyUqBLFkDA12-QgEL7c1yQ1ztk-V1Q-3OLXSk"

	ssObfs := model.Proxy{
		Type: model.ProxySS, Name: "SS, \"引号\"", Server: "ss.example.com", Port: 8388,
		UDP: model.BoolPtr(true), TFO: model.BoolPtr(true), IPVersion: "ipv4",
		SS: &model.SSConfig{
			Cipher: "aes-256-gcm", Password: `p,a"ss\word`, UDPOverTCP: false,
			Plugin: "obfs", PluginOpts: map[string]string{"mode": "http", "host": "obfs.example.com", "uri": "/obfs"},
		},
	}
	ssST := model.Proxy{
		Type: model.ProxySS, Name: "ss-shadowtls", Server: "st.example.com", Port: 443,
		SS: &model.SSConfig{Cipher: "2022-blake3-aes-128-gcm", Password: "cGFzc3dvcmQ=", UDPOverTCP: true, UDPPort: 8443},
		TLS: model.TLSConfig{
			SkipCertVerify: model.BoolPtr(false),
			ShadowTLS:      &model.ShadowTLSConfig{Version: 3, Password: "shadow,pw", SNI: "shadow.example.com"},
		},
	}
	ssr := model.Proxy{
		Type: model.ProxySSR, Name: "ssr-node", Server: "ssr.example.com", Port: 8389,
		SSR: &model.SSRConfig{
			Cipher: "aes-256-cfb", Password: "ssrpw", Protocol: "auth_aes128_sha1",
			ProtocolParam: "1000:pw", Obfs: "tls1.2_ticket_auth", ObfsParam: "obfs.example.com",
		},
	}
	vmessWS := model.Proxy{
		Type: model.ProxyVMess, Name: "vmess-ws", Server: "vm.example.com", Port: 443,
		UDP: model.BoolPtr(true), IPVersion: "ipv6-prefer",
		VMess:     &model.VMessConfig{UUID: uuid, Cipher: "aes-128-gcm"},
		Transport: model.TransportConfig{Network: "ws", Path: `/ws?tags=a,b`, Host: "cdn.example.com"},
		TLS:       model.TLSConfig{Enabled: true, SNI: "sni.example.com", SkipCertVerify: model.BoolPtr(false), ALPN: []string{"h2", "http/1.1"}},
	}
	vmessGRPCReality := model.Proxy{
		Type: model.ProxyVMess, Name: "vmess-grpc-reality", Server: "vm2.example.com", Port: 443,
		VMess:     &model.VMessConfig{UUID: uuid, Cipher: "auto"},
		Transport: model.TransportConfig{Network: "grpc", ServiceName: "svc", GRPCMode: "multi", GRPCAuthority: "grpc.example.com"},
		TLS:       model.TLSConfig{Enabled: true, SNI: "r.example.com", Reality: &model.RealityConfig{PublicKey: realityPK, ShortID: "abcd1234"}},
	}
	vlessReality := model.Proxy{
		Type: model.ProxyVLESS, Name: "vless-vision-reality", Server: "vl.example.com", Port: 443,
		VLESS:     &model.VLESSConfig{UUID: uuid, Flow: "xtls-rprx-vision"},
		Transport: model.TransportConfig{Network: "tcp"},
		TLS:       model.TLSConfig{Enabled: true, SNI: "www.apple.com", Reality: &model.RealityConfig{PublicKey: realityPK, ShortID: "164168844958a16d"}},
	}
	vlessXHTTP := model.Proxy{
		Type: model.ProxyVLESS, Name: "vless-xhttp", Server: "vx.example.com", Port: 443,
		VLESS:     &model.VLESSConfig{UUID: uuid},
		Transport: model.TransportConfig{Network: "xhttp", Path: "/xhttp", Host: "vx.example.com", XHTTPMode: "stream-one"},
		TLS:       model.TLSConfig{Enabled: true, SNI: "vx.example.com"},
	}
	trojanWS := model.Proxy{
		Type: model.ProxyTrojan, Name: "trojan-ws", Server: "tj.example.com", Port: 443,
		UDP:       model.BoolPtr(true),
		Trojan:    &model.TrojanConfig{Password: "tj,pw"},
		Transport: model.TransportConfig{Network: "ws", Path: "/tj", Host: "tj-cdn.example.com"},
		TLS:       model.TLSConfig{Enabled: true, SNI: "tj.example.com", SkipCertVerify: model.BoolPtr(true)},
	}
	trojanTCP := model.Proxy{
		Type: model.ProxyTrojan, Name: "trojan-tcp", Server: "tj2.example.com", Port: 443,
		Trojan: &model.TrojanConfig{Password: "tjpw2"},
	}
	httpPlain := model.Proxy{
		Type: model.ProxyHTTP, Name: "http-plain", Server: "h.example.com", Port: 8080,
		HTTP: &model.HTTPConfig{Username: "user,name", Password: `pa"ss`},
	}
	httpTLS := model.Proxy{
		Type: model.ProxyHTTP, Name: "https-node", Server: "https.example.com", Port: 443,
		TLS:  model.TLSConfig{Enabled: true, SNI: "https.example.com", SkipCertVerify: model.BoolPtr(false), Fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
		HTTP: &model.HTTPConfig{Username: "u", Password: "p"},
	}
	socksTLS := model.Proxy{
		Type: model.ProxySOCKS5, Name: "socks5-tls", Server: "s5.example.com", Port: 1080,
		UDP: model.BoolPtr(true), TLS: model.TLSConfig{Enabled: true, SNI: "s5.example.com"},
		SOCKS5: &model.SOCKS5Config{Username: "s5u", Password: "s5p"},
	}
	hy2 := model.Proxy{
		Type: model.ProxyHysteria2, Name: "hy2-salamander", Server: "hy2.example.com", Port: 443,
		UDP:       model.BoolPtr(true),
		Hysteria2: &model.Hysteria2Config{Password: "hy2pw", Ports: "443,8443", HopInterval: "30", Down: "100", Obfs: "salamander", ObfsPassword: "obspw"},
		TLS:       model.TLSConfig{Enabled: true, SNI: "hy2.example.com", SkipCertVerify: model.BoolPtr(true)},
	}
	hy2Gecko := model.Proxy{
		Type: model.ProxyHysteria2, Name: "hy2-gecko", Server: "hy2g.example.com", Port: 443,
		Hysteria2: &model.Hysteria2Config{Password: "hy2pw", Obfs: "gecko", ObfsPassword: "gecko-pw"},
		TLS:       model.TLSConfig{Enabled: true},
	}
	anytls := model.Proxy{
		Type: model.ProxyAnyTLS, Name: "anytls-node", Server: "at.example.com", Port: 8443,
		AnyTLS: &model.AnyTLSConfig{Password: "atpw", IdleSessionTimeout: 30},
		TLS:    model.TLSConfig{Enabled: true, SNI: "at.example.com", SkipCertVerify: model.BoolPtr(false)},
	}
	snell := model.Proxy{
		Type: model.ProxySnell, Name: "snell4", Server: "sn.example.com", Port: 6160,
		UDP: model.BoolPtr(true), Snell: &model.SnellConfig{PSK: "psk,1", Version: 4, ObfsMode: "http", ObfsHost: "sn-obfs.example.com"},
	}
	wgSingle := model.Proxy{
		Type: model.ProxyWireGuard, Name: "wg-one", Server: "wg.example.com", Port: 51820, UDP: model.BoolPtr(true),
		WireGuard: &model.WireGuardConfig{
			PrivateKey: testWGKey(1), SelfIP: "192.168.2.2", SelfIPv6: "2001:db8::2", MTU: 1280, KeepAlive: 45,
			DNS:       []string{"192.168.2.1", "2001:db8::1"},
			PublicKey: testWGKey(100), PreSharedKey: testWGKey(200),
			AllowedIPs: []string{"0.0.0.0/0", "::/0"}, Reserved: []int{1, 2, 3},
		},
	}
	wgMulti := model.Proxy{
		Type: model.ProxyWireGuard, Name: "wg-multi", Server: "wg1.example.com", Port: 51820,
		WireGuard: &model.WireGuardConfig{
			PrivateKey: testWGKey(3), SelfIP: "10.0.0.2", MTU: 1280, KeepAlive: 25, DNS: []string{"1.1.1.1"},
			Peers: []model.WireGuardPeer{
				{Server: "wg1.example.com", Port: 51820, PublicKey: testWGKey(101), AllowedIPs: []string{"0.0.0.0/0"}},
				{Server: "wg2.example.com", Port: 51821, PublicKey: testWGKey(102), AllowedIPs: []string{"10.0.0.0/8"}, Reserved: []int{7, 8}},
			},
		},
	}

	nodes := []model.Proxy{
		ssObfs, ssST, ssr, vmessWS, vmessGRPCReality, vlessReality, vlessXHTTP,
		trojanWS, trojanTCP, httpPlain, httpTLS, socksTLS, hy2, hy2Gecko, anytls, snell, wgSingle, wgMulti,
	}

	t.Run("bare list roundtrip", func(t *testing.T) {
		out, rep := emit.ExportLoonList(nodes)
		if rep.ExportedNodes != len(nodes) || rep.SkippedNodes != 0 {
			t.Fatalf("ExportLoonList report = %+v, want all %d exported", rep, len(nodes))
		}
		back := parser.ParseSubscription(out)
		if len(back.Nodes) != len(nodes) || back.BadLines != 0 {
			t.Fatalf("Loon list roundtrip nodes=%d bad=%d, want %d/0\nout:\n%s\nparsed=%+v", len(back.Nodes), back.BadLines, len(nodes), out, back)
		}
		out2, _ := emit.ExportLoonList(back.Nodes)
		if out2 != out {
			t.Errorf("Loon re-emit mismatch:\nfirst:\n%s\nsecond:\n%s", out, out2)
		}
	})

	t.Run("full config roundtrip", func(t *testing.T) {
		out, rep := emit.ExportLoon(nodes, "")
		if rep.ExportedNodes != len(nodes) || rep.SkippedNodes != 0 {
			t.Fatalf("ExportLoon report = %+v", rep)
		}
		back := parser.ParseSubscription(out)
		if len(back.Nodes) != len(nodes) || back.BadLines != 0 {
			t.Fatalf("Loon full config roundtrip nodes=%d bad=%d, want %d/0\nout:\n%s", len(back.Nodes), back.BadLines, len(nodes), out)
		}
		out2, _ := emit.ExportLoon(back.Nodes, "")
		if out2 != out {
			t.Errorf("Loon full re-emit mismatch:\nfirst:\n%s\nsecond:\n%s", out, out2)
		}
		byName := map[string]model.Proxy{}
		for _, n := range back.Nodes {
			byName[n.Name] = n
		}
		if p := byName[`SS, "引号"`]; p.Type != model.ProxySS || p.SS.Password != `p,a"ss\word` || p.SS.PluginOpts["uri"] != "/obfs" || !boolVal(p.UDP) || !boolVal(p.TFO) || p.IPVersion != "ipv4" {
			t.Errorf("ss obfs fields mismatch: %+v ss=%+v", p, p.SS)
		}
		if p := byName["ss-shadowtls"]; p.SS.UDPPort != 8443 || !p.SS.UDPOverTCP || p.TLS.ShadowTLS == nil || p.TLS.ShadowTLS.Password != "shadow,pw" || p.TLS.ShadowTLS.SNI != "shadow.example.com" {
			t.Errorf("ss shadowtls mismatch: %+v", p)
		}
		if p := byName["ssr-node"]; p.Type != model.ProxySSR || p.SSR.ObfsParam != "obfs.example.com" || p.SSR.Protocol != "auth_aes128_sha1" {
			t.Errorf("ssr mismatch: %+v", p.SSR)
		}
		if p := byName["vmess-ws"]; p.Transport.NormalizedNetwork() != "ws" || p.Transport.Path != `/ws?tags=a,b` || p.Transport.Host != "cdn.example.com" || !p.TLS.Enabled || len(p.TLS.ALPN) != 2 {
			t.Errorf("vmess ws mismatch: %+v transport=%+v tls=%+v", p.VMess, p.Transport, p.TLS)
		}
		if p := byName["vmess-grpc-reality"]; p.Transport.ServiceName != "svc" || p.Transport.GRPCMode != "multi" || p.TLS.Reality == nil || p.TLS.Reality.PublicKey != realityPK {
			t.Errorf("vmess grpc reality mismatch: %+v", p)
		}
		if p := byName["vless-vision-reality"]; p.VLESS.Flow != "xtls-rprx-vision" || p.TLS.Reality == nil || p.TLS.Reality.ShortID != "164168844958a16d" || !p.TLS.Enabled {
			t.Errorf("vless reality mismatch: %+v", p)
		}
		if p := byName["trojan-tcp"]; p.Type != model.ProxyTrojan || !p.TLS.Enabled || p.Trojan.Password != "tjpw2" {
			t.Errorf("trojan tcp default tls mismatch: %+v", p)
		}
		if p := byName["http-plain"]; p.HTTP.Username != "user,name" || p.HTTP.Password != `pa"ss` || p.TLS.Enabled {
			t.Errorf("http plain mismatch: %+v", p.HTTP)
		}
		if p := byName["socks5-tls"]; !p.TLS.Enabled || !boolVal(p.UDP) || p.SOCKS5.Username != "s5u" {
			t.Errorf("socks5 tls mismatch: %+v", p)
		}
		if p := byName["hy2-salamander"]; p.Hysteria2.Obfs != "salamander" || p.Hysteria2.Ports != "443,8443" || p.Hysteria2.HopInterval != "30" || p.Hysteria2.Down != "100" {
			t.Errorf("hy2 mismatch: %+v", p.Hysteria2)
		}
		if p := byName["snell4"]; p.Snell.Version != 4 || p.Snell.ObfsMode != "http" || p.Snell.ObfsHost != "sn-obfs.example.com" {
			t.Errorf("snell mismatch: %+v", p.Snell)
		}
		if p := byName["wg-one"]; p.WireGuard == nil || p.WireGuard.PublicKey != testWGKey(100) || len(p.WireGuard.Reserved) != 3 || len(p.WireGuard.DNS) != 2 || p.Port != 51820 {
			t.Errorf("wg single mismatch: %+v", p.WireGuard)
		}
		if p := byName["wg-multi"]; p.WireGuard == nil || len(p.WireGuard.Peers) != 2 || p.WireGuard.Peers[1].Port != 51821 || len(p.WireGuard.Peers[1].Reserved) != 2 {
			t.Errorf("wg multi mismatch: %+v", p.WireGuard)
		}
	})
}

func TestSurgeRoundTripRegressionWithEmit(t *testing.T) {
	t.Run("surge emit roundtrip unchanged", func(t *testing.T) {
		nodes := []model.Proxy{
			{Type: model.ProxySS, Name: "s-ss", Server: "ss.example.com", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"}, UDP: model.BoolPtr(true)},
			{Type: model.ProxyVMess, Name: "s-vm", Server: "vm.example.com", Port: 443, VMess: &model.VMessConfig{UUID: "123e4567-e89b-12d3-a456-426614174000", Cipher: "auto"}, Transport: model.TransportConfig{Network: "tcp"}, TLS: model.TLSConfig{Enabled: true}},
			{Type: model.ProxyTrojan, Name: "s-tj", Server: "tj.example.com", Port: 443, Trojan: &model.TrojanConfig{Password: "pw"}},
		}
		for _, full := range []bool{false, true} {
			var out string
			if full {
				out, _ = emit.ExportSurge(nodes, model.SurgeVer6, "")
			} else {
				out, _ = emit.ExportSurgeList(nodes, model.SurgeVer6)
			}
			res := parser.ParseSubscription(out)
			if len(res.Nodes) != 3 || res.BadLines != 0 {
				t.Fatalf("Surge emit full=%v reparse got %d nodes bad=%d, want 3/0\n%s", full, len(res.Nodes), res.BadLines, out)
			}
		}
	})
}

func TestLoonQuanXRandomReemitFixedPoint(t *testing.T) {
	rng := rand.New(rand.NewSource(20270102))
	uuids := []string{"123e4567-e89b-12d3-a456-426614174000", "ae521383-9375-2e0d-c347-48cf3d98eb6e"}
	pwChars := []rune(`abcXYZ019,="\` + "`" + `:;#@/-_ 测试`)
	randStr := func(n int) string {
		r := make([]rune, n)
		for i := range r {
			r[i] = pwChars[rng.Intn(len(pwChars))]
		}
		return strings.TrimSpace(string(r))
	}
	ciphers := []string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "aes-128-cfb", "2022-blake3-aes-128-gcm"}
	vmCiphers := []string{"auto", "none", "aes-128-gcm", "chacha20-ietf-poly1305"}
	names := []string{"plain", "with,comma", `with"quote`, "#leading", ";semi", "中文名称", "space name"}

	for trial := 0; trial < 300; trial++ {
		n := 5 + rng.Intn(15)
		nodes := make([]model.Proxy, 0, n)
		for i := 0; i < n; i++ {
			name := names[rng.Intn(len(names))] + "-" + fmt.Sprint(trial) + "-" + fmt.Sprint(i)
			host := fmt.Sprintf("n%d.example.com", i)
			port := 1 + rng.Intn(65535)
			udp := model.BoolPtr(rng.Intn(2) == 0)
			tfo := model.BoolPtr(rng.Intn(2) == 0)
			base := model.Proxy{Name: name, Server: host, Port: port, UDP: udp, TFO: tfo}
			tlsOn := rng.Intn(2) == 0
			sni := ""
			if rng.Intn(2) == 0 {
				sni = "sni.example.com"
			}
			tlsCfg := model.TLSConfig{Enabled: tlsOn, SNI: sni, SkipCertVerify: model.BoolPtr(rng.Intn(2) == 0)}
			if rng.Intn(3) == 0 {
				tlsCfg.ALPN = []string{"h2", "http/1.1"}
			}
			switch rng.Intn(10) {
			case 0:
				base.Type = model.ProxySS
				base.SS = &model.SSConfig{Cipher: ciphers[rng.Intn(len(ciphers))], Password: randStr(1 + rng.Intn(12)), UDPOverTCP: rng.Intn(4) == 0, UDPPort: 0}
				if base.SS.Cipher == "2022-blake3-aes-128-gcm" {
					base.SS.UDPOverTCP = false
				}
				if rng.Intn(3) == 0 {
					base.SS.Plugin = "obfs"
					base.SS.PluginOpts = map[string]string{"mode": "http", "host": "ob.example.com"}
				}
				base.TLS = model.TLSConfig{}
			case 1:
				base.Type = model.ProxyVMess
				aid := 0
				if rng.Intn(3) == 0 {
					aid = 0 // QX AlterID 映射统一用 0 或 1
				}
				base.VMess = &model.VMessConfig{UUID: uuids[rng.Intn(2)], Cipher: vmCiphers[rng.Intn(len(vmCiphers))], AlterID: aid}
				base.Transport = model.TransportConfig{Network: "tcp"}
				base.TLS = tlsCfg
			case 2:
				base.Type = model.ProxyVLESS
				base.VLESS = &model.VLESSConfig{UUID: uuids[rng.Intn(2)]}
				base.Transport = model.TransportConfig{Network: "tcp"}
				base.TLS = tlsCfg
			case 3:
				base.Type = model.ProxyTrojan
				base.Trojan = &model.TrojanConfig{Password: randStr(1 + rng.Intn(10))}
				base.Transport = model.TransportConfig{Network: "tcp"}
				base.TLS = model.TLSConfig{Enabled: true, SNI: sni, SkipCertVerify: tlsCfg.SkipCertVerify}
			case 4:
				base.Type = model.ProxyHTTP
				base.HTTP = &model.HTTPConfig{Username: "u", Password: randStr(3)}
				base.TLS = model.TLSConfig{}
				if tlsOn {
					base.Type = model.ProxyHTTP
					base.TLS = tlsCfg
				}
			case 5:
				base.Type = model.ProxySOCKS5
				base.SOCKS5 = &model.SOCKS5Config{Username: "u", Password: "p"}
				base.TLS = model.TLSConfig{}
				if tlsOn {
					base.TLS = tlsCfg
				}
			case 6:
				base.Type = model.ProxyHysteria2
				base.Hysteria2 = &model.Hysteria2Config{Password: randStr(4 + rng.Intn(8)), Down: "50"}
				if rng.Intn(2) == 0 {
					base.Hysteria2.Obfs, base.Hysteria2.ObfsPassword = "salamander", "obspw"
				}
				base.TLS = tlsCfg
			case 7:
				base.Type = model.ProxyAnyTLS
				base.AnyTLS = &model.AnyTLSConfig{Password: randStr(5)}
				base.TLS = model.TLSConfig{Enabled: true, SNI: sni, SkipCertVerify: tlsCfg.SkipCertVerify}
			case 8:
				base.Type = model.ProxySnell
				base.Snell = &model.SnellConfig{PSK: randStr(6), Version: 4}
			default:
				base.Type = model.ProxySSR
				base.SSR = &model.SSRConfig{Cipher: "aes-256-cfb", Password: randStr(6), Protocol: "origin", Obfs: "plain"}
			}
			nodes = append(nodes, base)
		}

		lOut, lRep := emit.ExportLoonList(nodes)
		lBack := parser.ParseSubscription(lOut)
		if len(lBack.Nodes) != lRep.ExportedNodes || lBack.BadLines != 0 {
			t.Fatalf("trial %d Loon parse got nodes=%d bad=%d exported=%d\n%s", trial, len(lBack.Nodes), lBack.BadLines, lRep.ExportedNodes, lOut)
		}
		lOut2, lRep2 := emit.ExportLoonList(lBack.Nodes)
		if lRep2.ExportedNodes != lRep.ExportedNodes || lOut2 != lOut {
			t.Fatalf("trial %d Loon fixed-point violated:\nfirst:\n%s\nsecond:\n%s", trial, lOut, lOut2)
		}

		qOut, qRep := emit.ExportQuanXList(nodes)
		qBack := parser.ParseSubscription(qOut)
		if len(qBack.Nodes) != qRep.ExportedNodes || qBack.BadLines != 0 {
			t.Fatalf("trial %d QX parse got nodes=%d bad=%d exported=%d\n%s", trial, len(qBack.Nodes), qBack.BadLines, qRep.ExportedNodes, qOut)
		}
		qOut2, qRep2 := emit.ExportQuanXList(qBack.Nodes)
		if qRep2.ExportedNodes != qRep.ExportedNodes || qOut2 != qOut {
			t.Fatalf("trial %d QX fixed-point violated:\nfirst:\n%s\nsecond:\n%s", trial, qOut, qOut2)
		}
	}
}
