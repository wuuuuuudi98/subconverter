package parser

import (
	"encoding/base64"
	"strings"
	"testing"

	"subconverter/internal/model"
)

const testUUID = "123e4567-e89b-12d3-a456-426614174000"

func b64std(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func b64rawurl(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func TestParseSubscription(t *testing.T) {
	trojanLink := "trojan://secretpw@example.com:443?sni=example.com#node-trojan"
	ssLink := "ss://" + b64std("aes-256-gcm:sspass") + "@127.0.0.1:8388#node-ss"
	vlessLink := "vless://" + testUUID + "@v.example.com:443?security=tls#node-vless"

	multiPlain := strings.Join([]string{
		"# subscription comment",
		"// another comment",
		"",
		trojanLink,
		"garbage-line-without-scheme",
		"ss://%%%invalid%%%",
		"ftp://unsupported.example.com:21",
		"   " + ssLink + "   ",
	}, "\r\n")

	stdB64Body := strings.Join([]string{
		"# inner comment",
		trojanLink,
		"bad-line-1",
		vlessLink,
	}, "\r\n")

	rawBodyWithURLChars := strings.Join([]string{
		"vless://" + testUUID + "@sub.example.com:443?path=%2Fa%3Fb%3D1&remarks=+?_#node?>",
	}, "\n")

	cases := []struct {
		name         string
		raw          string
		wantNodes    int
		wantBadLines int
	}{
		{
			name:      "single share link",
			raw:       trojanLink,
			wantNodes: 1,
		},
		{
			name:      "single share link with surrounding whitespace",
			raw:       "  \r\n" + ssLink + "\n",
			wantNodes: 1,
		},
		{
			name:         "single invalid share link counts as bad line",
			raw:          "trojan://:443",
			wantBadLines: 1,
		},
		{
			name:      "standard base64 with BOM CRLF comments and bad lines",
			raw:       "\uFEFF" + b64std(multiPlain),
			wantNodes: 2, wantBadLines: 3,
		},
		{
			name:      "standard base64 unpadded",
			raw:       strings.TrimRight(b64std(multiPlain), "="),
			wantNodes: 2, wantBadLines: 3,
		},
		{
			name:      "url-safe unpadded base64",
			raw:       base64.RawURLEncoding.EncodeToString([]byte(rawBodyWithURLChars)),
			wantNodes: 1, wantBadLines: 0,
		},
		{
			name:      "plain text with BOM CRLF comments and bad lines",
			raw:       "\uFEFF" + multiPlain + "\r\n# trailing\r\n// done\r\n",
			wantNodes: 2, wantBadLines: 3,
		},
		{
			name:      "base64 containing bad lines does not interrupt valid nodes",
			raw:       b64rawurl(stdB64Body),
			wantNodes: 2, wantBadLines: 1,
		},
		{
			name:      "empty input with BOM",
			raw:       "\uFEFF \r\n\t ",
			wantNodes: 0, wantBadLines: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseSubscription(tc.raw)
			if len(got.Nodes) != tc.wantNodes {
				t.Errorf("ParseSubscription() nodes = %d, want %d (nodes=%+v, bad=%d)", len(got.Nodes), tc.wantNodes, got.Nodes, got.BadLines)
			}
			if got.BadLines != tc.wantBadLines {
				t.Errorf("ParseSubscription() BadLines = %d, want %d", got.BadLines, tc.wantBadLines)
			}
		})
	}
}

func TestParseLinkSS(t *testing.T) {
	cases := []struct {
		name       string
		link       string
		wantServer string
		wantPort   int
		wantName   string
		check      func(t *testing.T, p model.Proxy)
	}{
		{
			name:       "SIP002 base64 userinfo",
			link:       "ss://" + b64std("aes-256-gcm:my-secret") + "@ss.example.com:8388#SS1",
			wantServer: "ss.example.com", wantPort: 8388, wantName: "SS1",
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Cipher != "aes-256-gcm" || p.SS.Password != "my-secret" {
					t.Errorf("unexpected cipher/password: %q/%q", p.SS.Cipher, p.SS.Password)
				}
			},
		},
		{
			name:       "plaintext userinfo",
			link:       "ss://aes-128-gcm:plainpass@ss.example.com:1080",
			wantServer: "ss.example.com", wantPort: 1080,
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Cipher != "aes-128-gcm" || p.SS.Password != "plainpass" {
					t.Errorf("unexpected cipher/password: %q/%q", p.SS.Cipher, p.SS.Password)
				}
			},
		},
		{
			name:       "legacy full base64",
			link:       "ss://" + b64std("chacha20-ietf-poly1305:legacypw@legacy.example.com:443") + "#legacy",
			wantServer: "legacy.example.com", wantPort: 443, wantName: "legacy",
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Cipher != "chacha20-ietf-poly1305" || p.SS.Password != "legacypw" {
					t.Errorf("unexpected cipher/password: %q/%q", p.SS.Cipher, p.SS.Password)
				}
			},
		},
		{
			name:       "plugin obfs-local",
			link:       "ss://YWVzLTI1Ni1nY206cHc@ss.example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dwww.example.com#obfs",
			wantServer: "ss.example.com", wantPort: 8388, wantName: "obfs",
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Plugin != "obfs" {
					t.Errorf("Plugin = %q, want obfs", p.SS.Plugin)
				}
				if p.SS.PluginOpts["mode"] != "http" || p.SS.PluginOpts["host"] != "www.example.com" {
					t.Errorf("PluginOpts = %+v", p.SS.PluginOpts)
				}
			},
		},
		{
			name:       "SIP002 trailing slash with obfs tls",
			link:       "ss://YWVzLTI1Ni1nY206cHc@ss.example.com:8388/?plugin=obfs-local%3Bobfs%3Dtls%3Bobfs-host%3Dcdn.example.com#sip002-slash",
			wantServer: "ss.example.com", wantPort: 8388, wantName: "sip002-slash",
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Plugin != "obfs" || p.SS.PluginOpts["mode"] != "tls" || p.SS.PluginOpts["host"] != "cdn.example.com" {
					t.Errorf("unexpected normalized plugin: %q %+v", p.SS.Plugin, p.SS.PluginOpts)
				}
			},
		},
		{
			name:       "plugin shadow-tls",
			link:       "ss://YWVzLTI1Ni1nY206cHc@ss.example.com:8388?plugin=shadow-tls%3Bversion%3D3%3Bpassword%3Dtlspw%3Bsni%3Dcloudflare.com",
			wantServer: "ss.example.com", wantPort: 8388,
			check: func(t *testing.T, p model.Proxy) {
				if !p.TLS.Enabled || p.TLS.ShadowTLS == nil {
					t.Fatalf("ShadowTLS not configured: %+v", p.TLS)
				}
				st := p.TLS.ShadowTLS
				if st.Version != 3 || st.Password != "tlspw" || st.SNI != "cloudflare.com" {
					t.Errorf("ShadowTLS = %+v", st)
				}
			},
		},
		{
			name:       "plugin v2ray-plugin",
			link:       "ss://YWVzLTI1Ni1nY206cHc@ss.example.com:8388?plugin=v2ray-plugin%3Btls%3Bhost%3Dcdn.example.com",
			wantServer: "ss.example.com", wantPort: 8388,
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Plugin != "v2ray-plugin" {
					t.Errorf("Plugin = %q, want v2ray-plugin", p.SS.Plugin)
				}
				if p.SS.PluginOpts["host"] != "cdn.example.com" {
					t.Errorf("PluginOpts = %+v", p.SS.PluginOpts)
				}
			},
		},
		{
			name:       "IPv6 address",
			link:       "ss://YWVzLTEyOC1nY206cHc=@[::1]:8388#ipv6",
			wantServer: "::1", wantPort: 8388, wantName: "ipv6",
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Cipher != "aes-128-gcm" || p.SS.Password != "pw" {
					t.Errorf("unexpected cipher/password: %q/%q", p.SS.Cipher, p.SS.Password)
				}
			},
		},
		{
			name:       "escaped special password decoded exactly once",
			link:       "ss://aes-256-gcm:" + "p%2520ss%2Fw%2Brd" + "@ss.example.com:8388#esc",
			wantServer: "ss.example.com", wantPort: 8388, wantName: "esc",
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Password != "p%20ss/w+rd" {
					t.Errorf("Password = %q, want %q (must not double-unescape)", p.SS.Password, "p%20ss/w+rd")
				}
			},
		},
		{
			name:       "percent encoded space slash plus in password",
			link:       "ss://aes-256-gcm:pa%20ss%2Fwo+rd%2B@ss.example.com:8388",
			wantServer: "ss.example.com", wantPort: 8388,
			check: func(t *testing.T, p model.Proxy) {
				if p.SS.Password != "pa ss/wo+rd+" {
					t.Errorf("Password = %q, want %q", p.SS.Password, "pa ss/wo+rd+")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ParseLink(tc.link)
			if !ok {
				t.Fatalf("ParseLink(%q) returned false", tc.link)
			}
			if p.Type != model.ProxySS || p.Server != tc.wantServer || p.Port != tc.wantPort || p.Name != tc.wantName {
				t.Errorf("got type=%q server=%q port=%d name=%q; want ss/%s/%d/%q",
					p.Type, p.Server, p.Port, p.Name, tc.wantServer, tc.wantPort, tc.wantName)
			}
			if p.SS == nil {
				t.Fatal("SS config is nil")
			}
			tc.check(t, p)
		})
	}
}

func TestParseLinkSSR(t *testing.T) {
	remarks := "SSR 备注/节点"
	obfsParam := "obfs.example.com"
	protoParam := "proto-param-1"
	pass := "ssr-pass-123"
	inner := "ssr.example.com:8389:auth_sha1_v4:aes-256-cfb:tls1.2_ticket_auth:" + b64rawurl(pass) +
		"/?remarks=" + b64rawurl(remarks) +
		"&obfsparam=" + b64rawurl(obfsParam) +
		"&protoparam=" + b64rawurl(protoParam)
	link := "ssr://" + b64rawurl(inner)

	p, ok := ParseLink(link)
	if !ok {
		t.Fatalf("ParseLink(ssr) failed for %q", link)
	}
	if p.Type != model.ProxySSR || p.Server != "ssr.example.com" || p.Port != 8389 || p.Name != remarks {
		t.Errorf("unexpected SSR summary: %+v", p)
	}
	if p.SSR == nil {
		t.Fatal("SSR config nil")
	}
	if p.SSR.Cipher != "aes-256-cfb" || p.SSR.Password != pass || p.SSR.Protocol != "auth_sha1_v4" ||
		p.SSR.Obfs != "tls1.2_ticket_auth" || p.SSR.ObfsParam != obfsParam || p.SSR.ProtocolParam != protoParam {
		t.Errorf("unexpected SSR config: %+v", p.SSR)
	}
}

func TestParseLinkVMess(t *testing.T) {
	cases := []struct {
		name        string
		link        string
		wantPort    int
		wantAlterID int
		wantNetwork string
		check       func(t *testing.T, p model.Proxy)
	}{
		{
			name:     "v2rayN base64 JSON with string port and aid",
			link:     "vmess://" + b64std(`{"v":"2","ps":"vmess-str","add":"vm.example.com","port":"8443","id":"`+testUUID+`","aid":"0","scy":"aes-128-gcm","net":"ws","path":"/ws","host":"cdn.example.com","tls":"tls","sni":"sni.example.com"}`),
			wantPort: 8443, wantAlterID: 0, wantNetwork: "ws",
			check: func(t *testing.T, p model.Proxy) {
				if p.Name != "vmess-str" || p.VMess.UUID != testUUID || p.VMess.Cipher != "aes-128-gcm" {
					t.Errorf("unexpected vmess fields: %+v %+v", p, p.VMess)
				}
				if !p.TLS.Enabled || p.TLS.SNI != "sni.example.com" || p.Transport.Path != "/ws" || p.Transport.Host != "cdn.example.com" {
					t.Errorf("unexpected transport/tls: %+v %+v", p.Transport, p.TLS)
				}
			},
		},
		{
			name:     "v2rayN JSON with numeric port and non-zero aid",
			link:     "vmess://" + b64std(`{"ps":"vmess-num","add":"vm2.example.com","port":443,"id":"`+testUUID+`","aid":64,"net":"httpupgrade","path":"/hu","tls":""}`),
			wantPort: 443, wantAlterID: 64, wantNetwork: "httpupgrade",
			check: func(t *testing.T, p model.Proxy) {
				if p.Name != "vmess-num" || p.TLS.Enabled || p.VMess.Cipher != "auto" || p.Transport.Path != "/hu" {
					t.Errorf("unexpected vmess fields: %+v", p)
				}
			},
		},
		{
			name:     "URI variant",
			link:     "vmess://" + testUUID + "@uri.example.com:2053?type=ws&path=%2Furiws&host=uri.example.com&security=tls&sni=tls.example.com&aid=3&scy=chacha20-poly1305#uri-name",
			wantPort: 2053, wantAlterID: 3, wantNetwork: "ws",
			check: func(t *testing.T, p model.Proxy) {
				if p.Name != "uri-name" || p.VMess.Cipher != "chacha20-poly1305" || !p.TLS.Enabled || p.TLS.SNI != "tls.example.com" {
					t.Errorf("unexpected URI vmess fields: %+v %+v", p, p.TLS)
				}
				if p.Transport.Path != "/uriws" || p.Transport.Host != "uri.example.com" {
					t.Errorf("unexpected transport: %+v", p.Transport)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ParseLink(tc.link)
			if !ok {
				t.Fatalf("ParseLink(%q) returned false", tc.link)
			}
			if p.Type != model.ProxyVMess || p.Port != tc.wantPort || p.VMess == nil || p.VMess.AlterID != tc.wantAlterID || p.Transport.Network != tc.wantNetwork {
				t.Errorf("unexpected parsed vmess: %+v", p)
			}
			tc.check(t, p)
		})
	}
}

func TestParseLinkVLESS(t *testing.T) {
	cases := []struct {
		name        string
		link        string
		wantNetwork string
		check       func(t *testing.T, p model.Proxy)
	}{
		{
			name:        "REALITY with pbk sid fp flow",
			link:        "vless://" + testUUID + "@vless.example.com:443?security=reality&pbk=PUBKEY123&sid=abcd1234&fp=chrome&flow=xtls-rprx-vision&type=tcp&encryption=none#vless-reality",
			wantNetwork: "tcp",
			check: func(t *testing.T, p model.Proxy) {
				if !p.TLS.Enabled || p.TLS.Reality == nil || p.TLS.Reality.PublicKey != "PUBKEY123" || p.TLS.Reality.ShortID != "abcd1234" {
					t.Errorf("unexpected reality config: %+v", p.TLS)
				}
				if p.TLS.ClientFingerprint != "chrome" || p.VLESS.Flow != "xtls-rprx-vision" || p.Name != "vless-reality" {
					t.Errorf("unexpected vless fields: %+v %+v", p.VLESS, p.TLS)
				}
			},
		},
		{
			name:        "ws with TLS",
			link:        "vless://" + testUUID + "@vless.example.com:443?security=tls&type=ws&path=%2Fchat&host=ws.example.com&sni=ws.example.com",
			wantNetwork: "ws",
			check: func(t *testing.T, p model.Proxy) {
				if p.Transport.Path != "/chat" || p.Transport.Host != "ws.example.com" || !p.TLS.Enabled {
					t.Errorf("unexpected ws transport: %+v", p)
				}
			},
		},
		{
			name:        "httpupgrade",
			link:        "vless://" + testUUID + "@vless.example.com:80?type=httpupgrade&path=%2Fhu&host=hu.example.com",
			wantNetwork: "httpupgrade",
			check: func(t *testing.T, p model.Proxy) {
				if p.Transport.Path != "/hu" || p.Transport.Host != "hu.example.com" {
					t.Errorf("unexpected httpupgrade transport: %+v", p.Transport)
				}
			},
		},
		{
			name:        "grpc",
			link:        "vless://" + testUUID + "@vless.example.com:443?security=tls&type=grpc&serviceName=my-grpc&mode=multi",
			wantNetwork: "grpc",
			check: func(t *testing.T, p model.Proxy) {
				if p.Transport.ServiceName != "my-grpc" || p.Transport.GRPCMode != "multi" {
					t.Errorf("unexpected grpc transport: %+v", p.Transport)
				}
			},
		},
		{
			name:        "xhttp",
			link:        "vless://" + testUUID + "@vless.example.com:443?security=tls&type=xhttp&path=%2Fxh&mode=stream-up&host=xh.example.com",
			wantNetwork: "xhttp",
			check: func(t *testing.T, p model.Proxy) {
				if p.Transport.XHTTPMode != "stream-up" || p.Transport.XHTTPHost != "xh.example.com" {
					t.Errorf("unexpected xhttp transport: %+v", p.Transport)
				}
			},
		},
		{
			name:        "custom encryption defaults and explicit value",
			link:        "vless://" + testUUID + "@vless.example.com:443?encryption=mlkem768x25519plus.native.0rtt",
			wantNetwork: "tcp",
			check: func(t *testing.T, p model.Proxy) {
				if p.VLESS.Encryption != "mlkem768x25519plus.native.0rtt" {
					t.Errorf("Encryption = %q", p.VLESS.Encryption)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ParseLink(tc.link)
			if !ok {
				t.Fatalf("ParseLink(%q) returned false", tc.link)
			}
			if p.Type != model.ProxyVLESS || p.VLESS == nil || p.VLESS.UUID != testUUID || p.Transport.Network != tc.wantNetwork {
				t.Errorf("unexpected vless summary: %+v", p)
			}
			tc.check(t, p)
		})
	}

	t.Run("default encryption none", func(t *testing.T) {
		p, ok := ParseLink("vless://" + testUUID + "@vless.example.com:443")
		if !ok || p.VLESS.Encryption != "none" || p.Transport.Network != "tcp" {
			t.Errorf("got %+v ok=%v, want default encryption=none network=tcp", p, ok)
		}
	})
}

func TestParseLinkTrojanAndAnyTLS(t *testing.T) {
	cases := []struct {
		name  string
		link  string
		check func(t *testing.T, p model.Proxy)
	}{
		{
			name: "trojan sni ws allowInsecure",
			link: "trojan://trojanpw@tj.example.com:443?sni=sni.example.com&type=ws&path=%2Ftj&host=ws.example.com&allowInsecure=1#tj",
			check: func(t *testing.T, p model.Proxy) {
				if p.Trojan == nil || p.Trojan.Password != "trojanpw" {
					t.Fatalf("Trojan config: %+v", p.Trojan)
				}
				if !p.TLS.Enabled || p.TLS.SNI != "sni.example.com" || p.TLS.SkipCertVerify == nil || !*p.TLS.SkipCertVerify {
					t.Errorf("unexpected TLS: %+v", p.TLS)
				}
				if p.Transport.Network != "ws" || p.Transport.Path != "/tj" {
					t.Errorf("unexpected transport: %+v", p.Transport)
				}
			},
		},
		{
			name: "trojan peer fallback and grpc",
			link: "trojan://pw2@tj2.example.com:8443?peer=peer.example.com&type=grpc&serviceName=tj-grpc",
			check: func(t *testing.T, p model.Proxy) {
				if p.TLS.SNI != "peer.example.com" || p.Transport.Network != "grpc" || p.Transport.ServiceName != "tj-grpc" {
					t.Errorf("unexpected peer/grpc config: %+v %+v", p.TLS, p.Transport)
				}
			},
		},
		{
			name: "anytls basic with sni and insecure",
			link: "anytls://anypw@any.example.com:8443?sni=any-sni.example.com&insecure=true#any",
			check: func(t *testing.T, p model.Proxy) {
				if p.Type != model.ProxyAnyTLS || p.AnyTLS == nil || p.AnyTLS.Password != "anypw" {
					t.Errorf("unexpected anytls: %+v", p)
				}
				if !p.TLS.Enabled || p.TLS.SNI != "any-sni.example.com" || p.TLS.SkipCertVerify == nil || !*p.TLS.SkipCertVerify {
					t.Errorf("unexpected anytls TLS: %+v", p.TLS)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ParseLink(tc.link)
			if !ok {
				t.Fatalf("ParseLink(%q) returned false", tc.link)
			}
			tc.check(t, p)
		})
	}
}

func TestParseLinkHysteria2AndTUIC(t *testing.T) {
	cases := []struct {
		name  string
		link  string
		check func(t *testing.T, p model.Proxy)
	}{
		{
			name: "hysteria2 full params with mport",
			link: "hysteria2://mypass@hy.example.com:8443?mport=443,5000-6000&hop-interval=15-30&obfs=salamander&obfs-password=obfspw&pinSHA256=deadbeef&sni=hy.example.com&up=100&down=200",
			check: func(t *testing.T, p model.Proxy) {
				if p.Type != model.ProxyHysteria2 || p.Port != 8443 || p.Hysteria2 == nil {
					t.Fatalf("unexpected hy2 summary: %+v", p)
				}
				h := p.Hysteria2
				if h.Password != "mypass" || h.Ports != "443,5000-6000" || h.HopInterval != "15-30" ||
					h.Obfs != "salamander" || h.ObfsPassword != "obfspw" || h.Up != "100" || h.Down != "200" {
					t.Errorf("unexpected hy2 config: %+v", h)
				}
				if p.TLS.Fingerprint != "deadbeef" || p.TLS.SNI != "hy.example.com" || !p.TLS.Enabled {
					t.Errorf("unexpected hy2 TLS: %+v", p.TLS)
				}
			},
		},
		{
			name: "hy2 alias with ports and default port",
			link: "hy2://authpw@hy2.example.com?ports=443,8000-9000&upmbps=50&downmbps=300",
			check: func(t *testing.T, p model.Proxy) {
				if p.Type != model.ProxyHysteria2 || p.Port != 443 || p.Hysteria2.Ports != "443,8000-9000" || p.Hysteria2.Up != "50 Mbps" || p.Hysteria2.Down != "300 Mbps" {
					t.Errorf("unexpected hy2 alias config: %+v", p)
				}
			},
		},
		{
			name: "tuic v4 token",
			link: "tuic://mytoken@tuic.example.com:8443?disable_sni=1&alpn=h3,h3-29&sni=tuic.example.com",
			check: func(t *testing.T, p model.Proxy) {
				if p.Type != model.ProxyTUIC || p.TUIC == nil {
					t.Fatalf("unexpected tuic: %+v", p)
				}
				if p.TUIC.Version != 4 || p.TUIC.Token != "mytoken" {
					t.Errorf("expected tuic v4 token, got %+v", p.TUIC)
				}
				if !p.TLS.DisableSNI || len(p.TLS.ALPN) != 2 || p.TLS.ALPN[0] != "h3" || p.TLS.ALPN[1] != "h3-29" {
					t.Errorf("unexpected tuic TLS: %+v", p.TLS)
				}
			},
		},
		{
			name: "tuic v5 uuid password",
			link: "tuic://uuid-1234:pass-5678@tuic.example.com:443?disable_sni=false&alpn=h3&congestion_control=bbr",
			check: func(t *testing.T, p model.Proxy) {
				if p.TUIC.Version != 5 || p.TUIC.UUID != "uuid-1234" || p.TUIC.Password != "pass-5678" {
					t.Errorf("expected tuic v5, got %+v", p.TUIC)
				}
				if p.TLS.DisableSNI || len(p.TLS.ALPN) != 1 || p.TLS.ALPN[0] != "h3" || p.TUIC.CongestionController != "bbr" {
					t.Errorf("unexpected tuic v5 fields: %+v %+v", p.TUIC, p.TLS)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ParseLink(tc.link)
			if !ok {
				t.Fatalf("ParseLink(%q) returned false", tc.link)
			}
			tc.check(t, p)
		})
	}
}

func TestParseLinkExtendedProtocols(t *testing.T) {
	cases := []struct {
		name  string
		link  string
		want  model.ProxyType
		check func(t *testing.T, p model.Proxy)
	}{
		{
			name: "socks5 with auth",
			link: "socks5://user:pass@127.0.0.1:1080#s5",
			want: model.ProxySOCKS5,
			check: func(t *testing.T, p model.Proxy) {
				if p.SOCKS5 == nil || p.SOCKS5.Username != "user" || p.SOCKS5.Password != "pass" || p.Port != 1080 {
					t.Errorf("unexpected socks5: %+v", p)
				}
			},
		},
		{
			name: "socks5 default port",
			link: "socks5://127.0.0.1",
			want: model.ProxySOCKS5,
			check: func(t *testing.T, p model.Proxy) {
				if p.Port != 1080 {
					t.Errorf("Port = %d, want 1080", p.Port)
				}
			},
		},
		{
			name: "http with auth",
			link: "http://user:pass@proxy.example.com:8080",
			want: model.ProxyHTTP,
			check: func(t *testing.T, p model.Proxy) {
				if p.HTTP == nil || p.HTTP.Username != "user" || p.HTTP.Password != "pass" || p.TLS.Enabled {
					t.Errorf("unexpected http: %+v", p)
				}
			},
		},
		{
			name: "https default port and TLS",
			link: "https://proxy.example.com",
			want: model.ProxyHTTP,
			check: func(t *testing.T, p model.Proxy) {
				if p.Port != 443 || !p.TLS.Enabled {
					t.Errorf("unexpected https: %+v", p)
				}
			},
		},
		{
			name: "snell",
			link: "snell://psk-secret@snell.example.com:443?version=4&obfs=http&obfs-host=www.example.com",
			want: model.ProxySnell,
			check: func(t *testing.T, p model.Proxy) {
				if p.Snell == nil || p.Snell.PSK != "psk-secret" || p.Snell.Version != 4 || p.Snell.ObfsMode != "http" || p.Snell.ObfsHost != "www.example.com" {
					t.Errorf("unexpected snell: %+v", p.Snell)
				}
			},
		},
		{
			name: "wireguard",
			link: "wireguard://PRIVKEY123@wg.example.com:51820?publickey=PUBKEY456&presharedkey=PSK789&address=10.0.0.2/32,fd00::2/128&mtu=1420&keepalive=25&reserved=1,2,3",
			want: model.ProxyWireGuard,
			check: func(t *testing.T, p model.Proxy) {
				wg := p.WireGuard
				if wg == nil || wg.PrivateKey != "PRIVKEY123" || wg.PublicKey != "PUBKEY456" || wg.PreSharedKey != "PSK789" {
					t.Fatalf("unexpected wireguard keys: %+v", wg)
				}
				if wg.MTU != 1420 || wg.KeepAlive != 25 || wg.SelfIP != "10.0.0.2/32" || wg.SelfIPv6 != "fd00::2/128" || len(wg.Reserved) != 3 {
					t.Errorf("unexpected wireguard config: %+v", wg)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, ok := ParseLink(tc.link)
			if !ok {
				t.Fatalf("ParseLink(%q) returned false", tc.link)
			}
			if p.Type != tc.want {
				t.Errorf("Type = %q, want %q", p.Type, tc.want)
			}
			tc.check(t, p)
		})
	}
}

func TestParseLinkInvalid(t *testing.T) {
	cases := []struct {
		name string
		link string
	}{
		{"unknown scheme", "ftp://user:pass@example.com:21"},
		{"empty string", ""},
		{"no scheme separator", "example.com:443"},
		{"ss invalid base64", "ss://!!!not-valid-base64!!!"},
		{"ss missing host", "ss://aes-256-gcm:pass@:8388"},
		{"ss missing method", "ss://:pass@ss.example.com:8388"},
		{"ss port 0", "ss://aes-256-gcm:pass@ss.example.com:0"},
		{"ss port 70000", "ss://aes-256-gcm:pass@ss.example.com:70000"},
		{"ss legacy base64 without at", "ss://" + b64std("aes-256-gcm:passhost:8388")},
		{"ssr invalid base64", "ssr://***not-base64***"},
		{"ssr bad field count", "ssr://" + b64rawurl("ssr.example.com:443:aes-256-cfb")},
		{"ssr port 70000", "ssr://" + b64rawurl("ssr.example.com:70000:orig:aes-256-cfb:plain:"+b64rawurl("pw"))},
		{"vmess invalid base64 and not URI", "vmess://%%%invalid-json%%%"},
		{"vmess missing uuid", "vmess://" + b64std(`{"add":"vm.example.com","port":443}`)},
		{"vmess port 0", "vmess://" + b64std(`{"add":"vm.example.com","port":0,"id":"`+testUUID+`"}`)},
		{"vmess port 70000", "vmess://" + testUUID + "@vm.example.com:70000"},
		{"vless missing uuid", "vless://@v.example.com:443"},
		{"vless missing host", "vless://" + testUUID + "@:443"},
		{"vless port 0", "vless://" + testUUID + "@v.example.com:0"},
		{"vless port 70000", "vless://" + testUUID + "@v.example.com:70000"},
		{"trojan missing password", "trojan://tj.example.com:443"},
		{"trojan missing host", "trojan://pass@:443"},
		{"trojan port 0", "trojan://pass@tj.example.com:0"},
		{"anytls missing password", "anytls://any.example.com:443"},
		{"hysteria2 missing password", "hysteria2://hy.example.com:443"},
		{"hysteria2 port 70000", "hysteria2://pw@hy.example.com:70000"},
		{"tuic missing credentials", "tuic://tuic.example.com:443"},
		{"socks5 missing host", "socks5://user:pass@:1080"},
		{"http port 70000", "http://proxy.example.com:70000"},
		{"snell missing psk", "snell://snell.example.com:443"},
		{"wireguard missing publickey", "wireguard://PRIV@wg.example.com:51820"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if p, ok := ParseLink(tc.link); ok {
				t.Errorf("ParseLink(%q) = true, want false (parsed: %+v)", tc.link, p)
			}
		})
	}
}

func TestReviewRegressionParsing(t *testing.T) {
	t.Run("hysteria2 user:pass password preserved", func(t *testing.T) {
		p, ok := ParseLink("hysteria2://alice:secret@hy2.example.com:443/#hy2-up")
		if !ok {
			t.Fatal("ParseLink failed for hysteria2 user:pass")
		}
		if p.Hysteria2 == nil || p.Hysteria2.Password != "alice:secret" {
			t.Fatalf("Password = %q, want alice:secret", p.Hysteria2.Password)
		}
	})

	t.Run("vmess JSON boolean tls and allowInsecure", func(t *testing.T) {
		rawJSON := `{"v":"2","ps":"vm-bool","add":"vm.example.com","port":443,"id":"11111111-2222-3333-4444-555555555555","aid":0,"net":"ws","tls":true,"allowInsecure":true}`
		link := "vmess://" + b64std(rawJSON)
		p, ok := ParseLink(link)
		if !ok {
			t.Fatal("ParseLink failed for vmess JSON booleans")
		}
		if !p.TLS.Enabled || p.TLS.SkipCertVerify == nil || !*p.TLS.SkipCertVerify {
			t.Fatalf("TLS = %+v, want Enabled=true SkipCertVerify=true", p.TLS)
		}
	})

	t.Run("fragment keeps hash after first #", func(t *testing.T) {
		p, ok := ParseLink("trojan://pw@tj.example.com:443#HK #01")
		if !ok || p.Name != "HK #01" {
			t.Fatalf("got ok=%v name=%q, want HK #01", ok, p.Name)
		}
	})
}
