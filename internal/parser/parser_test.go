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

func TestParseClashYAMLFormats(t *testing.T) {
	clashYAML := `mixed-port: 7890
proxies:
  - {name: "ss-obfs", type: ss, server: ss-obfs.example.com, port: 8388, cipher: aes-256-gcm, password: pw1, plugin: obfs, plugin-opts: {obfs: http, obfs-host: www.example.com, obfs-uri: /proxy}}
  - {name: "ss-shadowtls", type: ss, server: ss-st.example.com, port: 8443, cipher: AEAD_CHACHA20_POLY1305, password: pw2, plugin: shadow-tls, plugin-opts: {version: 3, password: stpw, sni: st-sni.example.com}}
  - {name: "ssr-node", type: ssr, server: ssr.example.com, port: 8389, cipher: aes-128-ctr, password: ssrpw, protocol: auth_sha1_v4, protocol-param: pparam, obfs: tls1.2_ticket_auth, obfs-param: oparam}
  - {name: "vmess-ws", type: vmess, server: vmws.example.com, port: 443, uuid: 123e4567-e89b-12d3-a456-426614174000, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /ws-path, headers: {Host: ws-host.example.com}}}
  - {name: "vmess-hu", type: vmess, server: vmhu.example.com, port: 80, uuid: 123e4567-e89b-12d3-a456-426614174000, network: httpupgrade, ws-opts: {path: /hu-path, headers: {Host: hu-host.example.com}}}
  - {name: "vmess-grpc", type: vmess, server: vmgrpc.example.com, port: 443, uuid: 123e4567-e89b-12d3-a456-426614174000, network: grpc, grpc-opts: {grpc-service-name: vm-svc, grpc-mode: multi}}
  - {name: "vless-reality-vision", type: vless, server: vlr.example.com, port: 443, uuid: 123e4567-e89b-12d3-a456-426614174000, flow: xtls-rprx-vision, reality-opts: {public-key: realitypubkey, short-id: 0123456789abcdef}, client-fingerprint: chrome}
  - {name: "vless-xhttp", type: vless, server: vlxh.example.com, port: 443, uuid: 123e4567-e89b-12d3-a456-426614174000, network: xhttp, tls: true, xhttp-opts: {path: /xh, host: xh.example.com, mode: stream-up}}
  - {name: "trojan-ws", type: trojan, server: tj.example.com, port: 443, password: tjpw, sni: tj-sni.example.com, network: ws, ws-opts: {path: /tj}}
  - {name: "snell-v4", type: snell, server: snell.example.com, port: 443, psk: snellpsk, version: 4, obfs-opts: {mode: http, host: snell-obfs.example.com}}
  - {name: "http-node", type: http, server: http.example.com, port: 8080, username: hu, password: hp}
  - {name: "https-node", type: https, server: https.example.com, port: 8443, username: hu2, password: hp2}
  - {name: "socks5-node", type: socks5, server: s5.example.com, port: 1080, username: su, password: sp}
  - {name: "hy2-obfs", type: hysteria2, server: hy2.example.com, port: 443, password: hy2pw, ports: "443,5000-6000", obfs: salamander, obfs-password: obfspw}
  - {name: "tuic-v4", type: tuic, server: t4.example.com, port: 8443, token: tok4}
  - {name: "tuic-v5", type: tuic, server: t5.example.com, port: 8443, uuid: tuic-uuid, password: tuic-pass, congestion-controller: bbr}
  - {name: "anytls-node", type: anytls, server: at.example.com, port: 443, password: atpw, reuse: true}
  - {name: "wg-single", type: wireguard, server: wg1.example.com, port: 51820, private-key: wgpriv1, public-key: wgpub1, ip: 10.0.0.2/32, allowed-ips: [0.0.0.0/0, "::/0"], dns: [1.1.1.1, 8.8.8.8]}
  - {name: "wg-multi", type: wireguard, private-key: wgpriv2, ip: 10.0.0.3/32, peers: [{server: wg2.example.com, port: 51821, public-key: wgpub2a}, {server: wg3.example.com, port: 51822, public-key: wgpub2b}]}
  - {name: "ssh-node", type: ssh, server: ssh.example.com, port: 22, username: root, password: sshpw, host-key: [SHA256:abc]}
  - {name: "tt-node", type: trusttunnel, server: tt.example.com, port: 443, username: ttu, password: ttp, quic: true}
  - {name: "unsupported-type-entry", type: tuic-unsupported-xyz, server: bad.example.com, port: 443}
rules:
  - MATCH,DIRECT
`
	res := ParseSubscription(clashYAML)
	if len(res.Nodes) != 21 || res.BadLines != 1 {
		t.Fatalf("Clash YAML nodes = %d bad = %d, want 21 and 1", len(res.Nodes), res.BadLines)
	}

	byName := map[string]model.Proxy{}
	for _, p := range res.Nodes {
		byName[p.Name] = p
	}

	p := byName["ss-obfs"]
	if p.Type != model.ProxySS || p.SS.Cipher != "aes-256-gcm" || p.SS.Plugin != "obfs" ||
		p.SS.PluginOpts["mode"] != "http" || p.SS.PluginOpts["host"] != "www.example.com" || p.SS.PluginOpts["uri"] != "/proxy" {
		t.Errorf("ss-obfs mismatch: %+v", p.SS)
	}

	p = byName["ss-shadowtls"]
	if p.SS.Cipher != "chacha20-ietf-poly1305" || !p.TLS.Enabled || p.TLS.ShadowTLS == nil ||
		p.TLS.ShadowTLS.Version != 3 || p.TLS.ShadowTLS.Password != "stpw" || p.TLS.ShadowTLS.SNI != "st-sni.example.com" {
		t.Errorf("ss-shadowtls mismatch: cipher=%s tls=%+v", p.SS.Cipher, p.TLS)
	}

	p = byName["ssr-node"]
	if p.Type != model.ProxySSR || p.SSR.Protocol != "auth_sha1_v4" || p.SSR.Obfs != "tls1.2_ticket_auth" ||
		p.SSR.ProtocolParam != "pparam" || p.SSR.ObfsParam != "oparam" {
		t.Errorf("ssr mismatch: %+v", p.SSR)
	}

	p = byName["vmess-ws"]
	if p.Transport.Network != "ws" || p.Transport.Path != "/ws-path" || p.Transport.Host != "ws-host.example.com" || !p.TLS.Enabled {
		t.Errorf("vmess-ws mismatch: %+v %+v", p.Transport, p.TLS)
	}

	p = byName["vmess-hu"]
	if p.Transport.Network != "httpupgrade" || p.Transport.Path != "/hu-path" {
		t.Errorf("vmess-hu mismatch: %+v", p.Transport)
	}

	p = byName["vmess-grpc"]
	if p.Transport.Network != "grpc" || p.Transport.ServiceName != "vm-svc" || p.Transport.GRPCMode != "multi" {
		t.Errorf("vmess-grpc mismatch: %+v", p.Transport)
	}

	p = byName["vless-reality-vision"]
	if !p.TLS.Enabled || p.TLS.Reality == nil || p.TLS.Reality.PublicKey != "realitypubkey" ||
		p.TLS.Reality.ShortID != "0123456789abcdef" || p.VLESS.Flow != "xtls-rprx-vision" {
		t.Errorf("vless-reality mismatch: %+v %+v", p.TLS, p.VLESS)
	}

	p = byName["vless-xhttp"]
	if p.Transport.Network != "xhttp" || p.Transport.Path != "/xh" || p.Transport.XHTTPHost != "xh.example.com" || p.Transport.XHTTPMode != "stream-up" {
		t.Errorf("vless-xhttp mismatch: %+v", p.Transport)
	}

	p = byName["trojan-ws"]
	if p.Type != model.ProxyTrojan || p.Trojan.Password != "tjpw" || !p.TLS.Enabled || p.TLS.SNI != "tj-sni.example.com" || p.Transport.Network != "ws" {
		t.Errorf("trojan mismatch: %+v %+v", p.Trojan, p.TLS)
	}

	p = byName["snell-v4"]
	if p.Type != model.ProxySnell || p.Snell.PSK != "snellpsk" || p.Snell.Version != 4 || p.Snell.ObfsMode != "http" || p.Snell.ObfsHost != "snell-obfs.example.com" {
		t.Errorf("snell mismatch: %+v", p.Snell)
	}

	if byName["http-node"].Type != model.ProxyHTTP || byName["http-node"].TLS.Enabled || byName["http-node"].HTTP.Username != "hu" {
		t.Errorf("http mismatch: %+v", byName["http-node"])
	}
	if byName["https-node"].Type != model.ProxyHTTP || !byName["https-node"].TLS.Enabled {
		t.Errorf("https mismatch: %+v", byName["https-node"])
	}
	if byName["socks5-node"].Type != model.ProxySOCKS5 || byName["socks5-node"].SOCKS5.Password != "sp" {
		t.Errorf("socks5 mismatch: %+v", byName["socks5-node"])
	}

	p = byName["hy2-obfs"]
	if p.Type != model.ProxyHysteria2 || p.Hysteria2.Password != "hy2pw" || p.Hysteria2.Ports != "443,5000-6000" || p.Hysteria2.Obfs != "salamander" || p.Hysteria2.ObfsPassword != "obfspw" {
		t.Errorf("hy2 mismatch: %+v", p.Hysteria2)
	}

	if byName["tuic-v4"].TUIC.Version != 4 || byName["tuic-v4"].TUIC.Token != "tok4" {
		t.Errorf("tuic v4 mismatch: %+v", byName["tuic-v4"].TUIC)
	}
	if byName["tuic-v5"].TUIC.Version != 5 || byName["tuic-v5"].TUIC.UUID != "tuic-uuid" || byName["tuic-v5"].TUIC.CongestionController != "bbr" {
		t.Errorf("tuic v5 mismatch: %+v", byName["tuic-v5"].TUIC)
	}
	if byName["anytls-node"].Type != model.ProxyAnyTLS || byName["anytls-node"].AnyTLS.Password != "atpw" || byName["anytls-node"].AnyTLS.Reuse == nil || !*byName["anytls-node"].AnyTLS.Reuse {
		t.Errorf("anytls mismatch: %+v", byName["anytls-node"].AnyTLS)
	}

	wg1 := byName["wg-single"].WireGuard
	if byName["wg-single"].Type != model.ProxyWireGuard || wg1 == nil || wg1.PrivateKey != "wgpriv1" || len(wg1.DNS) != 2 || wg1.SelfIP != "10.0.0.2/32" {
		t.Errorf("wg single mismatch: %+v", wg1)
	}
	wg2 := byName["wg-multi"].WireGuard
	if wg2 == nil || len(wg2.Peers) != 2 || wg2.Peers[1].Server != "wg3.example.com" || wg2.Peers[1].Port != 51822 {
		t.Errorf("wg multi mismatch: %+v", wg2)
	}

	if byName["ssh-node"].Type != model.ProxySSH || byName["ssh-node"].SSH.Username != "root" || len(byName["ssh-node"].SSH.HostKeys) != 1 {
		t.Errorf("ssh mismatch: %+v", byName["ssh-node"].SSH)
	}
	if byName["tt-node"].Type != model.ProxyTrustTunnel || !byName["tt-node"].TrustTunnel.QUIC || byName["tt-node"].TrustTunnel.Username != "ttu" {
		t.Errorf("trusttunnel mismatch: %+v", byName["tt-node"].TrustTunnel)
	}
}

func TestParseClashLegacyAndBase64(t *testing.T) {
	legacy := "Proxy:\n  - {name: legacy-ss, type: ss, server: legacy.example.com, port: 8388, cipher: aes-128-gcm, password: legpw}\n"
	res := ParseSubscription(legacy)
	if len(res.Nodes) != 1 || res.BadLines != 0 || res.Nodes[0].Name != "legacy-ss" || res.Nodes[0].SS.Password != "legpw" {
		t.Fatalf("legacy Proxy key parse = %+v bad=%d", res.Nodes, res.BadLines)
	}

	b64Wrapped := b64std(legacy + "# comment\n")
	resB64 := ParseSubscription(b64Wrapped)
	if len(resB64.Nodes) != 1 || resB64.Nodes[0].Name != "legacy-ss" {
		t.Fatalf("base64 wrapped Clash YAML parse = %+v", resB64)
	}
}

func TestParseSurgeFormats(t *testing.T) {
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-key-body\n-----END OPENSSH PRIVATE KEY-----"
	surgeConf := `[General]
loglevel = notify
dns-server = 1.1.1.1

[Proxy]
"SS, Quoted" = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password="p,a\"ss", obfs=http, obfs-host="cdn.example.com,path"
legacy2 = custom, legacy.example.com, 8389, aes-256-cfb, legacypw, https://example.com/SSEncrypt.module, obfs=tls, obfs-host=obfs.example.com
vmess-ws = vmess, vm.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, tls=true, encrypt-method=chacha20-ietf-poly1305, ws=true, ws-path=/vmws, ws-headers="Host: ws.example.com|X-Other: 1", sni=vm.example.com
vless-r = vless, vl.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, tls=true, flow=xtls-rprx-vision, reality-public-key=rpk, reality-short-id=abcd
trojan-tls = trojan, tj.example.com, 443, password=tjpw, sni=tj.example.com, skip-cert-verify=true
snell-4 = snell, sn.example.com, 443, psk=snpsk, version=4, obfs=http, obfs-host=sn.example.org
http-pos = http, http.example.com, 8080, huser, hpass
https-kv = https, https.example.com, 443, username="u,ser", password="p,ass"
socks5-p = socks5, s5.example.com, 1080, s5u, s5p
socks5-tls-k = socks5-tls, s5t.example.com, 1081, username=s5tu, password=s5tp, alpn="h2,http/1.1"
hy2 = hysteria2, hy2.example.com, 443, password=hy2pw, port-hopping=443;8000-9000, port-hopping-interval=20, salamander-password=obspw, download-bandwidth=100
tuic4 = tuic, t4.example.com, 8443, token=tok4, alpn=h3
tuic5 = tuic-v5, t5.example.com, 8443, uuid=123e4567-e89b-12d3-a456-426614174000, password=t5pw
anytls1 = anytls, at.example.com, 8443, password=atpw, reuse=true
wg1 = wireguard, section-name=wg-sec-1
wg2 = wireguard, section-name=wg-sec-2
ssh1 = ssh, ssh.example.com, 22, username=root, private-key=key-ssh
ssh-pw = ssh, ssh2.example.com, 22, username=admin, password=sshpw, server-fingerprint=SHA256:fp
tt = trust-tunnel, tt.example.com, 443, username=ttu, password=ttp, h3=true
direct-line = direct
reject-line = reject

[Proxy Group]
Proxy = select, direct-line

[WireGuard wg-sec-1]
private-key = wgprivkey1
self-ip = 10.0.0.2
self-ip-v6 = fd00::2
mtu = 1400
dns-server = 1.1.1.1, 8.8.8.8
peer = (public-key = wgpub1, allowed-ips = "0.0.0.0/0, ::/0", endpoint = 1.2.3.4:51820, preshared-key = wgpsk, client-id = 1/2/3, keepalive = 25)

[WireGuard wg-sec-2]
private-key = wgprivkey2
self-ip = 10.0.0.3
peer = (public-key = wgpub2a, allowed-ips = "0.0.0.0/0", endpoint = 5.6.7.8:51820)
peer = (public-key = wgpub2b, allowed-ips = "0.0.0.0/0", endpoint = 5.6.7.9:51821)

[Keystore]
key-ssh = type=openssh-private-key, base64=` + b64std(pem) + `

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxy
`
	res := ParseSubscription(surgeConf)
	if len(res.Nodes) != 19 || res.BadLines != 0 {
		t.Fatalf("Surge conf nodes = %d bad = %d, want 19 and 0", len(res.Nodes), res.BadLines)
	}

	byName := map[string]model.Proxy{}
	for _, p := range res.Nodes {
		byName[p.Name] = p
	}

	ssP := byName["SS, Quoted"]
	if ssP.Type != model.ProxySS || ssP.SS.Password != `p,a"ss` || ssP.SS.PluginOpts["mode"] != "http" || ssP.SS.PluginOpts["host"] != "cdn.example.com,path" {
		t.Errorf("SS quoted values mismatch: name=%q pass=%q opts=%v", ssP.Name, ssP.SS.Password, ssP.SS.PluginOpts)
	}

	leg := byName["legacy2"]
	if leg.Type != model.ProxySS || leg.SS.Cipher != "aes-256-cfb" || leg.SS.Password != "legacypw" || leg.SS.Plugin != "obfs" || leg.SS.PluginOpts["mode"] != "tls" {
		t.Errorf("Surge 2 custom mismatch: %+v", leg.SS)
	}

	vm := byName["vmess-ws"]
	if vm.Type != model.ProxyVMess || vm.VMess.Cipher != "chacha20-ietf-poly1305" || !vm.TLS.Enabled || vm.Transport.Network != "ws" || vm.Transport.Path != "/vmws" || vm.Transport.Host != "ws.example.com" {
		t.Errorf("vmess mismatch: %+v %+v", vm.VMess, vm.Transport)
	}

	vl := byName["vless-r"]
	if vl.Type != model.ProxyVLESS || vl.VLESS.Flow != "xtls-rprx-vision" || vl.TLS.Reality == nil || vl.TLS.Reality.PublicKey != "rpk" || vl.TLS.Reality.ShortID != "abcd" {
		t.Errorf("vless reality mismatch: %+v %+v", vl.VLESS, vl.TLS)
	}

	if byName["trojan-tls"].Type != model.ProxyTrojan || byName["trojan-tls"].Trojan.Password != "tjpw" || byName["trojan-tls"].TLS.SkipCertVerify == nil || !*byName["trojan-tls"].TLS.SkipCertVerify {
		t.Errorf("trojan mismatch: %+v", byName["trojan-tls"])
	}
	if byName["snell-4"].Type != model.ProxySnell || byName["snell-4"].Snell.Version != 4 || byName["snell-4"].Snell.ObfsHost != "sn.example.org" {
		t.Errorf("snell mismatch: %+v", byName["snell-4"].Snell)
	}

	if byName["http-pos"].HTTP.Username != "huser" || byName["http-pos"].HTTP.Password != "hpass" || byName["http-pos"].TLS.Enabled {
		t.Errorf("http mismatch: %+v", byName["http-pos"])
	}
	if byName["https-kv"].HTTP.Username != "u,ser" || byName["https-kv"].HTTP.Password != "p,ass" || !byName["https-kv"].TLS.Enabled {
		t.Errorf("https mismatch: %+v", byName["https-kv"])
	}
	if byName["socks5-p"].Type != model.ProxySOCKS5 || byName["socks5-p"].TLS.Enabled || byName["socks5-p"].SOCKS5.Username != "s5u" {
		t.Errorf("socks5 mismatch: %+v", byName["socks5-p"])
	}
	s5t := byName["socks5-tls-k"]
	if s5t.Type != model.ProxySOCKS5 || !s5t.TLS.Enabled || len(s5t.TLS.ALPN) != 2 || s5t.TLS.ALPN[1] != "http/1.1" {
		t.Errorf("socks5-tls mismatch: %+v %+v", s5t.SOCKS5, s5t.TLS)
	}

	hy := byName["hy2"]
	if hy.Type != model.ProxyHysteria2 || hy.Hysteria2.Ports != "443,8000-9000" || hy.Hysteria2.HopInterval != "20" || hy.Hysteria2.Obfs != "salamander" || hy.Hysteria2.ObfsPassword != "obspw" || hy.Hysteria2.Down != "100" {
		t.Errorf("hy2 mismatch: %+v", hy.Hysteria2)
	}
	if byName["tuic4"].TUIC.Version != 4 || byName["tuic4"].TUIC.Token != "tok4" {
		t.Errorf("tuic4 mismatch: %+v", byName["tuic4"].TUIC)
	}
	if byName["tuic5"].TUIC.Version != 5 || byName["tuic5"].TUIC.UUID != testUUID || byName["tuic5"].TUIC.Password != "t5pw" {
		t.Errorf("tuic5 mismatch: %+v", byName["tuic5"].TUIC)
	}
	if byName["anytls1"].Type != model.ProxyAnyTLS || byName["anytls1"].AnyTLS.Password != "atpw" || byName["anytls1"].AnyTLS.Reuse == nil || !*byName["anytls1"].AnyTLS.Reuse {
		t.Errorf("anytls mismatch: %+v", byName["anytls1"].AnyTLS)
	}

	wgOne := byName["wg1"].WireGuard
	if byName["wg1"].Type != model.ProxyWireGuard || wgOne == nil || len(wgOne.Peers) != 0 || wgOne.PublicKey != "wgpub1" ||
		byName["wg1"].Server != "1.2.3.4" || byName["wg1"].Port != 51820 || len(wgOne.Reserved) != 3 || wgOne.KeepAlive != 25 || len(wgOne.DNS) != 2 {
		t.Errorf("wg1 mismatch: proxy=%+v wg=%+v", byName["wg1"], wgOne)
	}
	wgTwo := byName["wg2"].WireGuard
	if wgTwo == nil || len(wgTwo.Peers) != 2 || wgTwo.Peers[1].Server != "5.6.7.9" || wgTwo.Peers[1].Port != 51821 {
		t.Errorf("wg2 multi-peer mismatch: %+v", wgTwo)
	}

	ssh := byName["ssh1"]
	if ssh.Type != model.ProxySSH || ssh.SSH.PrivateKey != pem {
		t.Errorf("ssh keystore key mismatch: %+v", ssh.SSH)
	}
	if byName["ssh-pw"].SSH.Password != "sshpw" || len(byName["ssh-pw"].SSH.HostKeys) != 1 {
		t.Errorf("ssh password mismatch: %+v", byName["ssh-pw"].SSH)
	}
	if byName["tt"].Type != model.ProxyTrustTunnel || !byName["tt"].TrustTunnel.QUIC || byName["tt"].TrustTunnel.Username != "ttu" {
		t.Errorf("trust-tunnel mismatch: %+v", byName["tt"].TrustTunnel)
	}
}

func TestParseSurgeBareListAndBase64(t *testing.T) {
	bare := strings.Join([]string{
		`node-a = ss, a.example.com, 8388, encrypt-method=aes-256-gcm, password=pwa`,
		`node-b = trojan, b.example.com, 443, password=pwb`,
		`node-c = invalid-proto, c.example.com, 80`,
	}, "\n")
	res := ParseSubscription(bare)
	if len(res.Nodes) != 2 || res.BadLines != 1 {
		t.Fatalf("bare Surge list nodes = %d bad = %d, want 2 and 1", len(res.Nodes), res.BadLines)
	}

	resB64 := ParseSubscription(b64std(bare))
	if len(resB64.Nodes) != 2 || resB64.BadLines != 1 {
		t.Fatalf("base64 wrapped Surge list nodes = %d bad = %d, want 2 and 1", len(resB64.Nodes), resB64.BadLines)
	}
}

func TestParseSIP008AndSSD(t *testing.T) {
	t.Run("SIP008 JSON with plugin and invalid server", func(t *testing.T) {
		sip008 := `{"version":"1","servers":[` +
			`{"remarks":"sip-ss-1","server":"sip1.example.com","server_port":8388,"method":"aes-256-gcm","password":"pw1","plugin":"obfs-local","plugin_opts":"obfs=http;obfs-host=obfs.example.com"},` +
			`{"remarks":"sip-ss-2","server":"sip2.example.com","server_port":0,"method":"aes-256-gcm","password":"pw2"}` +
			`]}`
		res := ParseSubscription(sip008)
		if len(res.Nodes) != 1 || res.BadLines != 1 {
			t.Fatalf("SIP008 nodes = %d bad = %d, want 1 and 1", len(res.Nodes), res.BadLines)
		}
		n := res.Nodes[0]
		if n.Type != model.ProxySS || n.Name != "sip-ss-1" || n.Server != "sip1.example.com" || n.Port != 8388 ||
			n.SS.Cipher != "aes-256-gcm" || n.SS.Plugin != "obfs" || n.SS.PluginOpts["mode"] != "http" || n.SS.PluginOpts["host"] != "obfs.example.com" {
			t.Errorf("SIP008 node mismatch: %+v %+v", n, n.SS)
		}

		resB64 := ParseSubscription(b64std(sip008))
		if len(resB64.Nodes) != 1 || resB64.BadLines != 1 {
			t.Errorf("base64 wrapped SIP008 nodes = %d bad = %d", len(resB64.Nodes), resB64.BadLines)
		}
	})

	t.Run("ssd link inherits defaults and overrides per server", func(t *testing.T) {
		payload := `{"airport":"TestAirport","port":8388,"encryption":"aes-256-cfb","password":"defaultpw",` +
			`"plugin":"simple-obfs","plugin_options":"obfs=http;obfs-host=ssd.example.com",` +
			`"servers":[` +
			`{"server":"ssd1.example.com","remarks":"ssd-node-1"},` +
			`{"server":"ssd2.example.com","port":9000,"encryption":"chacha20-ietf-poly1305","password":"custompw","plugin":"v2ray-plugin","plugin_options":"tls"}` +
			`]}`
		res := ParseSubscription("ssd://" + b64std(payload))
		if len(res.Nodes) != 2 || res.BadLines != 0 {
			t.Fatalf("ssd nodes = %d bad = %d, want 2 and 0 (nodes=%+v)", len(res.Nodes), res.BadLines, res.Nodes)
		}
		n0, n1 := res.Nodes[0], res.Nodes[1]
		if n0.Port != 8388 || n0.SS.Cipher != "aes-256-cfb" || n0.SS.Password != "defaultpw" || n0.SS.Plugin != "obfs" {
			t.Errorf("ssd server 0 inherited defaults mismatch: %+v %+v", n0, n0.SS)
		}
		if n1.Port != 9000 || n1.SS.Cipher != "chacha20-ietf-poly1305" || n1.SS.Password != "custompw" || n1.SS.Plugin != "v2ray-plugin" {
			t.Errorf("ssd server 1 override mismatch: %+v", n1)
		}
	})

	t.Run("invalid ssd returns BadLines 1", func(t *testing.T) {
		res := ParseSubscription("ssd://!!!not-base64!!!")
		if len(res.Nodes) != 0 || res.BadLines != 1 {
			t.Errorf("invalid ssd = %+v, want BadLines=1", res)
		}
	})
}

func TestParserReviewRegressions(t *testing.T) {
	t.Run("Surge single-line multi-peer WireGuard and private-key-keystore-name", func(t *testing.T) {
		conf := `[Proxy]
wg-ks = wireguard, section-name=wg-ks-sec
"eq=name" = ss, eq.example.com, 8388, encrypt-method=aes-256-gcm, password=pw
broken-quote = ss, bad.example.com, 8388, encrypt-method=aes-256-gcm, password="unclosed

[WireGuard wg-ks-sec]
private-key-keystore-name = my-wg-key
self-ip = 10.10.0.2
peer = (public-key = pub1, allowed-ips = "0.0.0.0/0", endpoint = 1.1.1.1:51820), (public-key = pub2, allowed-ips = "::/0", endpoint = 2.2.2.2:51821, keepalive = 30)

[Keystore]
my-wg-key = type=wireguard-private-key, base64=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
`
		res := ParseSubscription(conf)
		if len(res.Nodes) != 2 || res.BadLines != 1 {
			t.Fatalf("nodes=%d bad=%d, want 2/1 (nodes=%+v)", len(res.Nodes), res.BadLines, res.Nodes)
		}
		wg := res.Nodes[0]
		if wg.Type != model.ProxyWireGuard || wg.WireGuard == nil || wg.WireGuard.PrivateKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" || len(wg.WireGuard.Peers) != 2 {
			t.Fatalf("WireGuard keystore + single-line multi-peer mismatch: %+v %+v", wg, wg.WireGuard)
		}
		if wg.WireGuard.Peers[0].PublicKey != "pub1" || wg.WireGuard.Peers[1].PublicKey != "pub2" || wg.WireGuard.Peers[1].KeepAlive != 30 {
			t.Errorf("WireGuard peers mismatch: %+v", wg.WireGuard.Peers)
		}
		if res.Nodes[1].Name != "eq=name" {
			t.Errorf("quoted '=' name = %q, want eq=name", res.Nodes[1].Name)
		}
	})

	t.Run("Clash YAML and SIP008 per-node fault tolerance", func(t *testing.T) {
		clashWithBadEntry := "proxies:\n  - not-a-mapping-scalar\n  - {name: good-ss, type: ss, server: s.example.com, port: 8388, cipher: aes-256-gcm, password: pw}\n"
		res := ParseSubscription(clashWithBadEntry)
		if len(res.Nodes) != 1 || res.BadLines != 1 || res.Nodes[0].Name != "good-ss" {
			t.Fatalf("Clash per-node tolerance mismatch: %+v", res)
		}

		sipWithBadEntry := `{"version":1,"servers":[{"server":"bad","server_port":"not-an-int"},{"remarks":"good","server":"ok.example.com","server_port":8388,"method":"aes-256-gcm","password":"pw"}]}`
		res2 := ParseSubscription(sipWithBadEntry)
		if len(res2.Nodes) != 1 || res2.BadLines != 1 || res2.Nodes[0].Name != "good" {
			t.Fatalf("SIP008 per-node tolerance mismatch: %+v", res2)
		}
	})

	t.Run("Shadowrocket base64 VLESS and STATUS metadata line", func(t *testing.T) {
		srAuth := b64std("auto:" + testUUID + "@sr.example.com:443")
		subText := strings.Join([]string{
			"STATUS=↑0GB,↓1GB,TOT:100GB",
			"REMARKS=TestPlan",
			"vless://" + srAuth + "?tfo=1&remark=SR-VLESS&tls=1&xtls=2&sni=sni.example.com&pbk=srpubkey&sid=0123abcd&fp=chrome",
		}, "\r\n")
		res := ParseSubscription(b64std(subText))
		if len(res.Nodes) != 1 || res.BadLines != 0 {
			t.Fatalf("Shadowrocket VLESS parse got %d nodes bad=%d, want 1/0", len(res.Nodes), res.BadLines)
		}
		n := res.Nodes[0]
		if n.Type != model.ProxyVLESS || n.Name != "SR-VLESS" || n.Server != "sr.example.com" || n.Port != 443 ||
			n.VLESS == nil || n.VLESS.UUID != testUUID || n.VLESS.Flow != "xtls-rprx-vision" ||
			n.TLS.Reality == nil || n.TLS.Reality.PublicKey != "srpubkey" || n.TLS.Reality.ShortID != "0123abcd" ||
			n.TLS.SNI != "sni.example.com" || n.TLS.ClientFingerprint != "chrome" {
			t.Fatalf("Shadowrocket VLESS fields mismatch: %+v %+v %+v", n, n.VLESS, n.TLS)
		}
	})

	t.Run("Empty Clash proxies and empty Surge [Proxy] yield zero BadLines", func(t *testing.T) {
		emptyClash := "mixed-port: 7890\nproxies: []\nrules:\n  - MATCH,DIRECT\n"
		rc := ParseSubscription(emptyClash)
		if len(rc.Nodes) != 0 || rc.BadLines != 0 {
			t.Fatalf("empty Clash YAML got nodes=%d bad=%d, want 0/0", len(rc.Nodes), rc.BadLines)
		}
		emptySurge := "[General]\nloglevel = notify\n[Proxy]\n\n[Rule]\nFINAL,DIRECT\n"
		rs := ParseSubscription(emptySurge)
		if len(rs.Nodes) != 0 || rs.BadLines != 0 {
			t.Fatalf("empty Surge conf got nodes=%d bad=%d, want 0/0", len(rs.Nodes), rs.BadLines)
		}
	})
}
