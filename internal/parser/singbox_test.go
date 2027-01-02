package parser

import (
	"strings"
	"testing"

	"subconverter/internal/model"
)

func TestParseSingBoxOutbounds(t *testing.T) {
	raw := `// 顶层注释 "outbounds"
{
  "log": {"level": "info"},
  "dns": {"servers": [{"tag": "local", "type": "udp", "server": "https://dns.example.com/1.1.1.1"}]},
  "outbounds": [
    /* 分组与内置出站不算坏行 */ {"type": "selector", "tag": "Proxy", "outbounds": ["ss-obfs", "direct"]},
    {"type": "urltest", "tag": "Auto", "outbounds": ["ss-obfs"]},
    {"type": "direct", "tag": "direct"},
    {"type": "block", "tag": "block"},
    {
      "type": "shadowsocks", "tag": "ss-obfs", "server": "203.0.113.1", "server_port": 8388,
      "method": "aes-128-gcm", "password": "fake-pw", "plugin": "obfs-local",
      "plugin_opts": "obfs=http;obfs-host=example.test", "udp_over_tcp": {"enabled": true, "version": 1}
    },
    {
      "type": "vless", "tag": "vless-ws", "server": "203.0.113.2", "server_port": 443,
      "uuid": "00000000-1111-2222-3333-444444444444", "flow": "xtls-rprx-vision", "detour": "ss-obfs",
      "tls": {"enabled": true, "server_name": "cdn.example.test", "insecure": true, "alpn": ["h2"], "utls": {"enabled": true, "fingerprint": "chrome"}},
      "transport": {"type": "ws", "path": "/ws", "headers": {"Host": ["cdn.example.test"], "X-Test": "v"}}
    },
    {"type": "snell", "tag": "bad-snell", "server": "203.0.113.3", "server_port": 443, "psk": "secret-psk"},
    {"type": "shadowsocks", "tag": "bad-mux", "server": "203.0.113.4", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "multiplex": {"enabled": true}},
    {"type": "shadowsocks", "tag": "bad-detour", "server": "203.0.113.5", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "detour": "missing-underlying"},
    {"type": "trojan", "tag": "bad-crypto-field", "server": "203.0.113.6", "server_port": 443, "password": "p", "tls": {"enabled": true}, "transport": {"type": "quic"}}
  ]
}`
	res := parseSingBoxMust(t, raw)
	if len(res.Nodes) != 2 || res.BadLines != 4 {
		t.Fatalf("nodes=%d bad=%d, want 2/4: %+v", len(res.Nodes), res.BadLines, res)
	}
	ss := res.Nodes[0]
	if ss.Type != model.ProxySS || ss.SS == nil || ss.SS.Plugin != "obfs" || ss.SS.PluginOpts["obfs"] != "http" || ss.SS.PluginOpts["obfs-host"] != "example.test" || !ss.SS.UDPOverTCP {
		t.Fatalf("ss = %+v", ss.SS)
	}
	vl := res.Nodes[1]
	if vl.Type != model.ProxyVLESS || vl.UnderlyingProxy != "ss-obfs" || !vl.TLS.Enabled || !vl.TLS.DisableSNI && vl.TLS.SNI != "cdn.example.test" || vl.TLS.SkipCertVerify == nil || !*vl.TLS.SkipCertVerify {
		t.Fatalf("vless tls = %+v", vl)
	}
	if vl.Transport.Network != "ws" || vl.Transport.Path != "/ws" || vl.Transport.Headers["X-Test"] != "v" || vl.Transport.Host != "cdn.example.test" {
		t.Fatalf("vless transport = %+v", vl.Transport)
	}

	pr := ParseSubscription(raw)
	if len(pr.Nodes) != 2 || pr.BadLines != 4 {
		t.Fatalf("ParseSubscription nodes=%d bad=%d", len(pr.Nodes), pr.BadLines)
	}
}

func parseSingBoxMust(t *testing.T, raw string) ParseResult {
	t.Helper()
	res, ok := parseSingBox(raw)
	if !ok {
		t.Fatal("parseSingBox did not recognize sing-box outbounds")
	}
	return res
}

func TestParseSingBoxDetourCycleAndLimits(t *testing.T) {
	raw := `{"outbounds":[
	  {"type":"http","tag":"a","server":"127.0.0.1","server_port":8080,"detour":"b"},
	  {"type":"http","tag":"b","server":"127.0.0.1","server_port":8081,"detour":"a"},
	  {"type":"http","tag":"c","server":"127.0.0.1","server_port":8082},
	  {"type":"http","tag":"c","server":"127.0.0.2","server_port":8083}
	]}`
	res := parseSingBoxMust(t, raw)
	if len(res.Nodes) != 1 || res.Nodes[0].Name != "c" || res.BadLines != 3 {
		t.Fatalf("cycle/dup result = %+v", res)
	}

	var deep strings.Builder
	for i := 0; i < 200; i++ {
		deep.WriteByte('[')
	}
	deep.WriteString(`1`)
	for i := 0; i < 200; i++ {
		deep.WriteByte(']')
	}
	if _, ok := parseSingBox(`{"outbounds":[],"x":` + deep.String() + `}`); ok {
		t.Fatal("deeply nested input accepted")
	}
	if got := ParseSubscription(`{"servers":[{"server":"1.2.3.4","port":8388,"method":"aes-256-gcm","password":"x","remarks":"sip"}]}`); len(got.Nodes) != 1 || got.Nodes[0].Name != "sip" {
		t.Fatalf("SIP008 broken: %+v", got)
	}
}

func TestStripJSONCommentsKeepsStrings(t *testing.T) {
	s, ok := StripJSONComments(`{"u":"https://example.test/a//b/*c*/","x":1// tail
,"y":"a\"//b"/*block*/}`)
	if !ok || !strings.Contains(s, `"https://example.test/a//b/*c*/"`) || !strings.Contains(s, `"a\"//b"`) {
		t.Fatalf("strip result: %v %q", ok, s)
	}
	if _, ok := StripJSONComments(`{"a":1 /* unclosed`); ok {
		t.Fatal("unclosed comment accepted")
	}
}

func TestParseSingBoxDetourTargets(t *testing.T) {
	raw := `{
  "outbounds": [
    {"type": "selector", "tag": "DialerG", "outbounds": ["n2"]},
    {"type": "urltest", "tag": "AutoG", "outbounds": ["n2", "n3"]},
    {"type": "direct", "tag": "direct-1"},
    {"type": "block", "tag": "block-1"},
    {"type": "shadowsocks", "tag": "n1", "server": "1.1.1.1", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "detour": "DialerG"},
    {"type": "shadowsocks", "tag": "n2", "server": "1.1.1.2", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "detour": "direct-1"},
    {"type": "shadowsocks", "tag": "n3", "server": "1.1.1.3", "server_port": 8388, "method": "aes-128-gcm", "password": "p"},
    {"type": "shadowsocks", "tag": "bad-missing", "server": "1.1.1.4", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "detour": "no-such"},
    {"type": "shadowsocks", "tag": "bad-block", "server": "1.1.1.5", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "detour": "block-1"},
    {"type": "shadowsocks", "tag": "bad-group-cycle", "server": "1.1.1.6", "server_port": 8388, "method": "aes-128-gcm", "password": "p", "detour": "CycleG"}
  ]
}`
	res := parseSingBoxMust(t, raw)
	ups := map[string]string{}
	for _, n := range res.Nodes {
		ups[n.Name] = n.UnderlyingProxy
	}
	if len(res.Nodes) != 3 || res.BadLines != 3 {
		t.Fatalf("nodes=%d bad=%d, want 3/3: %+v", len(res.Nodes), res.BadLines, ups)
	}
	if ups["n1"] != "DialerG" || ups["n2"] != "direct-1" || ups["n3"] != "" {
		t.Fatalf("unexpected underlying proxies: %v", ups)
	}
}
