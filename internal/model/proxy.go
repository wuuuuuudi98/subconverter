package model

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
)

type Target string

const (
	TargetMihomo       Target = "mihomo"
	TargetSurge        Target = "surge"
	TargetMixed        Target = "mixed"
	TargetLoon         Target = "loon"
	TargetQuanX        Target = "quanx"
	TargetShadowrocket Target = "shadowrocket"
	TargetSingBox      Target = "singbox"
	TargetSurfboard    Target = "surfboard"
)

type SurgeVer int

const (
	SurgeVer5 SurgeVer = 5
	SurgeVer6 SurgeVer = 6
)

type ProxyType string

const (
	ProxySS          ProxyType = "ss"
	ProxySSR         ProxyType = "ssr"
	ProxyVMess       ProxyType = "vmess"
	ProxyVLESS       ProxyType = "vless"
	ProxyTrojan      ProxyType = "trojan"
	ProxySnell       ProxyType = "snell"
	ProxyHTTP        ProxyType = "http"
	ProxySOCKS5      ProxyType = "socks5"
	ProxyHysteria    ProxyType = "hysteria"
	ProxyHysteria2   ProxyType = "hysteria2"
	ProxyTUIC        ProxyType = "tuic"
	ProxyAnyTLS      ProxyType = "anytls"
	ProxyWireGuard   ProxyType = "wireguard"
	ProxySSH         ProxyType = "ssh"
	ProxyTrustTunnel ProxyType = "trusttunnel"
	ProxyMASQUE      ProxyType = "masque"
	ProxyTailscale   ProxyType = "tailscale"
)

func BoolPtr(v bool) *bool { return &v }

// NormalizeWireGuardKeyStrict decodes 32-byte keys from 64-char hex, standard/URL base64,
// or base64-wrapped hex into canonical 44-char padded base64.
func NormalizeWireGuardKeyStrict(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b), true
		}
	}
	var compact strings.Builder
	compact.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			compact.WriteByte(c)
		}
	}
	cs := strings.TrimRight(compact.String(), "=")
	for _, enc := range [2]*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(cs)
		if err != nil {
			continue
		}
		if len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b), true
		}
		if trimmed := strings.TrimSpace(string(b)); len(trimmed) == 64 {
			if hb, err := hex.DecodeString(trimmed); err == nil && len(hb) == 32 {
				return base64.StdEncoding.EncodeToString(hb), true
			}
		}
		break
	}
	return "", false
}

func NormalizeWireGuardKey(raw string) string {
	if norm, ok := NormalizeWireGuardKeyStrict(raw); ok {
		return norm
	}
	return strings.TrimSpace(raw)
}

type Proxy struct {
	Type                ProxyType
	Name, Server        string
	Port                int
	UDP, TFO            *bool
	UnderlyingProxy     string
	UnderlyingDropped   bool
	UnderlyingAmbiguous bool
	SourceID            int
	IPVersion           string
	InterfaceName       string
	RoutingMark         int
	SMux, MPTCP         bool
	TLS                 TLSConfig
	Transport           TransportConfig
	SS                  *SSConfig
	SSR                 *SSRConfig
	VMess               *VMessConfig
	VLESS               *VLESSConfig
	Trojan              *TrojanConfig
	Snell               *SnellConfig
	HTTP                *HTTPConfig
	SOCKS5              *SOCKS5Config
	Hysteria2           *Hysteria2Config
	TUIC                *TUICConfig
	AnyTLS              *AnyTLSConfig
	WireGuard           *WireGuardConfig
	SSH                 *SSHConfig
	TrustTunnel         *TrustTunnelConfig
}

func (p Proxy) ValidPort() bool { return p.Port >= 1 && p.Port <= 65535 }

type TLSConfig struct {
	Enabled, DisableSNI  bool
	SNI                  string
	SkipCertVerify       *bool
	ALPN                 []string
	ClientFingerprint    string
	Fingerprint          string
	ServerCertVerifyName string
	ECH                  *ECHConfig
	Reality              *RealityConfig
	ShadowTLS            *ShadowTLSConfig
	UnsupportedOuterObfs string
}

type ECHConfig struct {
	Enable bool
	Config string
}

type RealityConfig struct {
	PublicKey, ShortID, MLDSA65Verify string
}

type ShadowTLSConfig struct {
	Version   int
	Password  string
	SNI       string
	ExtraOpts map[string]any
}

type TransportConfig struct {
	Network, Path, Host       string
	Headers                   map[string]string
	ServiceName               string
	GRPCMode, GRPCAuthority   string
	XHTTPMode, XHTTPHost      string
}

func (t TransportConfig) NormalizedNetwork() string {
	n := strings.ToLower(strings.TrimSpace(t.Network))
	if n == "" || n == "raw" {
		return "tcp"
	}
	return n
}

type SSConfig struct {
	Cipher, Password, Plugin string
	PluginOpts               map[string]string
	UDPOverTCP               bool
	UDPPort                  int
}

type SSRConfig struct {
	Cipher, Password, Protocol, ProtocolParam, Obfs, ObfsParam string
}

type VMessConfig struct {
	UUID, Cipher string
	AlterID      int
}

type VLESSConfig struct {
	UUID, Flow, Encryption string
}

type TrojanConfig struct {
	Password, SSOptsMethod, SSOptsPassword string
	SSOptsEnabled                          bool
}

type SnellConfig struct {
	PSK, ObfsMode, ObfsHost, Mode, UserKey string
	Version                                int
}

type HTTPConfig struct {
	Username, Password string
	Headers            map[string]string
}

type SOCKS5Config struct {
	Username, Password string
}

type Hysteria2Config struct {
	Password, Ports, HopInterval, Up, Down, Obfs, ObfsPassword string
	RealmOpts                                                  bool
	ECN                                                        *bool
}

type TUICConfig struct {
	Version                                   int
	Token, UUID, Password, Ports, HopInterval string
	CongestionController, UDPRelayMode        string
	ReduceRTT, ECN                            *bool
	HeartbeatInterval, RequestTimeout         int
}

type AnyTLSConfig struct {
	Password                                                          string
	Reuse                                                             *bool
	IdleSessionCheckInterval, IdleSessionTimeout, MinIdleSession      int
}

type WireGuardPeer struct {
	Server, PublicKey, PreSharedKey string
	Port, KeepAlive                 int
	AllowedIPs                      []string
	Reserved                        []int
}

type WireGuardConfig struct {
	PrivateKey, SelfIP, SelfIPv6, PublicKey, PreSharedKey string
	AllowedIPs, DNS                                       []string
	Reserved                                              []int
	MTU, KeepAlive                                        int
	AmneziaWG                                             bool
	AmneziaWGOpts                                         map[string]any
	Peers                                                 []WireGuardPeer
}

type SSHConfig struct {
	Username, Password, PrivateKey, PrivateKeyPassphrase string
	HostKeys                                             []string
}

type TrustTunnelConfig struct {
	Username, Password string
	QUIC               bool
}
