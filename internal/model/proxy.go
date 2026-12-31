package model

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// Target represents the conversion output target.
type Target string

const (
	TargetMihomo Target = "mihomo"
	TargetSurge  Target = "surge"
	TargetMixed  Target = "mixed"
)

// SurgeVer represents the supported Surge configuration version tier.
type SurgeVer int

const (
	SurgeVer5 SurgeVer = 5
	SurgeVer6 SurgeVer = 6
)

// ProxyType represents a normalized outbound proxy protocol.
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

// BoolPtr allocates a tri-state boolean pointer.
func BoolPtr(v bool) *bool {
	return &v
}

// NormalizeWireGuardKey converts 64-char hex WireGuard keys (including base64-encoded hex)
// into standard 44-char base64 expected by WireGuard and mihomo.
func NormalizeWireGuardKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	compact := strings.TrimRight(strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s), "=")
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(compact)
		if err != nil {
			continue
		}
		if len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b)
		}
		trimmed := strings.TrimSpace(string(b))
		if len(trimmed) == 64 {
			if hb, err := hex.DecodeString(trimmed); err == nil && len(hb) == 32 {
				return base64.StdEncoding.EncodeToString(hb)
			}
		}
		break
	}
	return s
}

// Proxy is the normalized 3-layer intermediate proxy model.
type Proxy struct {
	Type            ProxyType
	Name            string
	Server          string
	Port            int
	UDP             *bool
	TFO             *bool
	UnderlyingProxy string
	IPVersion       string // dual, ipv4, ipv6, ipv4-prefer, ipv6-prefer
	InterfaceName   string
	RoutingMark     int
	SMux            bool
	MPTCP           bool

	TLS       TLSConfig
	Transport TransportConfig

	SS          *SSConfig
	SSR         *SSRConfig
	VMess       *VMessConfig
	VLESS       *VLESSConfig
	Trojan      *TrojanConfig
	Snell       *SnellConfig
	HTTP        *HTTPConfig
	SOCKS5      *SOCKS5Config
	Hysteria2   *Hysteria2Config
	TUIC        *TUICConfig
	AnyTLS      *AnyTLSConfig
	WireGuard   *WireGuardConfig
	SSH         *SSHConfig
	TrustTunnel *TrustTunnelConfig
}

// ValidPort checks if the proxy port is in the legal TCP/UDP port range.
func (p Proxy) ValidPort() bool {
	return p.Port >= 1 && p.Port <= 65535
}

// TLSConfig holds unified TLS and outer obfuscation attributes.
type TLSConfig struct {
	Enabled              bool
	SNI                  string
	DisableSNI           bool
	SkipCertVerify       *bool
	ALPN                 []string
	ClientFingerprint    string
	Fingerprint          string // SHA-256 certificate fingerprint
	ServerCertVerifyName string
	ECH                  *ECHConfig
	Reality              *RealityConfig
	ShadowTLS            *ShadowTLSConfig
	UnsupportedOuterObfs string // e.g. restls, jls, tlsmirror
}

// ECHConfig holds Encrypted Client Hello settings.
type ECHConfig struct {
	Enable bool
	Config string
}

// RealityConfig holds REALITY handshake settings.
type RealityConfig struct {
	PublicKey     string
	ShortID       string
	MLDSA65Verify string
}

// ShadowTLSConfig holds Shadow TLS settings.
type ShadowTLSConfig struct {
	Version   int
	Password  string
	SNI       string
	ExtraOpts map[string]any
}

// TransportConfig holds transport-layer settings.
type TransportConfig struct {
	Network       string // "", "tcp", "ws", "httpupgrade", "grpc", "xhttp", "h2", "http", "mkcp", ...
	Path          string
	Host          string
	Headers       map[string]string
	ServiceName   string
	GRPCMode      string // gun, multi
	GRPCAuthority string
	XHTTPMode     string // auto, packet-up, stream-up, stream-one
	XHTTPHost     string
}

// NormalizedNetwork returns lowercase network name defaulting to "tcp".
func (t TransportConfig) NormalizedNetwork() string {
	n := strings.ToLower(strings.TrimSpace(t.Network))
	if n == "" || n == "raw" {
		return "tcp"
	}
	return n
}

// SSConfig holds Shadowsocks specific fields.
type SSConfig struct {
	Cipher     string
	Password   string
	Plugin     string
	PluginOpts map[string]string
	UDPOverTCP bool
	UDPPort    int
}

// SSRConfig holds ShadowsocksR specific fields.
type SSRConfig struct {
	Cipher        string
	Password      string
	Protocol      string
	ProtocolParam string
	Obfs          string
	ObfsParam     string
}

// VMessConfig holds VMess specific fields.
type VMessConfig struct {
	UUID    string
	AlterID int
	Cipher  string
}

// VLESSConfig holds VLESS specific fields.
type VLESSConfig struct {
	UUID       string
	Flow       string
	Encryption string
}

// TrojanConfig holds Trojan specific fields.
type TrojanConfig struct {
	Password       string
	SSOptsEnabled  bool
	SSOptsMethod   string
	SSOptsPassword string
}

// SnellConfig holds Snell specific fields.
type SnellConfig struct {
	PSK      string
	Version  int
	ObfsMode string // http, tls
	ObfsHost string
	Mode     string // v6: default, unshaped, unsafe-raw
	UserKey  string // v6 mihomo ClientID
}

// HTTPConfig holds HTTP/HTTPS proxy fields.
type HTTPConfig struct {
	Username string
	Password string
	Headers  map[string]string
}

// SOCKS5Config holds SOCKS5/SOCKS5-TLS proxy fields.
type SOCKS5Config struct {
	Username string
	Password string
}

// Hysteria2Config holds Hysteria2 specific fields.
type Hysteria2Config struct {
	Password     string
	Ports        string // comma-separated in intermediate model (e.g. "443,5000-6000")
	HopInterval  string // integer seconds or range like "15-30"
	Up           string
	Down         string
	Obfs         string // salamander, gecko
	ObfsPassword string
	RealmOpts    bool
	ECN          *bool
}

// TUICConfig holds TUIC v4/v5 specific fields.
type TUICConfig struct {
	Version              int // 4 or 5
	Token                string
	UUID                 string
	Password             string
	Ports                string
	HopInterval          string
	CongestionController string
	UDPRelayMode         string
	ReduceRTT            *bool
	HeartbeatInterval    int
	RequestTimeout       int
	ECN                  *bool
}

// AnyTLSConfig holds AnyTLS specific fields.
type AnyTLSConfig struct {
	Password                 string
	Reuse                    *bool
	IdleSessionCheckInterval int
	IdleSessionTimeout       int
	MinIdleSession           int
}

// WireGuardPeer represents a WireGuard peer entry.
type WireGuardPeer struct {
	Server       string
	Port         int
	PublicKey    string
	PreSharedKey string
	AllowedIPs   []string
	Reserved     []int
	KeepAlive    int
}

// WireGuardConfig holds WireGuard specific fields.
type WireGuardConfig struct {
	PrivateKey   string
	SelfIP       string
	SelfIPv6     string
	PublicKey    string
	PreSharedKey string
	AllowedIPs   []string
	Reserved     []int
	MTU          int
	KeepAlive    int
	DNS           []string
	AmneziaWG     bool
	AmneziaWGOpts map[string]any
	Peers         []WireGuardPeer
}

// SSHConfig holds SSH proxy specific fields.
type SSHConfig struct {
	Username             string
	Password             string
	PrivateKey           string
	PrivateKeyPassphrase string
	HostKeys             []string
}

// TrustTunnelConfig holds Trust Tunnel specific fields.
type TrustTunnelConfig struct {
	Username string
	Password string
	QUIC     bool
}
