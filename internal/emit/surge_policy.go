package emit

import (
	"strings"

	"subconverter/internal/model"
)

type vlessTransportRule struct {
	allowed        bool
	allowNone      bool
	allowTLS       bool
	allowReality   bool
	allowVisionTLS bool
	allowVisionEnc bool
}

type snellPolicyRule struct {
	minVersion    int
	maxVersion    int
	allowHTTPOBFS func(v int) bool
	allowTLSOBFS  func(v int) bool
	allowMode     bool
}

type surgePolicy struct {
	ver                        model.SurgeVer
	allowVLESS                 bool
	allowAnyTLS                bool
	allowTrustTunnel           bool
	allowSnellV6               bool
	allowHTTPUpgrade           bool
	allowHy2OBFS               bool
	emitALPN                   bool
	emitCertVerifyName         bool
	emitClientFingerprint      bool
	emitECH                    bool
	unsupportedProtocolReasons map[model.ProxyType]string
	defaultSkipReason          string
	hy2OBFSReason              string
	httpUpgradeReason          string
	snellV6Reason              string
	vlessReason                string
	anyTLSReason               string
	trustTunnelReason          string
	vlessTransports            map[string]vlessTransportRule
	snell                      snellPolicyRule
}

type transportCapability struct {
	httpUpgrade bool
	ws          bool
	tcp         bool
}

var ssCipherWhitelist = map[string]bool{
	"2022-blake3-aes-128-gcm": true,
	"2022-blake3-aes-256-gcm": true,
	"aes-128-gcm":             true,
	"aes-192-gcm":             true,
	"aes-256-gcm":             true,
	"chacha20-ietf-poly1305":  true,
	"xchacha20-ietf-poly1305": true,
	"aes-128-cfb":             true,
	"aes-192-cfb":             true,
	"aes-256-cfb":             true,
	"aes-128-ctr":             true,
	"aes-192-ctr":             true,
	"aes-256-ctr":             true,
	"rc4-md5":                 true,
	"chacha20-ietf":           true,
	"none":                    true,
}

var surgePolicies = map[model.SurgeVer]surgePolicy{
	model.SurgeVer5: {
		ver:                   model.SurgeVer5,
		allowVLESS:            false,
		allowAnyTLS:           false,
		allowTrustTunnel:      false,
		allowSnellV6:          false,
		allowHTTPUpgrade:      false,
		allowHy2OBFS:          false,
		emitALPN:              false,
		emitCertVerifyName:    false,
		emitClientFingerprint: false,
		emitECH:               false,
		unsupportedProtocolReasons: map[model.ProxyType]string{
			model.ProxySSR:         "ssr_not_supported",
			model.ProxyHysteria:    "hysteria_not_supported",
			model.ProxyMASQUE:      "masque_not_supported",
			model.ProxyTailscale:   "tailscale_not_supported",
			model.ProxyVLESS:       "surge5_vless",
			model.ProxyAnyTLS:      "surge5_anytls",
			model.ProxyTrustTunnel: "surge5_trusttunnel",
		},
		defaultSkipReason: "unsupported_protocol",
		hy2OBFSReason:     "surge5_hy2_obfs",
		httpUpgradeReason: "surge5_httpupgrade",
		snellV6Reason:     "surge5_snell_v6",
		vlessReason:       "surge5_vless",
		anyTLSReason:      "surge5_anytls",
		trustTunnelReason: "surge5_trusttunnel",
		vlessTransports: map[string]vlessTransportRule{
			"tcp":         {allowed: true, allowNone: true, allowTLS: true, allowReality: true, allowVisionTLS: true, allowVisionEnc: true},
			"ws":          {allowed: true, allowNone: true, allowTLS: true, allowVisionEnc: true},
			"httpupgrade": {allowed: true, allowNone: true, allowTLS: true, allowVisionEnc: true},
			"grpc":        {allowed: true, allowTLS: true, allowReality: true},
			"xhttp":       {allowed: true, allowNone: true, allowTLS: true, allowReality: true, allowVisionEnc: true},
		},
		snell: snellPolicyRule{
			minVersion: 1,
			maxVersion: 5,
			allowHTTPOBFS: func(v int) bool {
				return v >= 1 && v <= 5
			},
			allowTLSOBFS: func(v int) bool {
				return v >= 1 && v <= 3
			},
			allowMode: false,
		},
	},
	model.SurgeVer6: {
		ver:                   model.SurgeVer6,
		allowVLESS:            true,
		allowAnyTLS:           true,
		allowTrustTunnel:      true,
		allowSnellV6:          true,
		allowHTTPUpgrade:      true,
		allowHy2OBFS:          true,
		emitALPN:              true,
		emitCertVerifyName:    true,
		emitClientFingerprint: true,
		emitECH:               true,
		unsupportedProtocolReasons: map[model.ProxyType]string{
			model.ProxySSR:       "ssr_not_supported",
			model.ProxyHysteria:  "hysteria_not_supported",
			model.ProxyMASQUE:    "masque_not_supported",
			model.ProxyTailscale: "tailscale_not_supported",
		},
		defaultSkipReason: "unsupported_protocol",
		vlessTransports: map[string]vlessTransportRule{
			"tcp":         {allowed: true, allowNone: true, allowTLS: true, allowReality: true, allowVisionTLS: true, allowVisionEnc: true},
			"ws":          {allowed: true, allowNone: true, allowTLS: true, allowVisionEnc: true},
			"httpupgrade": {allowed: true, allowNone: true, allowTLS: true, allowVisionEnc: true},
			"grpc":        {allowed: true, allowTLS: true, allowReality: true},
			"xhttp":       {allowed: true, allowNone: true, allowTLS: true, allowReality: true, allowVisionEnc: true},
		},
		snell: snellPolicyRule{
			minVersion: 1,
			maxVersion: 6,
			allowHTTPOBFS: func(v int) bool {
				return v >= 1 && v <= 5
			},
			allowTLSOBFS: func(v int) bool {
				return v >= 1 && v <= 3
			},
			allowMode: true,
		},
	},
}

func surgePolicyFor(ver model.SurgeVer) surgePolicy {
	if p, ok := surgePolicies[ver]; ok {
		return p
	}
	return surgePolicies[model.SurgeVer6]
}

func (p surgePolicy) protocolSkipReason(t model.ProxyType) string {
	if reason, ok := p.unsupportedProtocolReasons[t]; ok {
		return reason
	}
	if _, known := supportedSurgeTypes[t]; !known {
		return p.defaultSkipReason
	}
	return ""
}

var supportedSurgeTypes = map[model.ProxyType]bool{
	model.ProxySS:          true,
	model.ProxyVMess:       true,
	model.ProxyVLESS:       true,
	model.ProxyTrojan:      true,
	model.ProxySnell:       true,
	model.ProxyHTTP:        true,
	model.ProxySOCKS5:      true,
	model.ProxyHysteria2:   true,
	model.ProxyTUIC:        true,
	model.ProxyAnyTLS:      true,
	model.ProxyWireGuard:   true,
	model.ProxySSH:         true,
	model.ProxyTrustTunnel: true,
}

func (p surgePolicy) transportCapability() transportCapability {
	return transportCapability{
		httpUpgrade: p.allowHTTPUpgrade,
		ws:          true,
		tcp:         true,
	}
}

func (p surgePolicy) vmessTransportAllowed(net string) (bool, string) {
	switch net {
	case "tcp":
		return true, ""
	case "ws":
		return true, ""
	case "httpupgrade":
		if p.transportCapability().httpUpgrade {
			return true, ""
		}
		return false, p.httpUpgradeReason
	default:
		return false, "vmess_transport_unsupported"
	}
}

func (p surgePolicy) trojanTransportAllowed(net string) (bool, string) {
	switch net {
	case "tcp":
		return true, ""
	case "ws":
		return true, ""
	case "httpupgrade":
		if p.transportCapability().httpUpgrade {
			return true, ""
		}
		return false, p.httpUpgradeReason
	default:
		return false, "trojan_transport_unsupported"
	}
}

func (p surgePolicy) vlessComboAllowed(net string, tlsEnabled bool, reality bool, flow string, encryption string) (bool, string) {
	rule, ok := p.vlessTransports[net]
	if !ok || !rule.allowed {
		return false, "vless_transport_unsupported"
	}
	hasEnc := encryption != "" && strings.ToLower(strings.TrimSpace(encryption)) != "none"
	hasVision := strings.TrimSpace(flow) != ""

	if net == "grpc" && !tlsEnabled && !reality {
		return false, "vless_grpc_requires_tls"
	}
	if reality {
		if !rule.allowReality {
			return false, "vless_reality_transport_unsupported"
		}
	} else if tlsEnabled {
		if !rule.allowTLS {
			return false, "vless_tls_transport_unsupported"
		}
	} else if !rule.allowNone {
		return false, "vless_security_unsupported"
	}

	if hasVision {
		visionOK := (tlsEnabled || reality) && rule.allowVisionTLS || hasEnc && rule.allowVisionEnc
		if !visionOK {
			return false, "vless_vision_unsupported"
		}
	}
	return true, ""
}

func (p surgePolicy) snellAllowed(version int, obfs string, mode string) (bool, string) {
	if version == 0 {
		version = 1
	}
	if version == 6 && !p.allowSnellV6 {
		return false, p.snellV6Reason
	}
	if version < p.snell.minVersion || version > p.snell.maxVersion {
		return false, "snell_version_unsupported"
	}
	if obfs != "" {
		switch obfs {
		case "http":
			if !p.snell.allowHTTPOBFS(version) {
				return false, "snell_obfs_unsupported"
			}
		case "tls":
			if !p.snell.allowTLSOBFS(version) {
				return false, "snell_obfs_tls_unsupported"
			}
		default:
			return false, "snell_obfs_unsupported"
		}
	}
	_ = mode
	if strings.TrimSpace(mode) != "" {
		if version >= 6 {
			if !p.snell.allowMode {
				return false, "snell_mode_unsupported"
			}
			switch mode {
			case "default", "unshaped", "unsafe-raw":
			default:
				return false, "snell_mode_invalid"
			}
		}
	}
	return true, ""
}

func (p surgePolicy) hy2OBFSAllowed(obfs string) (bool, string) {
	if strings.TrimSpace(obfs) == "" {
		return true, ""
	}
	if !p.allowHy2OBFS {
		return false, p.hy2OBFSReason
	}
	return true, ""
}

func (p surgePolicy) snellModeOutput(version int, mode string) string {
	if mode == "" || version < 6 || !p.snell.allowMode {
		return ""
	}
	return mode
}
