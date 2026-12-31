package emit

import (
	"strings"

	"subconverter/internal/model"
)

type vlessTransportRule struct {
	allowNone      bool
	allowTLS       bool
	allowReality   bool
	allowVisionTLS bool
	allowVisionEnc bool
}

type surgePolicy struct {
	ver                        model.SurgeVer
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
	snellMaxVersion            int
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

var surgeVLESSTransports = map[string]vlessTransportRule{
	"tcp":         {allowNone: true, allowTLS: true, allowReality: true, allowVisionTLS: true, allowVisionEnc: true},
	"ws":          {allowNone: true, allowTLS: true, allowVisionEnc: true},
	"httpupgrade": {allowNone: true, allowTLS: true, allowVisionEnc: true},
	"grpc":        {allowTLS: true, allowReality: true},
	"xhttp":       {allowNone: true, allowTLS: true, allowReality: true, allowVisionEnc: true},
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

var surgePolicies = map[model.SurgeVer]surgePolicy{
	model.SurgeVer5: {
		ver: model.SurgeVer5,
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
		snellMaxVersion:   5,
	},
	model.SurgeVer6: {
		ver:                   model.SurgeVer6,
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
		snellMaxVersion:   6,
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
	if !supportedSurgeTypes[t] {
		return p.defaultSkipReason
	}
	return ""
}

func (p surgePolicy) wsTransportAllowed(net, unsupportedReason string) (bool, string) {
	switch net {
	case "tcp", "ws":
		return true, ""
	case "httpupgrade":
		if p.allowHTTPUpgrade {
			return true, ""
		}
		return false, p.httpUpgradeReason
	default:
		return false, unsupportedReason
	}
}

func (p surgePolicy) vlessComboAllowed(net string, tlsEnabled, reality bool, flow, encryption string) (bool, string) {
	rule, ok := surgeVLESSTransports[net]
	if !ok {
		return false, "vless_transport_unsupported"
	}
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
	if strings.TrimSpace(flow) != "" {
		hasEnc := encryption != "" && !strings.EqualFold(strings.TrimSpace(encryption), "none")
		if !((tlsEnabled || reality) && rule.allowVisionTLS || hasEnc && rule.allowVisionEnc) {
			return false, "vless_vision_unsupported"
		}
	}
	return true, ""
}

func (p surgePolicy) snellAllowed(version int, obfs, mode string) (bool, string) {
	if version == 0 {
		version = 1
	}
	if version == 6 && !p.allowSnellV6 {
		return false, p.snellV6Reason
	}
	if version < 1 || version > p.snellMaxVersion {
		return false, "snell_version_unsupported"
	}
	switch obfs {
	case "":
	case "http":
		if version > 5 {
			return false, "snell_obfs_unsupported"
		}
	case "tls":
		if version > 3 {
			return false, "snell_obfs_tls_unsupported"
		}
	default:
		return false, "snell_obfs_unsupported"
	}
	if strings.TrimSpace(mode) != "" && version >= 6 {
		if !p.allowSnellV6 {
			return false, "snell_mode_unsupported"
		}
		if mode != "default" && mode != "unshaped" && mode != "unsafe-raw" {
			return false, "snell_mode_invalid"
		}
	}
	return true, ""
}

func (p surgePolicy) hy2OBFSAllowed(obfs string) (bool, string) {
	if strings.TrimSpace(obfs) == "" || p.allowHy2OBFS {
		return true, ""
	}
	return false, p.hy2OBFSReason
}

func (p surgePolicy) snellModeOutput(version int, mode string) string {
	if mode == "" || version < 6 || !p.allowSnellV6 {
		return ""
	}
	return mode
}
