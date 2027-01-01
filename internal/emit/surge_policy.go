package emit

import (
	"strings"

	"subconverter/internal/model"
)

type vlessTransportRule struct{ allowNone, allowTLS, allowReality, allowVisionTLS, allowVisionEnc bool }

type surgePolicy struct {
	ver                           model.SurgeVer
	snellV6, httpUpgrade, hy2OBFS bool
	alpn, certName, clientFP, ech bool
	unsupported                   map[model.ProxyType]string
	snellMax                      int
}

var surgeSTAllowed = map[model.ProxyType]bool{model.ProxySS: true, model.ProxyTrojan: true, model.ProxySnell: true, model.ProxyAnyTLS: true}

var ssCipherWhitelist = map[string]bool{
	"2022-blake3-aes-128-gcm": true, "2022-blake3-aes-256-gcm": true, "aes-128-gcm": true, "aes-192-gcm": true,
	"aes-256-gcm": true, "chacha20-ietf-poly1305": true, "xchacha20-ietf-poly1305": true, "aes-128-cfb": true,
	"aes-192-cfb": true, "aes-256-cfb": true, "aes-128-ctr": true, "aes-192-ctr": true, "aes-256-ctr": true,
	"rc4-md5": true, "chacha20-ietf": true, "none": true,
}

var surgeVLESSTransports = map[string]vlessTransportRule{
	"tcp": {true, true, true, true, true}, "ws": {true, true, false, false, true},
	"httpupgrade": {true, true, false, false, true}, "grpc": {false, true, true, false, false}, "xhttp": {true, true, true, false, true},
}

var supportedSurgeTypes = map[model.ProxyType]bool{
	model.ProxySS: true, model.ProxyVMess: true, model.ProxyVLESS: true, model.ProxyTrojan: true, model.ProxySnell: true,
	model.ProxyHTTP: true, model.ProxySOCKS5: true, model.ProxyHysteria2: true, model.ProxyTUIC: true, model.ProxyAnyTLS: true,
	model.ProxyWireGuard: true, model.ProxySSH: true, model.ProxyTrustTunnel: true,
}

var surgePolicies = map[model.SurgeVer]surgePolicy{
	model.SurgeVer5: {
		ver: model.SurgeVer5, snellMax: 5,
		unsupported: map[model.ProxyType]string{
			model.ProxySSR: "ssr_not_supported", model.ProxyHysteria: "hysteria_not_supported", model.ProxyMASQUE: "masque_not_supported",
			model.ProxyTailscale: "tailscale_not_supported", model.ProxyVLESS: "surge5_vless", model.ProxyAnyTLS: "surge5_anytls", model.ProxyTrustTunnel: "surge5_trusttunnel",
		},
	},
	model.SurgeVer6: {
		ver: model.SurgeVer6, snellV6: true, httpUpgrade: true, hy2OBFS: true, alpn: true, certName: true, clientFP: true, ech: true, snellMax: 6,
		unsupported: map[model.ProxyType]string{
			model.ProxySSR: "ssr_not_supported", model.ProxyHysteria: "hysteria_not_supported", model.ProxyMASQUE: "masque_not_supported", model.ProxyTailscale: "tailscale_not_supported",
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
	if r, ok := p.unsupported[t]; ok {
		return r
	}
	return checkReason(condReason{!supportedSurgeTypes[t], "unsupported_protocol"})
}

func (p surgePolicy) wsTransportAllowed(net, unsupportedReason string) (bool, string) {
	switch net {
	case "tcp", "ws":
		return true, ""
	case "httpupgrade":
		if p.httpUpgrade {
			return true, ""
		}
		return false, "surge5_httpupgrade"
	default:
		return false, unsupportedReason
	}
}

func (p surgePolicy) vlessComboAllowed(net string, tlsOn, reality bool, flow, enc string) (bool, string) {
	r, ok := surgeVLESSTransports[net]
	if !ok {
		return false, "vless_transport_unsupported"
	}
	if net == "grpc" && !tlsOn && !reality {
		return false, "vless_grpc_requires_tls"
	}
	secOK := r.allowNone
	if reality {
		secOK = r.allowReality
	} else if tlsOn {
		secOK = r.allowTLS
	}
	if !secOK {
		return false, checkReason(condReason{reality, "vless_reality_transport_unsupported"}, condReason{tlsOn, "vless_tls_transport_unsupported"}, condReason{true, "vless_security_unsupported"})
	}
	hasEnc := enc != "" && !strings.EqualFold(strings.TrimSpace(enc), "none")
	if strings.TrimSpace(flow) != "" && !((tlsOn || reality) && r.allowVisionTLS || hasEnc && r.allowVisionEnc) {
		return false, "vless_vision_unsupported"
	}
	return true, ""
}

func (p surgePolicy) snellAllowed(version int, obfs, mode string) (bool, string) {
	version = max(version, 1)
	if r := checkReason(condReason{version == 6 && !p.snellV6, "surge5_snell_v6"}, condReason{version > p.snellMax, "snell_version_unsupported"}); r != "" {
		return false, r
	}
	switch obfs {
	case "http":
		if version > 5 {
			return false, "snell_obfs_unsupported"
		}
	case "tls":
		if version > 3 {
			return false, "snell_obfs_tls_unsupported"
		}
	case "":
	default:
		return false, "snell_obfs_unsupported"
	}
	if strings.TrimSpace(mode) != "" && version >= 6 {
		if mode != "default" && mode != "unshaped" && mode != "unsafe-raw" {
			return false, "snell_mode_invalid"
		}
	}
	return true, ""
}

func (p surgePolicy) hy2OBFSAllowed(obfs string) (bool, string) {
	if strings.TrimSpace(obfs) == "" || p.hy2OBFS {
		return true, ""
	}
	return false, "surge5_hy2_obfs"
}

func (p surgePolicy) snellModeOutput(version int, mode string) string {
	if mode == "" || version < 6 || !p.snellV6 {
		return ""
	}
	return mode
}
