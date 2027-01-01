package clientip

import (
	"net"
	"net/http"
	"net/url"
	"strings"
)

type Resolver struct {
	nets []*net.IPNet
}

func NewResolver(trustedProxies string) *Resolver {
	res := &Resolver{}
	for _, item := range strings.Split(trustedProxies, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(item); err == nil {
			res.nets = append(res.nets, ipnet)
			continue
		}
		if ip := net.ParseIP(item); ip != nil {
			mask := net.CIDRMask(32, 32)
			if ip.To4() == nil {
				mask = net.CIDRMask(128, 128)
			}
			res.nets = append(res.nets, &net.IPNet{IP: ip, Mask: mask})
		}
	}
	return res
}

func canonicalIP(ip net.IP) (net.IP, bool) {
	if ip == nil {
		return nil, false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4, true
	}
	return ip, true
}

func canonicalIPString(s string) (string, bool) {
	c, ok := canonicalIP(net.ParseIP(strings.TrimSpace(s)))
	if !ok {
		return "", false
	}
	return c.String(), true
}

func PeerIP(remoteAddr string) string {
	remoteAddr = strings.TrimSpace(remoteAddr)
	peer := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		peer = host
	}
	if peer == "" {
		return "unknown"
	}
	if s, ok := canonicalIPString(peer); ok {
		return s
	}
	return peer
}

func (res *Resolver) isTrusted(ipStr string) bool {
	if res == nil || len(res.nets) == 0 {
		return false
	}
	ip, ok := canonicalIP(net.ParseIP(strings.TrimSpace(ipStr)))
	if !ok {
		return false
	}
	for _, n := range res.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (res *Resolver) ClientIP(remoteAddr, xff string) string {
	peer := PeerIP(remoteAddr)
	if strings.TrimSpace(xff) == "" || !res.isTrusted(peer) {
		return peer
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		entry := strings.TrimSpace(parts[i])
		canon, ok := canonicalIPString(entry)
		if !ok {
			return peer
		}
		if res.isTrusted(entry) {
			continue
		}
		return canon
	}
	return peer
}

func (res *Resolver) ClientIPFromRequest(r *http.Request) string {
	if r == nil {
		return PeerIP("")
	}
	return res.ClientIP(r.RemoteAddr, strings.Join(r.Header.Values("X-Forwarded-For"), ","))
}

func (res *Resolver) ForwardedHost(r *http.Request) string {
	if r == nil || !res.isTrusted(PeerIP(r.RemoteAddr)) {
		return ""
	}
	xfh := strings.TrimSpace(strings.Join(r.Header.Values("X-Forwarded-Host"), ","))
	if xfh == "" || strings.Contains(xfh, ",") || strings.ContainsAny(xfh, " \t\r\n") {
		return ""
	}
	if u, err := url.Parse("http://" + xfh); err != nil || u.Host != xfh || u.User != nil {
		return ""
	}
	return xfh
}
