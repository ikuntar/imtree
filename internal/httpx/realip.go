package httpx

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// TrustedProxies holds parsed CIDR prefixes for reverse proxies whose
// forwarding headers (X-Forwarded-For, X-Real-IP, X-Forwarded-Proto) are trusted.
// A nil or empty TrustedProxies never trusts forwarding headers.
type TrustedProxies struct {
	nets []netip.Prefix
}

// ParseTrustedProxies parses IP addresses (converted to /32 or /128) and CIDRs.
// An empty list returns (nil, nil), disabling forwarding-header trust.
func ParseTrustedProxies(entries []string) (*TrustedProxies, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	nets := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("httpx: invalid trusted proxy CIDR %q: %w", raw, err)
			}
			// Normalize IPv4-mapped IPv6 prefixes and mask host bits.
			addr := p.Addr()
			if addr.Is4In6() {
				addr = addr.Unmap()
				bits := p.Bits() - 96
				if bits < 0 || bits > 32 {
					return nil, fmt.Errorf("httpx: invalid IPv4-mapped CIDR %q", raw)
				}
				p = netip.PrefixFrom(addr, bits).Masked()
			} else {
				p = p.Masked()
			}
			nets = append(nets, p)
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("httpx: invalid trusted proxy IP %q: %w", raw, err)
		}
		addr = addr.Unmap()
		nets = append(nets, netip.PrefixFrom(addr, addr.BitLen()))
	}
	if len(nets) == 0 {
		return nil, nil
	}
	return &TrustedProxies{nets: nets}, nil
}

// Contains reports whether addr (host:port or bare IP) falls within a trusted proxy range.
func (tp *TrustedProxies) Contains(addr string) bool {
	if tp == nil || len(tp.nets) == 0 {
		return false
	}
	ip, ok := parseAddrHost(addr)
	if !ok {
		return false
	}
	for _, p := range tp.nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientIP extracts the real client IP for rate limiting and audit logging.
// When tp is nil or the direct peer is not trusted, the direct peer host is returned.
// Otherwise X-Forwarded-For is scanned right-to-left, skipping trusted proxy hops,
// falling back to a valid X-Real-IP, then the direct peer host.
func (tp *TrustedProxies) ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	remote := hostPart(r.RemoteAddr)
	if remoteIP, ok := parseAddrHost(r.RemoteAddr); ok {
		remote = remoteIP.String()
	}
	if tp == nil || !tp.Contains(r.RemoteAddr) {
		return remote
	}
	// Walk X-Forwarded-For from right to left across all header lines so a client
	// cannot spoof entries by prepending arbitrary IPs on the left.
	if vals := r.Header.Values("X-Forwarded-For"); len(vals) > 0 {
		var hops []string
		for _, v := range vals {
			for _, part := range strings.Split(v, ",") {
				if p := strings.TrimSpace(part); p != "" {
					hops = append(hops, p)
				}
			}
		}
		for i := len(hops) - 1; i >= 0; i-- {
			ip, ok := parseAddrHost(hops[i])
			if !ok {
				// Stop at malformed token to avoid letting spoofed left entries win.
				break
			}
			if !tp.containsIP(ip) {
				return ip.String()
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip, ok := parseAddrHost(xri); ok && !tp.containsIP(ip) {
			return ip.String()
		}
	}
	return remote
}

// TrustedScheme returns "https" when TLS is active, or the validated
// X-Forwarded-Proto ("http"|"https") only when the direct peer is trusted.
func (tp *TrustedProxies) TrustedScheme(r *http.Request) string {
	if r == nil {
		return "http"
	}
	if r.TLS != nil {
		return "https"
	}
	if tp != nil && tp.Contains(r.RemoteAddr) {
		switch strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))) {
		case "https":
			return "https"
		case "http":
			return "http"
		}
	}
	return "http"
}

func (tp *TrustedProxies) containsIP(ip netip.Addr) bool {
	for _, p := range tp.nets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func hostPart(addr string) string {
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func parseAddrHost(addr string) (netip.Addr, bool) {
	h := strings.TrimSpace(hostPart(addr))
	if h == "" {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}
