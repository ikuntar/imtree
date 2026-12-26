package push

import (
	"net"
	"testing"
)

// TestSSRFIPv6TunnelPrefixes 覆盖 C-05:NAT64/6to4 内嵌 IPv4 复用黑名单,
// Teredo/本地 NAT64 与 IPv4 保留段拒绝;公网 NAT64/6to4 仍放行。
func TestSSRFIPv6TunnelPrefixes(t *testing.T) {
	blocked := []string{
		"64:ff9b::a9fe:a9fe", // NAT64 内嵌 169.254.169.254
		"64:ff9b::7f00:1",    // NAT64 内嵌 127.0.0.1
		"64:ff9b::a00:1",     // NAT64 内嵌 10.0.0.1
		"2002:a9fe:a9fe::1",  // 6to4 内嵌 169.254.169.254
		"2002:c0a8:101::1",   // 6to4 内嵌 192.168.1.1
		"2001::1",            // Teredo 整段
		"64:ff9b:1::1",       // 本地 NAT64 整段
		"192.0.0.8",          // IPv4 保留段
		"198.18.0.5",         // 基准测试段
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test ip %q", s)
		}
		if !isBlockedIP(ip) {
			t.Errorf("expected blocked: %s", s)
		}
	}
	allowed := []string{
		"64:ff9b::808:808", // NAT64 内嵌 8.8.8.8(公网)
		"2002:808:808::1",  // 6to4 内嵌 8.8.8.8(公网)
		"2606:4700:4700::1111",
		"8.8.8.8",
	}
	for _, s := range allowed {
		if isBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected allowed: %s", s)
		}
	}
}
