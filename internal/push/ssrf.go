// ssrf.go:推送出站请求的 SSRF 防护 HTTP 客户端。
// 拒绝非 HTTPS、重定向及私有/回环/链路本地/CGNAT/云元数据地址。
package push

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SSRFOptions 控制允许的例外(默认全部最严)。
type SSRFOptions struct {
	Timeout           time.Duration
	AllowedHosts      []string
	AllowPrivateHosts bool // 仅内网部署或单元测试显式开启
	AllowInsecureHTTP bool // 仅单元测试显式开启
}

// ValidateEndpoint 校验订阅 endpoint 的 URL 语法与协议。
func ValidateEndpoint(raw string, opts SSRFOptions) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("endpoint URL 无效: %w", err)
	}
	if u.Host == "" || u.User != nil {
		return nil, errors.New("endpoint 必须包含合法主机且禁止 userinfo")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !opts.AllowInsecureHTTP {
			return nil, errors.New("endpoint 必须使用 https://")
		}
	default:
		return nil, fmt.Errorf("endpoint 协议 %q 不受支持", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, errors.New("endpoint 必须包含非空主机名")
	}
	if !opts.AllowPrivateHosts && !hostAllowed(host, opts.AllowedHosts) {
		if ip := net.ParseIP(host); ip != nil && isBlockedIP(ip) {
			return nil, errors.New("endpoint 指向内网或保留地址，已拒绝")
		}
		if host == "localhost" || strings.HasSuffix(host, ".local") {
			return nil, errors.New("endpoint 不允许指向本地主机")
		}
	}
	return u, nil
}

func hostAllowed(host string, allow []string) bool {
	for _, a := range allow {
		if strings.EqualFold(strings.TrimSpace(a), host) {
			return true
		}
	}
	return false
}

var (
	blockedCIDRs []*net.IPNet
	// IPv6 转换/隧道前缀(C-05):NAT64 末 32 位、6to4 第 2-5 字节内嵌 IPv4,
	// 提取后复用 IPv4 黑名单;Teredo 与本地 NAT64 整段拒绝。
	nat64WellKnown = &net.IPNet{IP: net.ParseIP("64:ff9b::"), Mask: net.CIDRMask(96, 128)}
	nat64Local     = &net.IPNet{IP: net.ParseIP("64:ff9b:1::"), Mask: net.CIDRMask(48, 128)}
	sixToFour      = &net.IPNet{IP: net.ParseIP("2002::"), Mask: net.CIDRMask(16, 128)}
	teredoTunnel   = &net.IPNet{IP: net.ParseIP("2001::"), Mask: net.CIDRMask(32, 128)}
)

func init() {
	for _, cidr := range []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	} {
		_, n, _ := net.ParseCIDR(cidr)
		blockedCIDRs = append(blockedCIDRs, n)
	}
}

func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, n := range blockedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	if v4 := ip.To4(); v4 == nil && len(ip) == net.IPv6len {
		if teredo := teredoTunnel.Contains(ip); teredo {
			return true
		}
		if nat64Local.Contains(ip) {
			return true
		}
		if nat64WellKnown.Contains(ip) {
			return isBlockedIP(net.IP(ip[12:16]))
		}
		if sixToFour.Contains(ip) {
			return isBlockedIP(net.IP(ip[2:6]))
		}
	}
	return false
}

// NewSafeHTTPClient 构造带 DNS 解析 SSRF 阻断与禁重定向的 http.Client。
func NewSafeHTTPClient(opts SSRFOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: false,
		MaxIdleConns:      32,
		IdleConnTimeout:   30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			allowBypass := opts.AllowPrivateHosts || hostAllowed(strings.ToLower(host), opts.AllowedHosts)
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("push: DNS 未解析到地址")
			}
			for _, ipAddr := range ips {
				if !allowBypass && isBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("push: 拒绝连接内网/保留地址 %s", ipAddr.IP.String())
				}
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
