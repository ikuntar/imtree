// node_embedded.go:config.json "node" 节(imtreed 同进程内置资源节点)的归一与校验。
//
// 设计边界(见 docs/DESIGN.md 已决事项「内置资源节点」):
//   - 只能配置节点侧 Things:本机服务地址、共享目录元数据、WebDAV 根/监听、
//     svc_lan_map / svc_binds、资源属主账号(owner;留空=首个活跃 admin);
//     节点身份走本机 CA 签发的节点证书(CN=id),不建用户账号;
//   - 默认只绑回环(WebDAV 也须显式 allow_nonloopback 才放非回环),同局域网直传
//     按服务 opt-in(svc_lan_map 不配=direct_hint=relay);
//   - 节点身份/证书/隧道协议复用 internal/noded 与标准注册路径,不新造旁路。
package config

import (
	"fmt"
	"net"
	"strings"
)

// validateEmbeddedNode 归一化并校验 node 节(未启用时原样跳过)。
// 校验在启动前暴露配置错误(半残配置不得静默降级)。
func validateEmbeddedNode(n *EmbeddedNode) error {
	if n == nil || !n.Enabled {
		return nil
	}
	n.ID = strings.TrimSpace(n.ID)
	if n.ID == "" {
		n.ID = "embedded"
	}
	if err := validateEmbeddedNodeID(n.ID); err != nil {
		return err
	}
	n.Owner = strings.TrimSpace(n.Owner)
	if len(n.Owner) > 128 || strings.ContainsAny(n.Owner, "\r\n\x00") {
		return fmt.Errorf("config: node.owner %q 非法(1..128 字符且不含控制符;填真实账号 id 或用户名)", n.Owner)
	}
	// 服务映射:service_id → 本地 addr:port
	services := make(map[string]string, len(n.Services))
	for rawID, rawAddr := range n.Services {
		id, addr := strings.TrimSpace(rawID), strings.TrimSpace(rawAddr)
		if id == "" {
			return fmt.Errorf("config: node.services 含空服务 id")
		}
		if addr == "" {
			return fmt.Errorf("config: node.services[%q] 的本地地址为空", id)
		}
		if _, dup := services[id]; dup {
			return fmt.Errorf("config: node.services 归一后出现重复服务 id %q", id)
		}
		services[id] = addr
	}
	n.Services = services

	// 直传地址(按服务 opt-in):不配=relay。只校验非空,不强制必须命中 services
	// (node:webdav 这类内置服务在 Start 时才加入,允许在此提前声明)。
	lan := make(map[string]string, len(n.SVCLan))
	for rawID, rawAddr := range n.SVCLan {
		id, addr := strings.TrimSpace(rawID), strings.TrimSpace(rawAddr)
		if id == "" || addr == "" {
			return fmt.Errorf("config: node.svc_lan_map 的键/地址均不能为空")
		}
		lan[id] = addr
	}
	if len(lan) > 0 {
		n.SVCLan = lan
	} else {
		n.SVCLan = nil
	}

	binds := make(map[string]string, len(n.SvcBinds))
	for rawID, rawConv := range n.SvcBinds {
		id, conv := strings.TrimSpace(rawID), strings.TrimSpace(rawConv)
		if id == "" {
			return fmt.Errorf("config: node.svc_binds 含空服务 id")
		}
		if conv == "" {
			continue
		}
		binds[id] = conv
	}
	if len(binds) > 0 {
		n.SvcBinds = binds
	} else {
		n.SvcBinds = nil
	}

	seenShare := make(map[string]bool, len(n.Shares))
	shares := make([]EmbeddedShare, 0, len(n.Shares))
	for i, s := range n.Shares {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			return fmt.Errorf("config: node.shares 第 %d 项 name 为空(挂载发现展示名必填)", i+1)
		}
		if seenShare[name] {
			return fmt.Errorf("config: node.shares 存在重复 name %q", name)
		}
		seenShare[name] = true
		shares = append(shares, EmbeddedShare{
			Name:     name,
			Path:     strings.TrimSpace(s.Path),
			BindConv: strings.TrimSpace(s.BindConv),
		})
	}
	if len(shares) > 0 {
		n.Shares = shares
	} else {
		n.Shares = nil
	}

	if n.WebDAV != nil {
		n.WebDAV.Root = strings.TrimSpace(n.WebDAV.Root)
		if n.WebDAV.Root == "" {
			return fmt.Errorf("config: node.webdav.root 不能为空(不需要内置 WebDAV 请删除 node.webdav)")
		}
		n.WebDAV.Addr = strings.TrimSpace(n.WebDAV.Addr)
		if n.WebDAV.Addr == "" {
			n.WebDAV.Addr = "127.0.0.1:0"
		}
		host, _, err := net.SplitHostPort(n.WebDAV.Addr)
		if err != nil {
			return fmt.Errorf("config: node.webdav.addr %q 非法(须 host:port): %w", n.WebDAV.Addr, err)
		}
		if !nodeHostIsLoopback(host) && !n.WebDAV.AllowNonLoopback {
			return fmt.Errorf("config: node.webdav.addr %q 为非回环地址;WebDAV 服务零鉴权,须显式 allow_nonloopback=true 才允许(安全边界依赖上层流平面)", n.WebDAV.Addr)
		}
	}

	if n.LanRelay != nil {
		n.LanRelay.Listen = strings.TrimSpace(n.LanRelay.Listen)
		n.LanRelay.Advertise = strings.TrimSpace(n.LanRelay.Advertise)
		if n.LanRelay.Enabled {
			if err := validateEmbeddedLanRelay(n.LanRelay); err != nil {
				return err
			}
		}
	}

	if len(n.Services) == 0 && len(n.Shares) == 0 && n.WebDAV == nil {
		return fmt.Errorf("config: node.enabled=true 但未配置 services/shares/webdav.root(至少一项)")
	}
	return nil
}

// validateEmbeddedLanRelay 校验 node.lan_relay(启用时):listen 必填合法,
// advertise 省略可由明确非通配 listen 推导,否则必填;两者均须 host:port
// 且禁空白/控制字符。非回环 listen 本身即 opt-in,无需额外 allow flag。
func validateEmbeddedLanRelay(lr *EmbeddedLanRelay) error {
	if lr.Listen == "" {
		return fmt.Errorf("config: node.lan_relay.enabled=true 但 node.lan_relay.listen 为空(须 host:port)")
	}
	listenHost, listenPort, err := splitEmbeddedHostPort("node.lan_relay.listen", lr.Listen)
	if err != nil {
		return err
	}
	if lr.Advertise == "" {
		if embeddedLanRelayHostWildcard(listenHost) {
			return fmt.Errorf("config: node.lan_relay.advertise 必填(listen %q 的主机为空或通配地址,无法推导)", lr.Listen)
		}
		if embeddedPortZero(listenPort) {
			return fmt.Errorf("config: node.lan_relay.advertise 必填(listen %q 端口为 0,无法推导可拨达地址)", lr.Listen)
		}
		lr.Advertise = lr.Listen
	} else {
		advHost, advPort, err := splitEmbeddedHostPort("node.lan_relay.advertise", lr.Advertise)
		if err != nil {
			return err
		}
		if embeddedLanRelayHostWildcard(advHost) {
			return fmt.Errorf("config: node.lan_relay.advertise %q 的主机为空或通配地址(须可拨达 host:port)", lr.Advertise)
		}
		if embeddedPortZero(advPort) {
			return fmt.Errorf("config: node.lan_relay.advertise %q 端口不能为 0(须可拨达 1..65535)", lr.Advertise)
		}
	}
	return nil
}

func splitEmbeddedHostPort(field, addr string) (host, port string, err error) {
	for _, r := range addr {
		if r <= 0x20 || r == 0x7f {
			return "", "", fmt.Errorf("config: %s %q 非法(禁止空白/控制字符)", field, addr)
		}
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("config: %s %q 非法(须 host:port): %w", field, addr, err)
	}
	if p == "" || !embeddedPortNumeric(p) {
		return "", "", fmt.Errorf("config: %s %q 端口非法(须数字 0..65535)", field, addr)
	}
	return h, p, nil
}

func embeddedPortNumeric(port string) bool {
	if len(port) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n <= 65535
}

func embeddedPortZero(port string) bool {
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n == 0
}

func embeddedLanRelayHostWildcard(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsUnspecified() {
		return true
	}
	return false
}

// validateEmbeddedNodeID:节点 ID 进证书 CN 与 device_id("node:<id>"),限安全字符集。
func validateEmbeddedNodeID(id string) error {
	if id == "" || len(id) > 64 {
		return fmt.Errorf("config: node.id 须为 1..64 字符,实际 %q", id)
	}
	for _, c := range id {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
		default:
			return fmt.Errorf("config: node.id %q 含非法字符 %q(仅允许字母数字与 -_. )", id, c)
		}
	}
	return nil
}

// nodeHostIsLoopback 判定监听 host 是否仅回环(localhost/回环 IP)。
func nodeHostIsLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
