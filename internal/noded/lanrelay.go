// lanrelay.go:节点 LAN 转发入口(§6.4,opt-in):独立 TLS 1.3 监听,客户端
// 一行 JSON hello 出示云端一次性 ticket;节点经现有节点证书隧道发 LAN_AUTH_REQ
// 请云端核验,核验通过且目标 service 在本地已声明(非 UDP)后才拨本地 TCP,
// 回 {"ok":true}\n 并双向透传裸字节。ticket 明文绝不入日志。
package noded

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	lanRelayHelloTimeout   = 5 * time.Second // TLS 握手+读 hello 行上限
	lanRelayDialTimeout    = 5 * time.Second // 拨本地服务上限
	lanAuthTimeout         = 5 * time.Second // 等云端 LAN_AUTH_RESP 上限
	lanRelayMaxHelloBytes  = 1024            // hello 行字节上限(含换行)
	lanRelayMaxTicketBytes = 256             // ticket 长度上限
	lanRelayReadBufSize    = 4096            // 读缓冲(保留 hello 后残留字节)
)

// lanRelayMaxConns 并发 LAN 连接上限(默认 16;var 仅供包内测试注入)。
var lanRelayMaxConns = 16

// lanHelloPayload 客户端 TLS 握手后首行 JSON。
type lanHelloPayload struct {
	V      int    `json:"v"`
	Ticket string `json:"ticket"`
}

// lanHelloResp 节点回客户端的应答行(ok=true 时仅 {"ok":true})。
type lanHelloResp struct {
	OK        bool   `json:"ok"`
	ServiceID string `json:"service_id,omitempty"`
	Code      string `json:"code,omitempty"`
	Message   string `json:"message,omitempty"`
}

// writeLanHelloResp 写一行 JSON 应答(带 5s 写 deadline;失败即连接收敛)。
func writeLanHelloResp(c net.Conn, ok bool, serviceID, code, message string) error {
	b, err := json.Marshal(lanHelloResp{OK: ok, ServiceID: serviceID, Code: code, Message: message})
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_ = c.SetWriteDeadline(time.Now().Add(lanRelayHelloTimeout))
	_, err = c.Write(b)
	return err
}

// startLANRelay 启动 LAN 转发入口 TLS listener(由 Run 调用一次,跨隧道重连保留)。
// 校验 Advertise/Cert/Key 并加载证书(内存 PEM 优先于路径);失败直接返回错误。返回的 stop 取消 accept
// loop、关闭 listener 并等待退出(幂等)。
func (n *NodeCore) startLANRelay(ctx context.Context) (func(), error) {
	listen := strings.TrimSpace(n.LanRelayListen)
	advertise := strings.TrimSpace(n.LanRelayAdvertise)
	certPath := strings.TrimSpace(n.LanRelayCertPath)
	keyPath := strings.TrimSpace(n.LanRelayKeyPath)
	if listen == "" {
		return nil, errors.New("noded: LAN 转发入口 listen 为空")
	}
	if err := validateLANListenAddr("lan_relay.listen", listen); err != nil {
		return nil, err
	}
	if advertise == "" {
		return nil, errors.New("noded: LAN 转发入口已启用但 advertise 为空(须 host:port)")
	}
	if err := validateLANAdvertiseAddr("lan_relay.advertise", advertise); err != nil {
		return nil, err
	}
	// 证书来源:内存 PEM 优先(LanRelayCertPEM/LanRelayKeyPEM 必须成对);
	// 否则用路径(成对必填或都空;缺一报错)。
	var cert tls.Certificate
	var err error
	pemSet := len(n.LanRelayCertPEM) > 0 || len(n.LanRelayKeyPEM) > 0
	if pemSet {
		if len(n.LanRelayCertPEM) == 0 || len(n.LanRelayKeyPEM) == 0 {
			return nil, errors.New("noded: LAN 转发入口证书/私钥 PEM 必须成对提供")
		}
		cert, err = tls.X509KeyPair(n.LanRelayCertPEM, n.LanRelayKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("noded: 装载 LAN 转发入口证书失败: %w", err)
		}
	} else {
		if certPath == "" && keyPath == "" {
			return nil, errors.New("noded: LAN 转发入口证书/私钥路径不能为空")
		}
		if certPath == "" || keyPath == "" {
			return nil, errors.New("noded: LAN 转发入口证书/私钥路径必须成对提供")
		}
		cert, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("noded: 装载 LAN 转发入口证书失败: %w", err)
		}
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		// 不要求客户端证书:客户端身份由云端签发的一次性 ticket 证明(§6.4)。
	}
	ln, err := tls.Listen("tcp", listen, cfg)
	if err != nil {
		return nil, fmt.Errorf("noded: 启动 LAN 转发入口监听 %q: %w", listen, err)
	}
	n.lanMu.Lock()
	n.lanListener = ln
	n.lanMu.Unlock()

	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	sem := make(chan struct{}, lanRelayMaxConns)
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				if loopCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				n.logger().Warn("noded: LAN 转发入口 accept 失败", "err", err)
				select {
				case <-loopCtx.Done():
					return
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
			select {
			case sem <- struct{}{}:
				go func(c net.Conn) {
					defer func() { <-sem }()
					n.serveLANRelayConn(loopCtx, c)
				}(c)
			default:
				_ = c.Close()
				n.logger().Warn("noded: LAN 转发入口并发连接超限,拒绝", "limit", lanRelayMaxConns)
			}
		}
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			_ = ln.Close()
			n.lanMu.Lock()
			if n.lanListener == ln {
				n.lanListener = nil
			}
			n.lanMu.Unlock()
			<-done
		})
	}
	n.logger().Info("noded: LAN 转发入口已启动", "listen", ln.Addr().String(), "advertise", advertise)
	return stop, nil
}

// serveLANRelayConn 处理一条 LAN 入站连接(hello → 云端核验 → 拨本地 → 双向透传)。
func (n *NodeCore) serveLANRelayConn(ctx context.Context, raw net.Conn) {
	log := n.logger()
	remote := raw.RemoteAddr().String()
	defer raw.Close()

	// ctx 取消/服务停止时关闭连接,解除阻塞读与双向拷贝。
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = raw.Close()
		case <-watchDone:
		}
	}()

	// TLS 握手 + 读 hello 共用 5s deadline。
	_ = raw.SetDeadline(time.Now().Add(lanRelayHelloTimeout))
	if tc, ok := raw.(*tls.Conn); ok {
		if err := tc.HandshakeContext(ctx); err != nil {
			log.Warn("noded: LAN 转发入口 TLS 握手失败", "remote", remote, "err", err)
			return
		}
	}
	// 读缓冲必须贯穿后续上行:客户端可能把首段数据与 hello 粘在一起到达。
	br := bufio.NewReaderSize(raw, lanRelayReadBufSize)
	line, err := br.ReadSlice('\n')
	if err != nil || len(line) > lanRelayMaxHelloBytes {
		_ = writeLanHelloResp(raw, false, "", "ERR_BAD_REQUEST", "hello 行缺失或超长")
		log.Warn("noded: LAN 转发入口 hello 读取失败", "remote", remote)
		return
	}
	var hello lanHelloPayload
	if err := json.Unmarshal(line, &hello); err != nil ||
		hello.V != 1 || strings.TrimSpace(hello.Ticket) == "" ||
		len(hello.Ticket) > lanRelayMaxTicketBytes {
		_ = writeLanHelloResp(raw, false, "", "ERR_BAD_REQUEST", "hello 非法(须 v=1 且 ticket 非空≤256)")
		log.Warn("noded: LAN 转发入口 hello 非法", "remote", remote)
		return
	}
	_ = raw.SetDeadline(time.Time{}) // hello 已读;后续无本地读写超时约束

	// 无活跃云隧道 → ERR_NODE_OFFLINE。
	sess := n.currentLanSession()
	if sess == nil {
		_ = writeLanHelloResp(raw, false, "", "ERR_NODE_OFFLINE", "节点当前无活跃云端隧道")
		log.Warn("noded: LAN 转发入口拒绝:无活跃隧道", "remote", remote)
		return
	}
	resp, err := sess.requestLanAuth(ctx, hello.Ticket)
	if err != nil {
		code := "ERR_INTERNAL"
		if n.currentLanSession() != sess {
			code = "ERR_NODE_OFFLINE"
		}
		_ = writeLanHelloResp(raw, false, "", code, "云端票据核验失败")
		log.Warn("noded: LAN 转发入口票据核验失败", "remote", remote, "code", code, "err", err)
		return
	}
	if resp.OK == nil || !*resp.OK {
		code := strings.TrimSpace(resp.Code)
		if code == "" {
			code = "ERR_LAN_AUTH_DENIED"
		}
		msg := resp.Message
		if msg == "" {
			msg = "票据被拒"
		}
		_ = writeLanHelloResp(raw, false, "", code, msg)
		log.Info("noded: LAN 转发入口票据被云端拒绝", "remote", remote, "code", code)
		return
	}
	serviceID := strings.TrimSpace(resp.ServiceID)
	if serviceID == "" {
		_ = writeLanHelloResp(raw, false, "", "ERR_INTERNAL", "LAN_AUTH_RESP 缺 service_id")
		log.Warn("noded: LAN 转发入口核验应答缺 service_id", "remote", remote)
		return
	}
	localAddr, ok := n.Services[serviceID]
	if !ok || strings.TrimSpace(localAddr) == "" {
		_ = writeLanHelloResp(raw, false, "", "ERR_SVC_NOT_FOUND", "本地未声明服务: "+serviceID)
		log.Info("noded: LAN 转发入口拒绝未声明服务", "service", serviceID, "remote", remote)
		return
	}
	proto := n.SvcProto[serviceID]
	if proto == "" {
		proto = "tcp"
	}
	if proto == "udp" {
		_ = writeLanHelloResp(raw, false, "", "ERR_BAD_REQUEST", "LAN 转发入口不支持 UDP 服务: "+serviceID)
		log.Info("noded: LAN 转发入口拒绝 UDP 服务", "service", serviceID, "remote", remote)
		return
	}
	// 仅允许拨本地已声明服务地址(TCP;http 也按本地 TCP 处理)。
	dialer := &net.Dialer{Timeout: lanRelayDialTimeout}
	local, err := dialer.DialContext(ctx, "tcp", strings.TrimSpace(localAddr))
	if err != nil {
		_ = writeLanHelloResp(raw, false, "", "ERR_INTERNAL", "拨本地服务失败")
		log.Warn("noded: LAN 转发入口拨本地服务失败", "service", serviceID,
			"local", localAddr, "err", err)
		return
	}
	defer local.Close()
	if err := writeLanHelloResp(raw, true, "", "", ""); err != nil {
		log.Warn("noded: LAN 转发入口回 ok 失败", "service", serviceID, "remote", remote, "err", err)
		return
	}
	_ = raw.SetDeadline(time.Time{})
	log.Info("noded: LAN 转发隧道已建立", "service", serviceID, "remote", remote)
	proxyLANRelay(raw, br, local)
	log.Info("noded: LAN 转发隧道已关闭", "service", serviceID, "remote", remote)
}

// proxyLANRelay 双向透传:TLS 客户端(含 br 中 hello 后残留字节)↔ 本地 TCP。
func proxyLANRelay(client net.Conn, clientReader *bufio.Reader, local net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // 客户端 → 本地
		defer wg.Done()
		_, err := io.Copy(local, clientReader)
		if err != nil {
			_ = local.Close() // 客户端异常断开:收敛本地连接
			return
		}
		closeWriteConn(local) // 客户端半关写:让本地服务读完请求后自行收尾
	}()
	go func() { // 本地 → 客户端
		defer wg.Done()
		_, _ = io.Copy(client, local)
		closeWriteConn(client)
		// 本地服务已结束:关闭客户端连接,解除上行阻塞读。
		_ = client.Close()
	}()
	wg.Wait()
}

// closeWriteConn 尽力半关写(TCP/ TLS 均实现 CloseWrite;缺失则退化为 Close)。
func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// setActiveLanSession 发布当前活跃隧道会话(认证/注册完成后调用)。
func (n *NodeCore) setActiveLanSession(s *session) {
	n.lanMu.Lock()
	n.lanSession = s
	n.lanMu.Unlock()
}

// clearActiveLanSession 清理活跃会话指针(仅清理自己,防旧会话误清后任会话)。
func (n *NodeCore) clearActiveLanSession(s *session) {
	n.lanMu.Lock()
	if n.lanSession == s {
		n.lanSession = nil
	}
	n.lanMu.Unlock()
}

// currentLanSession 取当前活跃隧道会话(无=nil)。
func (n *NodeCore) currentLanSession() *session {
	n.lanMu.Lock()
	defer n.lanMu.Unlock()
	return n.lanSession
}

// lanRelayAddr 返回当前 LAN listener 实际绑定地址(仅测试观测;未启用/已关=空)。
func (n *NodeCore) lanRelayAddr() string {
	n.lanMu.Lock()
	defer n.lanMu.Unlock()
	if n.lanListener == nil {
		return ""
	}
	return n.lanListener.Addr().String()
}

// validateLANListenAddr 校验监听 host:port(host 可为空=通配;禁空白/控制符)。
func validateLANListenAddr(field, addr string) error {
	host, port, err := splitLanRelayAddr(addr)
	if err != nil {
		return fmt.Errorf("noded: %s %q 非法: %w", field, addr, err)
	}
	_ = host // listen 允许空 host / 通配地址
	if !lanRelayPortNumeric(port) {
		return fmt.Errorf("noded: %s %q 端口非法(须数字 0..65535)", field, addr)
	}
	return nil
}

// validateLANAdvertiseAddr 校验通告 host:port(主机必填且不得为未指定通配地址)。
func validateLANAdvertiseAddr(field, addr string) error {
	host, port, err := splitLanRelayAddr(addr)
	if err != nil {
		return fmt.Errorf("noded: %s %q 非法: %w", field, addr, err)
	}
	if strings.TrimSpace(host) == "" || lanHostUnspecified(host) {
		return fmt.Errorf("noded: %s %q 主机不能为空或通配地址(须可拨达 host:port)", field, addr)
	}
	if !lanRelayPortNumeric(port) || lanRelayPortZero(port) {
		return fmt.Errorf("noded: %s %q 端口非法(advertise 须 1..65535)", field, addr)
	}
	return nil
}

func lanRelayPortZero(port string) bool {
	n := 0
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
		n = n*10 + int(port[i]-'0')
	}
	return n == 0
}

func splitLanRelayAddr(addr string) (host, port string, err error) {
	if addr == "" {
		return "", "", errors.New("为空")
	}
	for _, r := range addr {
		if r <= 0x20 || r == 0x7f {
			return "", "", errors.New("禁止空白/控制字符")
		}
	}
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("须 host:port: %w", err)
	}
	return h, p, nil
}

func lanRelayPortNumeric(port string) bool {
	if port == "" || len(port) > 5 {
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
	return n >= 0 && n <= 65535
}

func lanHostUnspecified(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return ip.IsUnspecified()
	}
	return false
}
