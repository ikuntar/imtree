// Package transport:帧会话的网络绑定(PROTOCOL §2.1)——把 internal/api 的
// 会话循环(ServeConn)接到真实网络上:裸 TCP 监听 + WebSocket(/ws)升级。
// 帧协议对传输字节级同构:TCP 是连续字节流,WS 按 §2.1 消息边界适配
// (首条二进制消息=transport 握手字节,此后每条二进制消息恰好一帧)。
// 本包只做网络装配,不碰帧语义/分发语义(那是 api/frame 包的职责)。
package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"imtree/internal/api"
	"imtree/internal/ratelimit"
)

// TCPServer 裸 TCP 帧监听:Accept → 每连接 go api.Server.ServeConn。
// 生命周期:Listen(占端口,可选 TLS 包一层)→ Serve(accept 循环,阻塞)→
// Shutdown(关 listener + 掐断在活连接 + 等全部会话收敛,§优雅退出)。
type TCPServer struct {
	apiSrv *api.Server

	// 横切接线(接线③,nil=不启用):accept 时 Allow(KindConn, 远端 IP)。
	limiter *ratelimit.Limiter

	// csl 并发连接上限(MaxConns/PerIPConns;nil=不限)。
	csl *connLimiter

	mu      sync.Mutex
	ln      net.Listener          // 已 Hold 的监听器(tlsCfg 非 nil 时是 tls.NewListener 包装)
	conns   map[net.Conn]struct{} // 在活连接集(Shutdown 时逐个 Close 解锁读循环)
	closed  bool
	accepts sync.WaitGroup // 会话 goroutine 计数
}

// SetLimiter 注入连接限速器(nil=不启用)。仅启动装配期调用。
func (t *TCPServer) SetLimiter(l *ratelimit.Limiter) { t.limiter = l }

// SetConnLimits 设置并发连接上限(全局 max / 每远端 IP perIP;0=不限)。
// 仅启动装配期调用(值来自 config.MaxConns/PerIPConns)。
func (t *TCPServer) SetConnLimits(max, perIP int) { t.csl = newConnLimiter(max, perIP) }

// remoteIP 取远端地址的 IP 部分(net.SplitHostPort 容错裸 IPv6)。
func remoteIP(a net.Addr) string {
	if a == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(a.String()); err == nil {
		return host
	}
	return a.String()
}

// NewTCPServer 建 TCP 帧服务器;apiSrv 为帧会话装配根(api.NewServer 产物)。
func NewTCPServer(apiSrv *api.Server) *TCPServer {
	return &TCPServer{apiSrv: apiSrv, conns: map[net.Conn]struct{}{}}
}

// Listen 占住 addr 并开始监听;tlsCfg 非 nil 时用 tls.NewListener 包一层
// (wss/裸 TLS 帧连接同一条 §2.1 字节流,协商前先跑 TLS 握手,协议层无感)。
// 端口 ":0" 合法(测试),实际地址见 Addr()。
func (t *TCPServer) Listen(addr string, tlsCfg *tls.Config) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("transport: TCP 监听 %s: %w", addr, err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		_ = ln.Close()
		return errors.New("transport: TCPServer 已关闭")
	}
	t.ln = ln
	return nil
}

// Addr 实际监听地址(Listen 之后有效;未 Listen 回 nil)。
func (t *TCPServer) Addr() net.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ln == nil {
		return nil
	}
	return t.ln.Addr()
}

// Serve accept 循环(阻塞);每条连接起独立会话 goroutine,api.Server 负责
// transport 协商(0x49)、帧分发与连接关闭。listener 被 Shutdown 关闭时正常返回。
func (t *TCPServer) Serve() error {
	for {
		conn, err := t.ln.Accept()
		if err != nil {
			t.mu.Lock()
			closed := t.closed
			t.mu.Unlock()
			if closed {
				return nil // Shutdown 的预期退出路径
			}
			return fmt.Errorf("transport: accept: %w", err)
		}
		t.mu.Lock()
		if t.closed { // 极窄竞态:Shutdown 与 accept 之间
			t.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		ip := remoteIP(conn.RemoteAddr())
		// 限速闸(接线③):accept 时 Allow(KindConn, 远端 IP);拒绝=立即关连接,
		// 不发帧(此刻尚未进入协商,任何字节都可能被误当 0x49 流)。
		if t.limiter != nil {
			if ok, _ := t.limiter.Allow(ratelimit.KindConn, ip); !ok {
				t.mu.Unlock()
				_ = conn.Close()
				continue
			}
		}
		// 并发连接上限(MaxConns/PerIPConns):超限立即关连接,不进会话循环。
		if !t.csl.acquire(ip) {
			t.mu.Unlock()
			_ = conn.Close()
			continue
		}
		t.conns[conn] = struct{}{}
		t.mu.Unlock()

		t.accepts.Add(1)
		go func() {
			defer t.accepts.Done()
			defer t.csl.release(ip)
			defer func() {
				t.mu.Lock()
				delete(t.conns, conn)
				t.mu.Unlock()
			}()
			// TLS 握手设置 10s 超时(防慢客户端占住 goroutine / conns 槽位)
			if tc, ok := conn.(*tls.Conn); ok {
				hsCtx, hsCancel := context.WithTimeout(context.Background(), 10*time.Second)
				err := tc.HandshakeContext(hsCtx)
				hsCancel()
				if err != nil {
					_ = conn.Close()
					return
				}
			}
			t.apiSrv.ServeConn(conn) // ServeConn 保证返回前 Close(conn)
		}()
	}
}

// Shutdown 优雅关闭:标记关闭 → 关 listener(断新连接)→ 关全部在活连接
// (解锁阻塞的读循环)→ 等会话 goroutine 收敛。幂等。
func (t *TCPServer) Shutdown() error {
	t.mu.Lock()
	var err error
	if !t.closed {
		t.closed = true
		if t.ln != nil {
			err = t.ln.Close()
		}
		for c := range t.conns {
			_ = c.Close()
		}
	}
	t.mu.Unlock()
	t.accepts.Wait()
	return err
}
