// ws.go:WebSocket 绑定(PROTOCOL §2.1)——/ws 升级路径 + 字节流适配器。
// 线上约定:首条二进制消息 = transport 握手字节(0x49 双向),此后每条二进制
// 消息恰好一帧(含 4B 长度前缀)。适配器把消息边界抹平成 api.Conn
// (io.ReadWriteCloser)连续字节流,帧语义与裸 TCP 零差异;写侧一次 Write =
// 一条二进制消息(api 会话循环每帧恰好一次 WriteFrame→Write,边界天然对齐)。
package transport

import (
	"net"
	"net/http"
	"sync"

	"github.com/gorilla/websocket"

	"imtree/internal/api"
	"imtree/internal/frame"
	"imtree/internal/ratelimit"
)

// WSServer 把 api.Server 的会话循环挂到 HTTP 升级路径上。
// 生命周期:Handler 挂进 main 的 mux;Shutdown 掐断全部在活 WS 连接并等收敛
// (http.Server.Shutdown 不等被 hijack 的连接,必须自己收口)。
type WSServer struct {
	apiSrv   *api.Server
	upgrader websocket.Upgrader

	// 横切接线(接线③,nil=不启用):/ws 入口 Allow(KindConn, 远端 IP)。
	limiter *ratelimit.Limiter

	// csl 并发连接上限(MaxConns/PerIPConns;nil=不限)。
	csl *connLimiter

	mu     sync.Mutex
	conns  map[*websocket.Conn]struct{}
	wg     sync.WaitGroup
	closed bool
}

// SetLimiter 注入连接限速器(nil=不启用)。仅启动装配期调用。
func (w *WSServer) SetLimiter(l *ratelimit.Limiter) { w.limiter = l }

// SetConnLimits 设置并发连接上限(全局 max / 每远端 IP perIP;0=不限)。
// 仅启动装配期调用(值来自 config.MaxConns/PerIPConns)。
func (w *WSServer) SetConnLimits(max, perIP int) { w.csl = newConnLimiter(max, perIP) }

// NewWSServer 建 WS 绑定;P1 开发态 CheckOrigin 全放(浏览器调试友好),
// TODO(P2):按部署形态收紧 Origin 白名单,防跨站 WS 劫持。
func NewWSServer(apiSrv *api.Server) *WSServer {
	return &WSServer{
		apiSrv:   apiSrv,
		upgrader: websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }},
		conns:    map[*websocket.Conn]struct{}{},
	}
}

// Handler /ws 的 http.HandlerFunc:升级 → 注册 → 会话循环(占住 handler
// goroutine 直到连接关闭)→ 摘除。ServeConn 内已完成 0x49 协商与帧分发。
func (w *WSServer) Handler() http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			http.Error(rw, "shutting down", http.StatusServiceUnavailable)
			return
		}
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		// 限速闸(接线③):升级前 Allow(KindConn, 远端 IP);拒绝=不发帧直接拒,
		// 回 429(尚未 hijack,HTTP 层拒绝最接近 TCP 侧"关连接不发帧"语义)。
		if w.limiter != nil {
			if ok, _ := w.limiter.Allow(ratelimit.KindConn, host); !ok {
				http.Error(rw, "too many connections", http.StatusTooManyRequests)
				return
			}
		}
		// 并发连接上限(MaxConns/PerIPConns):超限拒绝升级。
		if !w.csl.acquire(host) {
			http.Error(rw, "too many connections", http.StatusServiceUnavailable)
			return
		}
		defer w.csl.release(host)
		ws, err := w.upgrader.Upgrade(rw, r, nil)
		if err != nil {
			return // Upgrade 已写错误响应
		}
		// 读上限:单帧 16MiB + 长度前缀 + 头部余量(§2.1 超限帧在适配器之上
		// 由 frame.ReadFrame 判 ERR_FRAME_TOO_LARGE;WS 层只防爆内存)。
		ws.SetReadLimit(int64(frame.MaxFrameBytes) + 64)

		w.mu.Lock()
		w.conns[ws] = struct{}{}
		w.mu.Unlock()

		w.wg.Add(1)
		defer w.wg.Done()
		w.apiSrv.ServeConn(newWSConn(ws)) // 返回即会话收敛(内部已 Close)
		w.mu.Lock()
		delete(w.conns, ws)
		w.mu.Unlock()
	}
}

// Shutdown 幂等:标记关闭 → 逐个 Close 在活连接(解锁阻塞读)→ 等 handler 收敛。
func (w *WSServer) Shutdown() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		for c := range w.conns {
			_ = c.Close()
		}
	}
	w.mu.Unlock()
	w.wg.Wait()
	return nil
}
