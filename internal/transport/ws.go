// ws.go:WebSocket 绑定(PROTOCOL §2.1)——/ws 升级路径 + 字节流适配器。
// 线上约定:首条二进制消息 = transport 握手字节(0x49 双向),此后每条二进制
// 消息恰好一帧(含 4B 长度前缀)。适配器把消息边界抹平成 api.Conn
// (io.ReadWriteCloser)连续字节流,帧语义与裸 TCP 零差异;写侧一次 Write =
// 一条二进制消息(api 会话循环每帧恰好一次 WriteFrame→Write,边界天然对齐)。
package transport

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/gorilla/websocket"

	"imtree/internal/api"
	"imtree/internal/frame"
	"imtree/internal/httpx"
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

	// origins 浏览器 Origin 白名单(空=仅放行严格同源或 publicOrigin);装配期 SetOrigins 注入。
	origins []string
	// publicOrigin 可选主站公网 Origin(scheme://host),用于反代场景下同源校验。
	publicOrigin string
	// trustedProxies 可信反代白名单(空=不信任转发头);装配期 SetTrustedProxies 注入。
	trustedProxies *httpx.TrustedProxies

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

// SetOrigins 注入浏览器 Origin 白名单(值来自 config.AllowedOrigins)。
// 仅启动装配期调用(与 SetLimiter 同风格);nil/空 = 不信任任何带 Origin 的
// 升级(见 originAllowed),单个元素 "*" = 全放。
func (w *WSServer) SetOrigins(allowed []string) { w.origins = allowed }

// SetTrustedProxies 注入可信反向代理白名单(仅启动装配期调用)。
func (w *WSServer) SetTrustedProxies(tp *httpx.TrustedProxies) { w.trustedProxies = tp }

// SetPublicURL 注入公网基地址(提取 scheme://host 作同源校验兜底)。
func (w *WSServer) SetPublicURL(raw string) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		w.publicOrigin = ""
		return
	}
	w.publicOrigin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// originAllowed 是当前升级的 Origin 判定(Upgrader.CheckOrigin):
//  1. Origin 为空 → 放行(非浏览器客户端不带该头);
//  2. 白名单为空 → 仅放行严格同源(Origin == effectiveScheme://r.Host 或 == publicOrigin),拒绝跨站升级;
//  3. 白名单含 "*" → 放行;
//  4. 否则要求逐字精确相等(Origin 是浏览器规范序列化,不做宽松匹配)。
func (w *WSServer) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if len(w.origins) == 0 {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		if w.publicOrigin != "" && strings.EqualFold(origin, w.publicOrigin) {
			return true
		}
		reqScheme := "http"
		if r.TLS != nil || (w.trustedProxies != nil && w.trustedProxies.TrustedScheme(r) == "https") {
			reqScheme = "https"
		}
		return strings.EqualFold(u.Scheme, reqScheme) && strings.EqualFold(u.Host, r.Host)
	}
	for _, a := range w.origins {
		if a == "*" {
			return true
		}
	}
	for _, a := range w.origins {
		if a == origin {
			return true
		}
	}
	return false
}

// NewWSServer 建 WS 绑定。CheckOrigin 不再恒 true(旧 P1 开发态全放已收敛):
// 默认拒绝带 Origin 的浏览器升级,配置 allowed_origins 后按白名单放行;
// 无 Origin 的非浏览器客户端照旧放行。
func NewWSServer(apiSrv *api.Server) *WSServer {
	w := &WSServer{
		apiSrv: apiSrv,
		conns:  map[*websocket.Conn]struct{}{},
	}
	w.upgrader = websocket.Upgrader{CheckOrigin: w.originAllowed}
	return w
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
		host := w.trustedProxies.ClientIP(r)
		if host == "" {
			if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				host = h
			} else {
				host = r.RemoteAddr
			}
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
		// 鉴权前读上限收紧为 PreAuthMaxFrameBytes + 头部余量,防未认证大帧撑爆内存;
		// 鉴权通过后由会话层通过 wsConn.SetReadLimit 放宽至 MaxFrameBytes。
		ws.SetReadLimit(int64(frame.PreAuthMaxFrameBytes) + 64)

		w.mu.Lock()
		w.conns[ws] = struct{}{}
		w.mu.Unlock()

		w.wg.Add(1)
		defer w.wg.Done()
		w.apiSrv.ServeConn(newWSConnWithIP(ws, host)) // 返回即会话收敛(内部已 Close)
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
