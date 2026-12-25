// httpproxy.go:§5.2 网页消费模型——网关侧 HTTP 七层反向代理。
//
// 形态:浏览器/网页 → 网关 HTTPS `/proxy/<service_id>/<path>` → 服务流(DATA
// 通道)→ 隧道后的节点本地 TCP 服务。网关在此做三件事:鉴权、路由、**流式**
// 透传;HTTP 头可以改写(七层代理职责),但 DATA 载荷仍按 §6.2 哑管道语义原样
// 搬运,不解析内层协议。
//
// 关键设计(拍板):
//  1. 每请求一条服务流,不池化。Transport 关 keep-alive:连接用完即关,绝不
//     跨请求/跨用户复用——否则 B 用户会搭 A 用户已授权的流(越权)。二期若要
//     池化,键必须是 (服务, 用户, 授权版本),不能只按服务。
//  2. 网关自己当流发起端,不伪造客户端会话(那需整套 AUTH/帧循环/设备绑定)。
//     做法:在 streamRouter 里登记一条 client==nil 的绑定,流标签 cliRID=prid=
//     STREAM_OPEN 帧头 RID,提供方腿的 DATA/CLOSE 由 handleData /
//     handleStreamClose 交给 streamConn.sink,开流应答由 routeProviderAck
//     投进 openAck——这是侵入最小的接法(绑定表 + 一个 sink 回调)。
//  3. 授权与 STREAM_OPEN 完全共用 Server.canConnect(owner / grant / 成员),
//     两条入口不会各自漂移。拒绝与「服务不存在」同码同体(404),不泄露服务
//     是否存在。cnf 绑定的 grant 需要设备公钥,而 HTTP 数据面无设备维度,
//     故 devicePubkey 传空 → 绑定类授权一律拒(安全方向,与 HTTP 面一致)。
package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/audit"
	"imtree/internal/frame"
	"imtree/internal/ratelimit"
	"imtree/internal/services"
)

// 代理侧钉死参数(PARAMS 未列;拍板值,二期按实测再调)。
const (
	// proxyPrefix 路由前缀:其后第一段=service_id,其余=转发 path。
	proxyPrefix = "/proxy/"
	// proxyRequestTimeout 单请求总超时(拍板 60s):到期取消上游流并回 504。
	// 注:流式响应(SSE/大文件)在二期改为「空闲超时」,v1 按拍板取总时长。
	proxyRequestTimeout = 60 * time.Second
	// proxyOpenTimeout 开流(等节点 ACK)超时:远小于单请求超时,尽早失败。
	proxyOpenTimeout = 10 * time.Second
	// proxyChunk 上行 DATA 分片,与节点侧 bridgeChunk 对齐(32KiB/帧)。
	proxyChunk = 32 << 10
	// proxyMaxPending 单流下行缓冲上限(4MiB):溢出只收敛本流(reader 报错、
	// 异步关流),绝不在提供方会话读循环上阻塞等待——一个慢 HTTP 客户端不得
	// 拖住整条提供方会话的所有流。
	proxyMaxPending = 4 << 20
)

// 代理侧错误哨兵(不进 HTTP 响应体:响应只给状态码,细节进日志)。
var (
	errProxyNoPlane    = errors.New("httpproxy: 流经平面未装配(服务表/流路由表为 nil)")
	errProxySvcMissing = errors.New("httpproxy: 服务不存在或无连接授权")
	errProxySvcOffline = errors.New("httpproxy: 提供方离线")
	errProxyOpenTimout = errors.New("httpproxy: 开流超时(节点未应答 STREAM_OPEN)")
	errProxyNoToken        = errors.New("httpproxy: 缺少 Bearer 凭证")
	errProxyBadToken       = errors.New("httpproxy: 凭证无效")
	errProxyNoVerifier     = errors.New("httpproxy: 未注入 L2 凭证校验器")
	errProxyTooManyStreams = errors.New("httpproxy: 并发代理流超限")
)

// gwStreamSeq 网关内部拨号的 stream_id 序号(gw-<n>);绑定表随进程生命周期,
// 单调整数即可保证唯一,无需随机。
var gwStreamSeq atomic.Uint64

// ctxKey 请求上下文键(service_id / 剥离前缀后的 path / 已鉴权 principal)。
// ReverseProxy 会把入站请求的 ctx 带到出站请求,DialContext 与 Rewrite 都从
// ctx 取本次请求的目标——共享一个 Transport 也就不会串目标。
type ctxKey int

const (
	ctxKeyService ctxKey = iota
	ctxKeyPath
	ctxKeyPrincipal
	ctxKeyTempShare
)

// HTTPProxy 网关侧 HTTP 七层代理(§5.2)。零值不可用,用 NewHTTPProxy 构造。
type HTTPProxy struct {
	srv            *Server
	verify         func(token string) (string, error) // L2 access token 校验注入
	timeout        time.Duration
	isolatedOrigin bool // true=已部署在独立隔离域;false=同源模式,强制施加 sandbox CSP
	// 横切接线(补线,nil=不启用):/proxy/ 请求限速按操作者(principal)计。
	// 复用 Server 注入的同一 Limiter 实例(档位 KindHTTP,240/min),不新造限速器。
	limiter *ratelimit.Limiter
	rp      *httputil.ReverseProxy
}

// NewHTTPProxy 组装代理:共享 Transport(每请求一条流)+ ReverseProxy。
// srv 需已 SetServices/SetStreams(否则请求一律 503)。
func NewHTTPProxy(srv *Server) *HTTPProxy {
	p := &HTTPProxy{srv: srv, timeout: proxyRequestTimeout}

	tr := &http.Transport{
		// 显式关掉环境代理:网关到服务走的是隧道流,不是公网 HTTP 代理。
		Proxy: nil,
		// 拍板不池化(见文件头)。DisableKeepAlives=true 时 Transport 每次请求
		// 新建连接、用完即关,既保证 per-request 一条流,也杜绝跨用户复用。
		DisableKeepAlives: true,
		MaxIdleConns:      0,
		// 上游是帧流,没有 TLS/握手阶段;留着默认值反而误导,显式归零。
		TLSHandshakeTimeout: 0,
		// 不设响应头超时:真实网页可能慢(上游服务耗时),总时长由请求 ctx
		// (默认 60s)兜住;开流本身另有 proxyOpenTimeout。
		ResponseHeaderTimeout: 0,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			svc, _ := ctx.Value(ctxKeyService).(string)
			if svc == "" {
				svc = addr // 兜底:URL.Host 就是 service_id
			}
			principal, _ := ctx.Value(ctxKeyPrincipal).(string)
			return srv.DialStream(ctx, svc, principal)
		},
	}

	p.rp = &httputil.ReverseProxy{
		Transport: tr,
		// -1 = 每次写后立刻 flush:响应体边到边送,不整体缓冲(SSE/大文件必需)。
		FlushInterval: -1,
		// Rewrite(而非 Director):ReverseProxy 负责剥 hop-by-hop 头,我们再
		// 显式改写目标与安全相关头。
		Rewrite: func(pr *httputil.ProxyRequest) {
			svc, _ := pr.In.Context().Value(ctxKeyService).(string)
			rest, ok := pr.In.Context().Value(ctxKeyPath).(string)
			if !ok || rest == "" {
				rest = "/"
			}
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = svc // 仅作标识;真正拨号看 DialContext 的 ctx
			pr.Out.URL.Path = rest
			pr.Out.URL.RawPath = ""
			pr.Out.Host = svc
			pr.Out.Close = true
			// 网关凭证不进上游服务:Authorization 是网关侧的 L2 access token,
			// 服务侧不该看到,更不能被它拿去冒用。
			pr.Out.Header.Del("Authorization")
			// Cookie 也不下发:网关是跨用户共享的出口,浏览器的站点 Cookie
			// 必须按 Host 隔离,不能让上游服务(或越权服务)读到其他站点的凭证。
			pr.Out.Header.Del("Cookie")
			// 统一 UA:别把浏览器 UA 当网关身份传给下游服务(也不泄露客户端指纹)。
			pr.Out.Header.Set("User-Agent", "imtree-gateway/1")
			pr.SetXForwarded()
		},
		// 响应侧安全隔离:上游服务不能替浏览器种 Cookie、注册根作用域 SW、
		// 清除站点数据或放开 CORS;同源模式下强制施加 sandbox CSP(不透明源且禁脚本)。
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			resp.Header.Del("Service-Worker-Allowed")
			resp.Header.Del("Clear-Site-Data")
			resp.Header.Del("Link")
			resp.Header.Del("Access-Control-Allow-Origin")
			resp.Header.Del("Access-Control-Allow-Credentials")
			resp.Header.Set("X-Content-Type-Options", "nosniff")
			resp.Header.Set("Referrer-Policy", "no-referrer")
			resp.Header.Set("X-Frame-Options", "DENY")
			resp.Header.Set("Cross-Origin-Opener-Policy", "same-origin")
			resp.Header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
			if !p.isolatedOrigin {
				resp.Header.Set("Content-Security-Policy",
					"sandbox; default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			status := http.StatusBadGateway
			switch {
			case errors.Is(err, errProxySvcMissing):
				status = http.StatusNotFound
			case errors.Is(err, errProxyTooManyStreams):
				status = http.StatusTooManyRequests
			case errors.Is(err, context.DeadlineExceeded):
				status = http.StatusGatewayTimeout
			}
			log.Printf("httpproxy: %s %s: %v", r.Method, r.URL.Path, err)
			writeProxyStatus(w, status)
		},
	}
	return p
}

// SetTokenVerifier 注入 L2 access token 校验(装配期):token → principal
// ("user:<id>",与 services.Entry.Owner 同形态)。未注入时代理 fail-closed 503。
func (p *HTTPProxy) SetTokenVerifier(f func(token string) (string, error)) { p.verify = f }

// SetIsolatedOrigin 标记 /proxy/ 是否部署在与主站/API 彻底隔离的独立 Origin。
// 未启用隔离域(false)时,ModifyResponse 强制施加 sandbox CSP。
func (p *HTTPProxy) SetIsolatedOrigin(v bool) { p.isolatedOrigin = v }

// SetLimiter 注入请求限速器(装配期;nil=不启用)。与 Server/files/adminapi
// 共用同一 *ratelimit.Limiter 实例:按 principal(操作者)计 KindHTTP 档。
func (p *HTTPProxy) SetLimiter(l *ratelimit.Limiter) { p.limiter = l }

// SetTimeout 覆盖单请求总超时(测试/运维;<=0 表示保持默认)。
func (p *HTTPProxy) SetTimeout(d time.Duration) {
	if d > 0 {
		p.timeout = d
	}
}

// Handler 返回可挂到 mux 的 http.Handler(挂载:mux.Handle("/proxy/", h))。
func (p *HTTPProxy) Handler() http.Handler { return http.HandlerFunc(p.serveHTTP) }

// serveHTTP 鉴权 → 路由解析 → 授权 → 交给 ReverseProxy 流式转发。
// 顺序刻意为「先 404 后 502」:未授权者看不到服务是否在线。
func (p *HTTPProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if p.srv == nil || p.srv.services == nil || p.srv.streams == nil {
		writeProxyStatus(w, http.StatusServiceUnavailable)
		return
	}
	// 禁止在代理路径下加载/注册 Service Worker 或 Shared Worker(防持久化源级劫持)。
	if r.Header.Get("Service-Worker") != "" {
		writeProxyStatus(w, http.StatusForbidden)
		return
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest"))) {
	case "serviceworker", "sharedworker":
		writeProxyStatus(w, http.StatusForbidden)
		return
	}
	if p.verify == nil && (p.srv == nil || p.srv.temp == nil) { // 未装配凭证校验:拒绝服务而不是裸奔
		log.Printf("httpproxy: 未注入 VerifyAccess 接线,拒绝 %s %s", r.Method, r.URL.Path)
		writeProxyStatus(w, http.StatusServiceUnavailable)
		return
	}

	// 临时访客 cookie 分支：无 Authorization 时按每 share 唯一 cookie 名查
	// temp_sessions；cookie 值只是不透明 token，服务端按值查，绝不按名字推断服务。
	svc, rest, ok := splitProxyPath(r.URL.Path)
	if !ok || !validProxyRawPath(r) {
		writeProxyStatus(w, http.StatusNotFound)
		return
	}
	var (
		principal  string
		tempShare  string
		authErr    error
		isTempAuth bool
	)
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		principal, authErr = p.principal(r)
	} else if p.srv.temp != nil {
		for _, c := range r.Cookies() {
			sid, ok := tempCookieShareID(c.Name)
			if !ok || c.Value == "" {
				continue
			}
			e, ok := p.srv.LookupBrowserSession(r.Context(), c.Value, svc)
			if ok && e.ShareID == sid {
				principal = "agent:tmp-browser-" + e.ShareID
				tempShare = e.ShareID
				isTempAuth = true
				break
			}
		}
		if !isTempAuth {
			authErr = errProxyNoToken
		}
	} else {
		authErr = errProxyNoToken
	}
	if authErr != nil || principal == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="imtree"`)
		writeProxyStatus(w, http.StatusUnauthorized)
		return
	}

	// 限速闸(补线):按操作者取令牌,超限回 429 + Retry-After(秒,向上取整)。
	// 位置在鉴权之后、路由/授权判定之前:既不给匿名探测者消耗他人配额的机会,
	// 也不泄露服务是否存在(429 与 404 是两回事,但都不含服务信息)。
	if p.limiter != nil {
		if ok, afterMs := p.limiter.Allow(ratelimit.KindHTTP, principal); !ok {
			secs := (afterMs + 999) / 1000
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
			writeProxyStatus(w, http.StatusTooManyRequests)
			return
		}
	}

	// 服务存在性 + 连接授权:与 STREAM_OPEN 同一判定(owner / grant / 成员)。
	// 两者失败一律 404,响应体同为 "Not Found"——不泄露服务是否存在。
	ent, found := p.srv.services.Lookup(svc)
	if !found || (!isTempAuth && !p.srv.canConnect(principal, "", ent)) {
		writeProxyStatus(w, http.StatusNotFound)
		return
	}
	// 只有 http/ws 服务流能承载七层 HTTP 转发; UDP 伪连接桥/其他协议类型
	// 明确 502(而不是让浏览器等超时)。临时分享只允许 http（WebDAV 即 http）。
	if ent.Proto != "http" && ent.Proto != "ws" {
		writeProxyStatus(w, http.StatusBadGateway)
		return
	}
	if isTempAuth && ent.Proto != "http" {
		writeProxyStatus(w, http.StatusBadGateway)
		return
	}
	if !provAlive(ent) {
		writeProxyStatus(w, http.StatusBadGateway)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.timeout)
	defer cancel()
	ctx = context.WithValue(ctx, ctxKeyService, svc)
	ctx = context.WithValue(ctx, ctxKeyPath, rest)
	ctx = context.WithValue(ctx, ctxKeyPrincipal, principal)
	if tempShare != "" {
		ctx = context.WithValue(ctx, ctxKeyTempShare, tempShare)
	}
	p.rp.ServeHTTP(w, r.WithContext(ctx))
}

// principal 取 Bearer L2 凭证并校验,返回 principal。
// 失败一律 401(不区分缺凭证/错凭证,避免给探测者额外信息)。
func (p *HTTPProxy) principal(r *http.Request) (string, error) {
	if p.verify == nil {
		return "", errProxyNoVerifier
	}
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", errProxyNoToken
	}
	tok := strings.TrimSpace(h[len(prefix):])
	if tok == "" {
		return "", errProxyNoToken
	}
	principal, err := p.verify(tok)
	if err != nil || principal == "" {
		return "", errProxyBadToken
	}
	return principal, nil
}

// validProxyRawPath 拒绝编码分隔符/点段等非规范形态（根路径逃逸防护）。
func validProxyRawPath(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	esc := r.URL.EscapedPath()
	low := strings.ToLower(esc)
	for _, bad := range []string{"%2f", "%5c", "%2e", "\\", "\x00"} {
		if strings.Contains(low, bad) {
			return false
		}
	}
	return true
}

// splitProxyPath 把 /proxy/<service_id>/<path> 拆成 (service_id, "/path")。
// 严格规范：service_id 只允许 [A-Za-z0-9][A-Za-z0-9:._-]*；禁止 '.'/'..' 段、
// 空段（//）、反斜杠、NUL、控制字符；不接受越出服务根的路径。
func splitProxyPath(p string) (svc, rest string, ok bool) {
	if !strings.HasPrefix(p, proxyPrefix) || strings.ContainsAny(p, "\\\x00") {
		return "", "", false
	}
	low := strings.ToLower(p)
	if strings.Contains(low, "%2e") || strings.Contains(low, "%2f") || strings.Contains(low, "%5c") {
		return "", "", false
	}
	tail := strings.TrimPrefix(p, proxyPrefix)
	if tail == "" {
		return "", "", false
	}
	svc, rest = tail, "/"
	if i := strings.IndexByte(tail, '/'); i >= 0 {
		svc, rest = tail[:i], tail[i:]
	}
	if !validProxyServiceID(svc) {
		return "", "", false
	}
	if rest == "" {
		rest = "/"
	}
	if !strings.HasPrefix(rest, "/") {
		return "", "", false
	}
	// 逐段检查：禁止 . / ..、空段（//）；允许末尾单个 '/'。
	body := strings.TrimPrefix(rest, "/")
	if strings.Contains(body, "//") {
		return "", "", false
	}
	if body != "" {
		trimmed := strings.TrimSuffix(body, "/")
		for _, seg := range strings.Split(trimmed, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", "", false
			}
			for _, c := range seg {
				if c < 0x20 || c == 0x7f {
					return "", "", false
				}
			}
		}
	}
	return svc, rest, true
}

func validProxyServiceID(s string) bool {
	if s == "" || len(s) > 200 || s == "." || s == ".." || strings.Contains(s, "..") {
		return false
	}
	for i, c := range s {
		if i == 0 {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				return false
			}
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == ':' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// writeProxyStatus 写状态码(响应体只给标准短语,不泄露内部原因)。
func writeProxyStatus(w http.ResponseWriter, status int) {
	http.Error(w, http.StatusText(status), status)
}

// provAlive 提供方在线判定(nil Alive=句柄未装配,按离线处理)。
func provAlive(ent *services.Entry) bool {
	return ent != nil && ent.Provider.Alive != nil && ent.Provider.Alive()
}

// ---------------------------------------------------------------- 流式拨号

// DialStream 以网关自身为发起端,对 serviceID 开一条服务流,返回 net.Conn 语义
// 的字节管道(DATA 载荷 ↔ Read/Write)。授权判定与 STREAM_OPEN 共用
// Server.canConnect;不存在/无授权统一 errProxySvcMissing(调用方映射 404)。
//
// 实现要点:不伪造客户端会话,直接登记 client==nil 的绑定(见文件头 2.)。
func (srv *Server) DialStream(ctx context.Context, serviceID, principal string) (net.Conn, error) {
	if srv == nil || srv.services == nil || srv.streams == nil {
		return nil, errProxyNoPlane
	}
	ent, found := srv.services.Lookup(serviceID)
	if !found {
		return nil, errProxySvcMissing
	}
	// devicePubkey 空:HTTP 数据面无设备维度,cnf 绑定类 grant 因此不放行。
	// 临时 cookie 会话已由 LookupBrowserSession 校验，ctxKeyTempShare 非空时
	// 不再走 grants/owner 判定（访客不写 grants）。
	tempShare, _ := ctx.Value(ctxKeyTempShare).(string)
	if tempShare == "" && !srv.canConnect(principal, "", ent) {
		return nil, errProxySvcMissing
	}
	if !provAlive(ent) {
		return nil, errProxySvcOffline
	}
	if ent.Provider.Send == nil { // 句柄未装配(空注册):按离线处理
		return nil, errProxySvcOffline
	}
	ps, _ := ent.Provider.Ref.(*Session)
	if ps == nil {
		return nil, errProxySvcOffline // 非会话化提供方无法承载帧流
	}
	if !srv.streams.acquireProxySlot(principal) {
		return nil, errProxyTooManyStreams
	}
	prid := srv.streams.nextProvRID(ps)
	if prid == 0 {
		srv.streams.releaseProxySlot(principal)
		return nil, errProxySvcOffline
	}

	sid := fmt.Sprintf("gw-%d", gwStreamSeq.Add(1))
	shareID := tempShare
	readCtx, readCancel := context.WithCancel(context.Background())
	c := &streamConn{
		srv: srv, sid: sid, prid: prid, provider: ent.Provider,
		principal: principal, readCtx: readCtx, readCancel: readCancel,
		notify: make(chan struct{}), done: make(chan struct{}),
	}
	ack := make(chan *frame.Frame, 1)
	srv.streams.bind(&streamBinding{
		streamID: sid, provStreamID: sid, serviceID: serviceID, client: nil, provider: ent.Provider,
		cliRID: prid, provRID: prid, sink: c.deliver, openAck: ack, shareID: shareID,
		proxySlotOwner: principal,
	})
	svc := serviceID
	ent.Provider.Send(frame.MustJSONFrame(frame.TypeStreamOpen, prid, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc, ProtoHint: "tcp",
	}))

	timer := time.NewTimer(proxyOpenTimeout)
	defer timer.Stop()
	select {
	case f := <-ack:
		if f.Type == frame.TypeErr {
			c.Close() // 解绑 + 通知节点关流(节点侧幂等)
			return nil, fmt.Errorf("httpproxy: 节点拒绝开流 %s(%s)", errCodeOf(f), serviceID)
		}
		// 审计(Q9:stream_open 属必录集)。HTTP 七层代理每请求开一条流,与帧面
		// STREAM_OPEN 共用词表;detail 标注来源便于区分(不含请求路径/载荷)。
		detail := `{"via":"http_proxy"}`
		if shareID != "" {
			detail = fmt.Sprintf(`{"via":"temp_forward","share_id":%q}`, shareID)
		}
		srv.auditEvent(principal, audit.ActionStreamOpen, serviceID, detail, true)
		return c, nil
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	case <-timer.C:
		c.Close()
		return nil, errProxyOpenTimout
	}
}

// errCodeOf 从 ERR 帧载荷取 §7 码(解析失败给空串,只用于日志/错误串)。
func errCodeOf(f *frame.Frame) string {
	if f == nil {
		return ""
	}
	var p frame.ErrPayload
	if err := f.DecodeJSON(&p); err != nil || p.Code == nil {
		return ""
	}
	return *p.Code
}

// streamConn 一条服务流的 net.Conn 门面:Read 从下行缓冲取字节,Write 切成
// 32KiB DATA 帧发给提供方,Close 通知节点关流并摘绑定。
//
// 背压与缓冲:下行字节进 buf(上限 proxyMaxPending)。超限时 deliver 立即给
// reader 置错并异步关流,绝不阻塞提供方会话读循环——该循环为同一节点的全部
// 流共用,阻塞一条慢流会拖死其余流。真正的流级信用窗口留待协议 v1.1。
type streamConn struct {
	srv       *Server
	sid       string // stream_id(CLOSE 定位用)
	prid      uint32 // 提供方腿流标签(STREAM_OPEN/CLOSE 帧头 RID)
	provider  services.Provider
	principal string // 带宽计费主体(user:<id>；HTTP 面由 Bearer 校验给出)
	// readCtx 随 Close 取消:Read 里向 bwlimit 申请配额时据此立即退出,
	// 不让已关闭的 HTTP 流继续占用令牌/goroutine(D-4 消费端限速)。
	readCtx    context.Context
	readCancel context.CancelFunc

	mu     sync.Mutex
	buf    []byte
	eof    bool
	rerr   error // 对端以 error_code 关流时的错误(否则 EOF)
	rdl    time.Time
	wdl    time.Time
	notify chan struct{} // 状态变更广播:关闭后立刻替换(经典 broadcast)
	done   chan struct{} // Close 后关闭

	wmu  sync.Mutex // 串行化 Write:一帧一帧顺序写,不交织
	once sync.Once
}

// Read 实现 net.Conn。
func (c *streamConn) Read(p []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.buf) > 0 {
			n := copy(p, c.buf)
			c.buf = c.buf[n:]
			if len(c.buf) == 0 {
				c.buf = nil
			}
			c.broadcastLocked() // 唤醒可能因缓冲上限阻塞的 deliver
			c.mu.Unlock()
			// D-4 消费端限速:下行字节在这里(HTTP 客户端读取侧)付费,不在
			// 提供方会话读循环(deliver)上阻塞。Close 取消 readCtx 立即返回。
			if n > 0 && c.srv != nil && c.srv.bw != nil {
				if err := c.srv.bw.Wait(c.readCtx, c.sid, c.principal, int64(n)); err != nil {
					return 0, err
				}
			}
			return n, nil
		}
		if c.eof {
			err := c.rerr
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		ch, dl := c.notify, c.rdl
		c.mu.Unlock()
		if err := c.wait(ch, dl); err != nil {
			return 0, err
		}
	}
}

// Write 实现 net.Conn:按 proxyChunk 切片,每片一帧 DATA(帧头 RID=prid)。
// 注意:提供方会话发送队列超限会触发其断连(registry.go 队列上限语义),
// 随后 UnbindSession 会给本连接投 CLOSE,读侧报错,不会静默成功到底。
func (c *streamConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	c.mu.Lock()
	wdl := c.wdl
	c.mu.Unlock()
	if !wdl.IsZero() && time.Now().After(wdl) {
		return 0, os.ErrDeadlineExceeded
	}
	total := 0
	for total < len(p) {
		n := len(p) - total
		if n > proxyChunk {
			n = proxyChunk
		}
		chunk := make([]byte, n)
		copy(chunk, p[total:total+n])
		if c.provider.Send == nil { // 句柄未装配:按上游不可用处理
			return total, fmt.Errorf("httpproxy: 服务 %s 缺发送句柄", c.sid)
		}
		c.provider.Send(frame.NewDataFrame(c.prid, chunk))
		total += n
	}
	return total, nil
}

// Close 实现 net.Conn(幂等):唤醒读者 → 若绑定仍在,通知节点关流并解绑。
// 每请求一条流(不池化),故 Close 就是流的生命周期终点。
func (c *streamConn) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.eof = true
		c.broadcastLocked()
		c.mu.Unlock()
		if c.readCancel != nil {
			c.readCancel()
		}
		close(c.done)

		if c.srv == nil || c.srv.streams == nil {
			return
		}
		if b, ok := c.srv.streams.binding(c.sid); ok && b.client == nil {
			sid := c.sid
			if c.provider.Send != nil {
				c.provider.Send(frame.MustJSONFrame(frame.TypeClose, c.prid, frame.ClosePayload{
					StreamID: &sid, Reason: "proxy_done",
				}))
			}
			c.srv.streams.unbind(c.sid)
		}
	})
	return nil
}

// LocalAddr / RemoteAddr 实现 net.Conn(帧流无真实地址,给可读标识)。
func (c *streamConn) LocalAddr() net.Addr  { return streamAddr("stream:gateway") }
func (c *streamConn) RemoteAddr() net.Addr { return streamAddr("stream:" + c.sid) }

// SetDeadline / SetReadDeadline / SetWriteDeadline 实现 net.Conn。
// http.Transport 会设这些截止期(如 ResponseHeaderTimeout);它们在这里只影响
// 等待语义,不改变流本身。
func (c *streamConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl, c.wdl = t, t
	c.broadcastLocked()
	c.mu.Unlock()
	return nil
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdl = t
	c.broadcastLocked()
	c.mu.Unlock()
	return nil
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdl = t
	c.mu.Unlock()
	return nil
}

// deliver 是绑定 sink:提供方腿的 DATA/CLOSE 落到这里(在提供方会话读循环
// 上调用,见 handleData / handleStreamClose)。
func (c *streamConn) deliver(f *frame.Frame) {
	if f == nil {
		return
	}
	switch f.Type {
	case frame.TypeData:
		if len(f.Payload) == 0 {
			return
		}
		c.mu.Lock()
		if c.eof { // 已收敛:多余字节丢弃(流已结束)
			c.mu.Unlock()
			return
		}
		if len(c.buf)+len(f.Payload) > proxyMaxPending {
			c.rerr = errors.New("api: proxy stream backpressure overflow")
			c.eof = true
			c.broadcastLocked()
			c.mu.Unlock()
			// 异步关流:本函数运行在提供方会话读循环上,同步 Close 会发 CLOSE
			// 帧/摘绑定,禁止在此栈内阻塞或重入路由表。
			go func() { _ = c.Close() }()
			return
		}
		c.buf = append(c.buf, f.Payload...)
		c.broadcastLocked()
		c.mu.Unlock()
	case frame.TypeClose:
		var p frame.ClosePayload
		_ = f.DecodeJSON(&p)
		c.mu.Lock()
		c.eof = true
		if p.ErrorCode != "" {
			c.rerr = fmt.Errorf("httpproxy: 上游关流 %s %s", p.ErrorCode, p.Reason)
		}
		c.broadcastLocked()
		c.mu.Unlock()
	}
}

// wait 等待状态变更或读截止期。dl 为零值表示无读截止期。
func (c *streamConn) wait(ch chan struct{}, dl time.Time) error {
	if dl.IsZero() {
		select {
		case <-ch:
			return nil
		case <-c.done:
			return net.ErrClosed
		}
	}
	t := time.NewTimer(time.Until(dl))
	defer t.Stop()
	select {
	case <-ch:
		return nil
	case <-c.done:
		return net.ErrClosed
	case <-t.C:
		return os.ErrDeadlineExceeded
	}
}

// broadcastLocked 唤醒所有等待者(调用方持 c.mu):关闭当前 notify 并换新。
func (c *streamConn) broadcastLocked() {
	close(c.notify)
	c.notify = make(chan struct{})
}

// streamAddr 帧流的假地址(满足 net.Addr;日志/错误串可读)。
type streamAddr string

func (a streamAddr) Network() string { return "imtree-stream" }
func (a streamAddr) String() string  { return string(a) }
