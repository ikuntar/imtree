// cors.go:浏览器跨域(HTTP CORS)中间件。
//
// 设计取向:默认不启用(AllowedOrigins 为空 = 零开销直通,不发任何 CORS 头),
// 避免给非浏览器客户端凭空增加响应头;仅在部署配置显式列入白名单后才生效。
// 白名单匹配是逐字精确比较(不 trim、不忽略大小写、不忽略端口),因为 Origin
// 是浏览器给出的规范序列化串,做"宽松匹配"等于扩大信任面。
package httpx

import (
	"bufio"
	"net"
	"net/http"
)

// 预检/暴露头口径:方法集覆盖 PROTOCOL 数据面用到的动词;请求头覆盖鉴权、
// JSON 体、条件下载(If-Match)与分段下载(Range);暴露头让浏览器侧能读到
// 重试/版本/分段信息(Retry-After 用于 429,ETag/Content-Range/Content-Length
// 用于 /files 下载与续传判定)。
const (
	corsAllowMethods  = "GET, POST, PUT, DELETE, OPTIONS"
	corsAllowHeaders  = "Authorization, Content-Type, If-Match, Range, X-QR-Poll-Secret"
	corsExposeHeaders = "Retry-After, ETag, Content-Range, Content-Length"
	corsMaxAge        = "600"
)

// CORS 包装 next:命中白名单的跨域请求补 CORS 响应头,预检请求就地 204。
// allowed 为空时直接返回 next(零开销,不新增任何响应头)。
func CORS(allowed []string, next http.Handler) http.Handler {
	if len(allowed) == 0 {
		return next
	}
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" { // 同源请求或非浏览器客户端
			next.ServeHTTP(rw, r)
			return
		}
		value, ok := allowedOrigin(origin, allowed)

		// 预检:OPTIONS + Access-Control-Request-Method。一律 204 且不落业务
		// 逻辑(必须免鉴权、不打业务日志);未命中则不带任何 CORS 头,由浏览器
		// 自己拒绝。
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			if ok {
				h := rw.Header()
				if value == "*" {
					h.Set("Access-Control-Allow-Origin", "*")
				} else {
					h.Set("Access-Control-Allow-Origin", origin)
					h.Add("Vary", "Origin")
				}
				h.Set("Access-Control-Allow-Methods", corsAllowMethods)
				h.Set("Access-Control-Allow-Headers", corsAllowHeaders)
				h.Set("Access-Control-Max-Age", corsMaxAge)
			}
			rw.WriteHeader(http.StatusNoContent)
			return
		}

		if !ok {
			next.ServeHTTP(rw, r)
			return
		}
		next.ServeHTTP(&corsWriter{ResponseWriter: rw, origin: origin, value: value}, r)
	})
}

// allowedOrigin 判定 origin 是否命中白名单,并给出要回显的
// Access-Control-Allow-Origin 值:全放时固定 "*"(不带凭据语义),
// 精确命中时回显 origin 本身。
func allowedOrigin(origin string, allowed []string) (string, bool) {
	for _, a := range allowed {
		if a == "*" {
			return "*", true
		}
	}
	for _, a := range allowed {
		if a == origin {
			return origin, true
		}
	}
	return "", false
}

// corsWriter 在实际写响应头之前补 CORS 头。底层 Flusher/Hijacker 必须透传:
// /files 下载与 /proxy 是流式响应(Flush),/ws 升级要 Hijack —— 丢掉任一
// 都会让流式响应挂死或升级失败。
type corsWriter struct {
	http.ResponseWriter
	origin string
	value  string
	wrote  bool
}

func (w *corsWriter) apply() {
	if w.wrote {
		return
	}
	w.wrote = true
	h := w.ResponseWriter.Header()
	if w.value == "*" {
		h.Set("Access-Control-Allow-Origin", "*")
	} else {
		h.Set("Access-Control-Allow-Origin", w.origin)
		h.Add("Vary", "Origin") // Add 而非 Set:与上游可能已有的 Vary 合并
	}
	h.Set("Access-Control-Expose-Headers", corsExposeHeaders)
}

func (w *corsWriter) WriteHeader(code int) {
	w.apply()
	w.ResponseWriter.WriteHeader(code)
}

func (w *corsWriter) Write(b []byte) (int, error) {
	w.apply()
	return w.ResponseWriter.Write(b)
}

// Flush 透传流式能力(底层不支持时静默无操作;http.Flusher 无法返回错误)。
func (w *corsWriter) Flush() {
	w.apply()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack 透传连接劫持(/ws 升级必需);底层不支持时回 ErrNotSupported。
func (w *corsWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := w.ResponseWriter.(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

// Unwrap 让 http.NewResponseController 能穿透到真实 ResponseWriter
// (装配侧用 SetWriteDeadline/Flush 时不至于断在包装层)。
func (w *corsWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
