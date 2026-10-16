// Package sharewebdav 提供本地 WebDAV 服务(RFC 4918 Class 1,无锁)。
//
// 安全边界说明:
//   - 本服务只运行在节点本地,必须绑定回环地址(127.0.0.1 / ::1 / localhost);
//     会话鉴权与 ACL 等真正的访问控制由云端流平面负责。
//   - 路径逃逸由 webdav.Dir 内部净化,本包不得手工拼接文件路径。
package sharewebdav

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/webdav"
)

// readOnlyWhitelist 是只读模式下仍被放行的方法白名单(均为读语义)。
// PUT / MKCOL / DELETE / MOVE / COPY / PROPPATCH / LOCK / UNLOCK 等写方法
// 一律不在白名单内,直接拒 403。
var readOnlyWhitelist = map[string]bool{
	http.MethodGet:     true,
	http.MethodHead:    true,
	http.MethodOptions: true,
	"PROPFIND":         true,
}

// gracefulShutdownTimeout 优雅关闭等待上限。
const gracefulShutdownTimeout = 5 * time.Second

// Server 是最小本地 WebDAV 服务(Class 1:不支持锁)。
type Server struct {
	root     string       // 共享根目录绝对路径
	addr     string       // 监听地址(只允许回环)
	readOnly bool         // 只读开关
	logger   *slog.Logger // 结构化日志

	mu      sync.Mutex   // 保护 httpSrv/bound(供并发 Shutdown/boundAddr 读取)
	httpSrv *http.Server // Run 内部持有,供 Shutdown 使用
	bound   string       // 实际监听地址("127.0.0.1:0" 时端口由内核分配)
}

// New 构造 Server:root 为共享根目录绝对路径,addr 为监听地址(如 "127.0.0.1:8080")。
// 默认读写模式;日志默认丢弃,可用 SetLogger 覆盖。
func New(root, addr string) Server {
	return Server{
		root:   root,
		addr:   addr,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// SetReadOnly 打开/关闭只读模式(需在 Run 之前调用)。
func (s *Server) SetReadOnly(v bool) { s.readOnly = v }

// SetLogger 注入日志器(l 为 nil 时忽略)。
func (s *Server) SetLogger(l *slog.Logger) {
	if l != nil {
		s.logger = l
	}
}

// Handler 构造挂载 x/net/webdav 的 http.Handler。
//
// DAV 能力裁决:本服务只宣告 DAV Class 1(+Range GET + If-Match/ETag),
// 不实现锁。x/net/webdav 的 OPTIONS 会对外写 "DAV: 1, 2" 并接受 LOCK/UNLOCK,
// 与裁决不符且有 Office/davfs2 锁坑,统一由外层中间件纠正:
//   - 出库前包装 ResponseWriter,强制每个响应的 DAV 头为 "1"(覆盖库写的 "1, 2");
//   - LOCK/UNLOCK 在任何模式下进库前直接 403(外层是权威)。
//
// 锁参数说明:传给 webdav.Handler 的 LockSystem 必须非 nil——x/net/webdav
// 现版所有方法都会经 LockSystem.Confirm,nil 会 nil-deref panic 被 net/http
// 回收成 500。故保留 NewMemLS();锁在外层拒,库锁永不触发(不会创建锁状态)。
//
// 只读模式:白名单(readOnlyWhitelist)之外的方法一律 403。
// 路径净化完全交给 webdav.Dir(其内部阻止逃逸出 root),本包不手拼路径。
func (s *Server) Handler() http.Handler {
	h := &webdav.Handler{
		FileSystem: webdav.Dir(s.root),
		LockSystem: webdav.NewMemLS(), // 见上:必须非 nil;锁在外层拒,库锁永不触发
		Prefix:     "",
	}

	readOnly := s.readOnly
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 统一包装:所有响应(含下方 403)的 DAV 头都被覆写为 "1"。
		w = &davClass1Writer{ResponseWriter: w}

		// 1) LOCK/UNLOCK 外层权威直接拒绝,不实现锁(规避 Office/davfs2 锁坑)。
		//    Go net/http 不规范化方法名,字面量匹配 LOCK/UNLOCK 即可。
		if r.Method == "LOCK" || r.Method == "UNLOCK" {
			s.logger.Info("sharewebdav: 拒绝锁方法(仅 DAV Class 1)",
				"method", r.Method, "path", r.URL.Path)
			http.Error(w, "locking not supported (DAV Class 1)", http.StatusForbidden)
			return
		}

		// 2) 只读模式:非 GET/HEAD/PROPFIND/OPTIONS 一律拒绝。
		if readOnly && !readOnlyWhitelist[r.Method] {
			s.logger.Info("sharewebdav: 只读模式拒绝写方法",
				"method", r.Method, "path", r.URL.Path)
			http.Error(w, "read-only share", http.StatusForbidden)
			return
		}

		// 3) OPTIONS 由外层直接作答(能力宣告权威):库的 OPTIONS 只设头不走
		//    WriteHeader/Write(隐式 200 由 net/http 落头),ResponseWriter 包装
		//    覆写不到,故在此拦截作答,只宣告 DAV Class 1。
		if r.Method == http.MethodOptions {
			hd := w.Header()
			hd.Set("DAV", "1")
			hd.Set("MS-Author-Via", "DAV")
			if readOnly {
				hd.Set("Allow", "OPTIONS, GET, HEAD, PROPFIND")
			} else {
				hd.Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, MOVE, COPY")
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		h.ServeHTTP(w, r)
	})
}

// davClass1Writer 包装 http.ResponseWriter,在写出响应头前强制 DAV: "1",
// 覆盖 x/net/webdav 库写的 "1, 2"(仅宣告 DAV Class 1,不宣告锁)。
type davClass1Writer struct {
	http.ResponseWriter
}

// WriteHeader 先覆写 DAV 头再委派,确保库写的能力头被替换。
func (w *davClass1Writer) WriteHeader(code int) {
	w.Header().Set("DAV", "1")
	w.ResponseWriter.WriteHeader(code)
}

// Write 兜底:若库未显式 WriteHeader 而直接 Write(隐式 200),先补 DAV 头。
func (w *davClass1Writer) Write(b []byte) (int, error) {
	w.Header().Set("DAV", "1")
	return w.ResponseWriter.Write(b)
}

// Run 启动 HTTP 服务并阻塞:ctx 取消时优雅关闭后返回。
// 正常关闭返回 nil;监听错误返回原始 error。
func (s *Server) Run(ctx context.Context) error {
	if s.root == "" {
		return errors.New("sharewebdav: root 不能为空")
	}
	// 建议绑定回环;非回环 addr 只告警不阻断(测试可能用 httptest 之外的场景)。
	host, _, err := net.SplitHostPort(s.addr)
	if err == nil && !isLoopbackHost(host) {
		s.logger.Warn("sharewebdav: 非回环监听地址,安全边界依赖上层", "addr", s.addr)
	}

	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.httpSrv = srv
	s.bound = ln.Addr().String() // 记录实际监听地址(:0 时为内核分配端口)
	s.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		if serr := srv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
			errCh <- serr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		s.logger.Info("sharewebdav: 上下文取消,开始优雅关闭")
		shCtx, cancel := context.WithTimeout(context.Background(), gracefulShutdownTimeout)
		defer cancel()
		// 优雅关闭成功即视为正常退出,返回 nil;关闭失败才带出错误。
		shErr := srv.Shutdown(shCtx)
		_ = srv.Close() // 兜底关闭残留连接(Shutdown 后通常返回 nil)
		return shErr
	case err := <-errCh:
		return err
	}
}

// Shutdown 优雅关闭已启动的服务(Run 未调用过则报错误)。
func (s *Server) Shutdown() error {
	s.mu.Lock()
	srv := s.httpSrv
	s.mu.Unlock()
	if srv == nil {
		return errors.New("sharewebdav: 服务尚未启动")
	}
	ctx, cancel := context.WithTimeout(context.Background(), gracefulShutdownTimeout)
	defer cancel()
	return srv.Shutdown(ctx)
}

// BoundAddr 返回实际监听地址(Run 监听成功后才有效,否则空串;轮询用)。
func (s *Server) BoundAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bound
}

// isLoopbackHost 判断主机名是否回环语义。
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
