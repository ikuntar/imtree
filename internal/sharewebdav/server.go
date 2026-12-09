// Package sharewebdav 提供本地 WebDAV 服务(RFC 4918 Class 1,无锁)。
//
// 安全边界说明:
//   - 本服务只运行在节点本地,必须绑定回环地址(127.0.0.1 / ::1 / localhost);
//     会话鉴权与 ACL 等真正的访问控制由云端流平面负责。
//   - 路径逃逸:加固文件系统(见 fs.go)在 webdav.Dir 之上追加符号链接
//     越界校验与原子写;本包不得手工拼接文件路径。
package sharewebdav

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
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
	addr     string       // 监听地址(默认只允许回环)
	readOnly bool         // 只读开关
	logger   *slog.Logger // 结构化日志

	// allowNonLoopback 非回环绑定显式 opt-in(默认 false:Run 直接拒绝)。
	// 本服务零鉴权,非回环绑定等于未授权读写入口,故默认拒绝。
	allowNonLoopback bool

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

// SetAllowNonLoopback 显式允许非回环监听(需在 Run 之前调用;默认 false)。
//
// 本服务自身零鉴权,访问控制在上层流平面;非回环绑定会把共享目录暴露为
// 未授权读写入口,故 Run 默认对非回环地址直接返回 error。仅在明确知情时
// 置 true 才放行(放行仍打 Warn 日志)。
func (s *Server) SetAllowNonLoopback(v bool) { s.allowNonLoopback = v }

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
// 路径净化交由加固文件系统 newAtomicFS(见 fs.go):在 webdav.Dir 基础上
// 追加符号链接越界校验与原子写;本包不做手工路径拼接。
func (s *Server) Handler() http.Handler {
	// 加固文件系统:阻断符号链接跨根逃逸 + 写走临时文件原子替换(C3-07)。
	fs := newAtomicFS(s.root)
	h := &webdav.Handler{
		FileSystem: fs,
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

		// 3b) PUT / 禁止覆盖根或落父目录临时文件
		if r.Method == http.MethodPut && path.Clean("/"+r.URL.Path) == "/" {
			http.Error(w, "cannot PUT share root", http.StatusMethodNotAllowed)
			return
		}

		// 4) 越界路径哨兵:库会跟随共享树内指向根外的符号链接,这里先按
		//    同一套校验解析请求路径,越界统一回 403(库对 os.ErrPermission
		//    的 HTTP 映射随方法而异,此处给出确定语义)。
		if _, err := fs.secureJoin(r.URL.Path); err != nil {
			s.logger.Warn("sharewebdav: 拒绝越界路径",
				"method", r.Method, "path", r.URL.Path, "err", err)
			http.Error(w, "path escapes share root", http.StatusForbidden)
			return
		}
		if (r.Method == "MOVE" || r.Method == "COPY") && r.Header.Get("Destination") != "" {
			du, derr := url.Parse(r.Header.Get("Destination"))
			if derr != nil {
				http.Error(w, "invalid destination", http.StatusBadRequest)
				return
			}
			if _, err := fs.secureJoin(du.Path); err != nil {
				s.logger.Warn("sharewebdav: 拒绝越界 Destination",
					"method", r.Method, "dest", r.Header.Get("Destination"), "err", err)
				http.Error(w, "destination escapes share root", http.StatusForbidden)
				return
			}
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
	// 本服务自身零鉴权(访问控制在上层流平面),非回环绑定等于把共享目录
	// 暴露为未授权读写入口,故默认直接拒绝;仅显式 SetAllowNonLoopback(true)
	// 才放行(放行仍告警)。
	host, _, err := net.SplitHostPort(s.addr)
	if err == nil && !isLoopbackHost(host) {
		if !s.allowNonLoopback {
			return fmt.Errorf("sharewebdav: 拒绝非回环监听地址 %q(服务零鉴权;"+
				"确需请显式 SetAllowNonLoopback(true))", s.addr)
		}
		s.logger.Warn("sharewebdav: 非回环监听地址(已显式 opt-in),安全边界依赖上层", "addr", s.addr)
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
