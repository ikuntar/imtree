// daemon.go:守护模式控制面 —— 本机 socket 上的「一行 JSON 请求 / 一行 JSON 响应」。
//
// 存在的理由:桌面壳/脚本要「管进程不背 Go 依赖」。宿主起一个 `imtree-cli daemon`
// 常驻进程,自己只按行收发 JSON(status/services/map/unmap/stop),不必链接本包。
//
// 威胁边界(必读,改动前先想清楚):
//   - 控制面能被连上 = 能 map/unmap 端口、能让引擎停机。因此**不做应用层令牌**,
//     只在 OS 层隔离:unix socket 建好后 chmod 0600(仅同用户进程可连);Windows 用
//     命名管道 + 仅当前用户的 DACL(见 pipe_windows.go);TCP 模式只允许绑回环地址
//     (见 listenTCP),所有平台上都只建议调试。任何能以该用户身份连上的进程,
//     本来就能读状态文件、能 kill 本进程,再叠一层令牌只是虚假的安全感;
//   - 跨机访问一律不提供:控制面不含 TLS,也不做身份校验,绑到对外地址等于把
//     map/unmap/stop 交给全网,故 listenTCP 显式拒绝非回环 host;
//   - 若将来要多用户/多会话隔离,改造方向是 SO_PEERCRED(取对端 uid 后白名单比对)
//   - 一次性令牌,而不是明文共享密钥。
//
// 协议(每行一条 JSON,单行 ≤ daemonMaxLine;同一连接可连续发多条):
//
//	→ {"cmd":"status"}                            ← {"ok":true,"data":{"state":"online","device_id":"…","services":[…],"mappings":[…]}}
//	→ {"cmd":"services"}                          ← {"ok":true,"data":{"services":["node:webdav"]}}
//	→ {"cmd":"map","service_id":"node:webdav","port":0}
//	   ← {"ok":true,"data":{"service_id":"node:webdav","local_addr":"127.0.0.1:41234"}}
//	   port 可省(=0 自动分配);1-65535 = 固定本地端口
//	→ {"cmd":"unmap","service_id":"node:webdav"}  ← {"ok":true,"data":{"service_id":"node:webdav","unmapped":true}}
//	→ {"cmd":"stop"}                              ← {"ok":true,"data":{"stopping":true}}(随后进程优雅退出)
//	未知 cmd / 缺 service_id / 非法 JSON / 超长行  ← {"ok":false,"error":"…"}(非法 JSON 与超长行回完即断)
package imtreeclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	// daemonMaxLine 单行请求上限(4KB):正常请求 < 200B,超限即视为异常输入。
	daemonMaxLine = 4096
	// daemonTCPPrefix sockPath 以它开头 = 走 TCP 回环(如 tcp:127.0.0.1:0)。
	daemonTCPPrefix = "tcp:"
)

// Config 守护模式的引擎配置:是 Client 公开字段的可复制子集。
//
// 为什么不用 Client 本身:Client 内含多把互斥锁,按值传参会触发 vet copylocks,
// 且宿主不该拿到半初始化的引擎;这里只收配置,Daemon 内部自建引擎实例。
type Config struct {
	CloudAddr   string            // 云端帧地址 host:port
	CAPath      string            // 根 CA PEM 路径
	CAPEM       []byte            // 根 CA PEM 字节(非空优先于 CAPath)
	RootSPKIPin string            // 可选:根 CA SPKI SHA-256 pin
	Store       StateStore        // 状态持久面(nil=仅内存)
	L1Code      string            // 一次性 L1 码(首用)
	DeviceID    string            // 稳定设备号(留空则从 Store 恢复/生成)
	DeviceName  string            // 可读设备名(留空=「imtree-cli <GOOS>/<GOARCH>」;仅展示)
	Mappings    map[string]string // 启动期映射(service_id → 本地端口)
	Logger      *slog.Logger      // nil = slog.Default()
	// OnEvent 引擎事件回调(可空):控制面本身不消费事件,留给宿主在进程内挂
	// 「事件 → socket 推送」的扩展;nil 时引擎退回人读 stdout 打印。
	OnEvent func(Event)
	// ParentPID 父进程看门(0=不看门):宿主进程消失后引擎自行退出,避免
	// Android 上 App 被回收后留下孤儿引擎(继续占会话/端口,下次启动撞「第二实例」)。
	// 目前仅 unix/Android 支持;Windows 见到非 0 会在 NewDaemon 直接报错。
	ParentPID int

	// testDial 仅供包内测试注入假云端拨号(不经 TLS)。生产路径恒为 nil。
	testDial func(ctx context.Context) (net.Conn, error)
}

// client 用配置造一台引擎(守护进程持有一台,生命周期同 Daemon)。
func (cfg Config) client() *Client {
	return &Client{
		CloudAddr:   cfg.CloudAddr,
		CAPath:      cfg.CAPath,
		CAPEM:       cfg.CAPEM,
		RootSPKIPin: cfg.RootSPKIPin,
		Store:       cfg.Store,
		L1Code:      cfg.L1Code,
		DeviceID:    cfg.DeviceID,
		Mappings:    cfg.Mappings,
		Logger:      cfg.Logger,
		OnEvent:     cfg.OnEvent,
		ParentPID:   cfg.ParentPID,
		DeviceName:  cfg.DeviceName,
		testDial:    cfg.testDial,
	}
}

// Daemon 守护进程:一台引擎 + 一个本机控制面监听。
//
// 生命周期:NewDaemon 只做校验与装配,绑定端口/Run 引擎都发生在 Run 里,
// 因此 Addr() 在 Run 之前返回空串(CLI 先起 Run 再回读实际地址)。
type Daemon struct {
	client   *Client
	sockPath string

	stopOnce sync.Once
	stopCh   chan struct{} // close = 收到 stop 命令,Run 优雅停机

	mu   sync.Mutex
	addr string // 实际监听地址(unix 路径 / tcp host:port);空 = 未监听

	listen func(sockPath string) (net.Listener, error) // 测试可替换;默认 listenDaemon
}

// NewDaemon 装配守护进程:cfg 即引擎配置,sockPath 为控制面地址。
//
//	sockPath 以 "tcp:" 开头 → TCP 回环监听(如 tcp:127.0.0.1:0 取内核分配端口;
//	                      **仅建议调试**:端口没有 ACL,本机任何用户都能连);
//	否则 → 平台本地 socket:unix 上是 socket 文件(建好后 0600);Windows 上是命名
//	       管道,接受 \\.\pipe\name 或短名 name(自动补 \\.\pipe\),DACL 只给当前用户。
//
// 不做网络绑定,故 NewDaemon 不会失败于端口占用;绑定错误由 Run 返回。
func NewDaemon(cfg Config, sockPath string) (*Daemon, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("imtreeclient: daemon 控制面地址为空")
	}
	if cfg.ParentPID > 0 && !parentWatchSupported {
		return nil, errors.New("imtreeclient: 当前平台不支持父进程看门(--parent-pid)")
	}
	if addr, ok := strings.CutPrefix(sockPath, daemonTCPPrefix); ok {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return nil, fmt.Errorf("imtreeclient: daemon TCP 地址 %q 非法: %w", sockPath, err)
		}
	}
	return &Daemon{
		client:   cfg.client(),
		sockPath: sockPath,
		stopCh:   make(chan struct{}),
		listen:   listenDaemon,
	}, nil
}

// Addr 实际监听地址(unix 路径或 tcp host:port);Run 之前或已停机返回空串。
// CLI 用它在 socket 路径含 :0 时回读内核分配的端口,便于脚本抓。
func (d *Daemon) Addr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.addr
}

// Run 启动引擎 + 控制面,阻塞到 ctx 取消或收到 stop 命令。
//
// 返回 nil 表示正常停机(与 Client.Run 的 ctx.Err() 口径不同:守护进程被要求退出
// 不算故障,CLI 不必为此判失败)。收尾固定顺序:
//  1. 取消引擎 ctx(引擎自己关会话、关映射监听);
//  2. 关控制面监听与全部活跃控制连接(解除阻塞读);
//  3. 删 socket 文件(仅 unix 本地文件模式;tcp 与 Windows 命名管道无文件);
//  4. 等各协程退出后返回。
func (d *Daemon) Run(ctx context.Context) error {
	listen := d.listen
	if listen == nil { // 允许测试直接构造 Daemon 字面量
		listen = listenDaemon
	}
	ln, err := listen(d.sockPath)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.addr = ln.Addr().String()
	d.mu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if pid := d.client.ParentPID; pid > 0 {
		// 父进程看门:1s 一次探测;父进程消失即走与 stop 命令同一条优雅停机路径。
		go func() {
			tk := time.NewTicker(time.Second)
			defer tk.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-tk.C:
					if !parentAlive(pid) {
						d.client.logger().Warn("imtreeclient: 父进程已消失,引擎自行退出", "parent_pid", pid)
						d.requestStop()
						return
					}
				}
			}
		}()
	}
	engineDone := make(chan struct{})
	go func() {
		defer close(engineDone)
		if err := d.client.Run(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			d.client.logger().Warn("imtreeclient: daemon 引擎退出", "err", err)
		}
	}()

	// mu/closing/conns 管活跃控制连接:停机时要主动关掉它们,否则一个空闲
	// 客户端会永久阻塞在「读下一行」上,connWG.Wait 永远等不到。
	var (
		mu      sync.Mutex
		closing bool
		conns   = map[net.Conn]struct{}{}
		connWG  sync.WaitGroup
	)
	accErr := make(chan error, 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				accErr <- err
				return
			}
			mu.Lock()
			if closing { // 已进入停机:不再登记新连接
				mu.Unlock()
				_ = c.Close()
				continue
			}
			conns[c] = struct{}{}
			connWG.Add(1) // 与 closing 同锁:Wait 之前不会再有 Add
			mu.Unlock()
			go func(c net.Conn) {
				defer connWG.Done()
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					_ = c.Close()
				}()
				d.serveConn(c)
			}(c)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case <-d.stopCh:
	case err := <-accErr:
		runErr = fmt.Errorf("imtreeclient: daemon 控制面 accept: %w", err)
	}

	// 先取消引擎,再切控制面:两边的收尾互不依赖,顺序只影响停机快慢。
	cancel()
	mu.Lock()
	closing = true
	live := make([]net.Conn, 0, len(conns))
	for c := range conns {
		live = append(live, c)
	}
	mu.Unlock()

	cleanupDaemon(d.sockPath, ln) // 关监听 + 删 socket 文件
	for _, c := range live {
		_ = c.Close()
	}
	connWG.Wait()
	<-engineDone
	d.client.closeAllMappings() // 兜底:引擎若没走到会话收尾,映射监听也要释放

	d.mu.Lock()
	d.addr = ""
	d.mu.Unlock()
	return runErr
}

// requestStop 幂等触发优雅停机(stop 命令用;重复 stop 不 panic)。
func (d *Daemon) requestStop() {
	d.stopOnce.Do(func() { close(d.stopCh) })
}

// ------------------------------------------------------------------ 线协议

// daemonRequest 一条请求(每行一个 JSON)。字段名是宿主契约,不得改名。
type daemonRequest struct {
	Cmd       string `json:"cmd"`        // status|services|map|unmap|stop
	ServiceID string `json:"service_id"` // map/unmap 必填
	// Port 仅 map 用:0/缺省=自动分配;1-65535=固定本地端口(桌面壳做书签/固定地址)。
	Port int `json:"port,omitempty"`
}

// daemonResponse 一条响应(每行一个 JSON)。失败时 data 省略、error 非空。
type daemonResponse struct {
	OK    bool   `json:"ok"`
	Data  any    `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

// daemonStatus status 命令的 data:引擎快照的线格式(snake_case,与包内其它
// JSON 载荷一致;不用 Status 直出是因为它没有 json tag,字段会变大写开头的 Go 名)。
// 纯内存读、不触发云端交互,宿主可高频轮询。
type daemonStatus struct {
	State    string          `json:"state"`
	DeviceID string          `json:"device_id"`
	Services []string        `json:"services"`
	Mappings []daemonMapping `json:"mappings"`
}

// daemonMapping 一条映射的线格式。
type daemonMapping struct {
	ServiceID string `json:"service_id"`
	LocalAddr string `json:"local_addr"`
}

// daemonAction 一条请求处理完后对连接/进程的处置。
type daemonAction int

const (
	daemonContinue daemonAction = iota // 连接继续收下一条
	daemonStop                         // 回完 ok 后优雅停机
	daemonClose                        // 回完错误后断开(输入不可信,不留半条消息)
)

// serveConn 单个控制连接:逐行读请求、逐行回响应;连接可反复发请求。
// 超长行(>4KB)、非法 JSON 都回一条错误响应后断开——协议上不留「半条消息」状态。
func (d *Daemon) serveConn(c net.Conn) {
	sc := bufio.NewScanner(c)
	// 扫描缓冲上限给 +1:让「恰好 4KB + 换行」的行能读完,再按 daemonMaxLine
	// 精确判定(否则 Scanner 的 ErrTooLong 边界会随实现细节漂移 1 字节)。
	sc.Buffer(make([]byte, 0, daemonMaxLine+1), daemonMaxLine+1)
	enc := json.NewEncoder(c) // Encode 自带换行,天然一行一响应
	for sc.Scan() {
		raw := sc.Bytes()
		if len(raw) > daemonMaxLine {
			_ = enc.Encode(daemonTooLong())
			return
		}
		line := bytes.TrimSpace(raw) // 容忍 CRLF 与首尾空白
		if len(line) == 0 {
			continue
		}
		resp, act := d.handle(line)
		if err := enc.Encode(resp); err != nil {
			return // 对端已走
		}
		switch act {
		case daemonStop:
			// 先回 ok 再停机:客户端拿到确认,Run 随后收尾(不保证连接还能再用)。
			d.requestStop()
			return
		case daemonClose:
			return
		}
	}
	if errors.Is(sc.Err(), bufio.ErrTooLong) {
		_ = enc.Encode(daemonTooLong())
	}
}

// daemonTooLong 超长行的统一错误响应。
func daemonTooLong() daemonResponse {
	return daemonResponse{Error: fmt.Sprintf("单行请求超限(上限 %d 字节)", daemonMaxLine)}
}

// handle 处理一条请求,返回响应与连接/进程处置。
// 任何引擎错误都翻成 ok:false + error 文本:控制面不 reinterpret 语义,
// 宿主按字符串展示即可(错误已足够具体,如「服务不可用」「未映射」)。
func (d *Daemon) handle(line []byte) (daemonResponse, daemonAction) {
	var req daemonRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return daemonResponse{Error: "非法 JSON: " + err.Error()}, daemonClose
	}
	switch req.Cmd {
	case "status":
		return daemonResponse{OK: true, Data: d.statusData()}, daemonContinue

	case "services":
		ids := d.client.Status().Services
		if ids == nil {
			ids = []string{} // 空表回 [] 不回落 null,宿主少一次判空
		}
		return daemonResponse{OK: true, Data: map[string]any{"services": ids}}, daemonContinue

	case "map":
		if req.ServiceID == "" {
			return daemonResponse{Error: "map: 缺 service_id"}, daemonContinue
		}
		addr, err := d.client.Map(req.ServiceID, req.Port)
		if err != nil {
			return daemonResponse{Error: err.Error()}, daemonContinue
		}
		return daemonResponse{OK: true, Data: map[string]any{
			"service_id": req.ServiceID,
			"local_addr": addr,
		}}, daemonContinue

	case "unmap":
		if req.ServiceID == "" {
			return daemonResponse{Error: "unmap: 缺 service_id"}, daemonContinue
		}
		if err := d.client.Unmap(req.ServiceID); err != nil {
			return daemonResponse{Error: err.Error()}, daemonContinue
		}
		return daemonResponse{OK: true, Data: map[string]any{
			"service_id": req.ServiceID,
			"unmapped":   true,
		}}, daemonContinue

	case "stop":
		// data 里给个显式标记,宿主不用靠「连接被关」猜结果。
		return daemonResponse{OK: true, Data: map[string]any{"stopping": true}}, daemonStop

	case "":
		return daemonResponse{Error: `缺 cmd(可选 status|services|map|unmap|stop)`}, daemonContinue

	default:
		return daemonResponse{Error: fmt.Sprintf("unknown cmd: %q", req.Cmd)}, daemonContinue
	}
}

// statusData 把 Status 快照翻成线格式(映射表按 service_id 排序由 Status 保证)。
func (d *Daemon) statusData() daemonStatus {
	st := d.client.Status()
	out := daemonStatus{
		State:    st.State,
		DeviceID: st.DeviceID,
		Services: st.Services,
		Mappings: make([]daemonMapping, 0, len(st.Mappings)),
	}
	if out.Services == nil {
		out.Services = []string{}
	}
	for _, m := range st.Mappings {
		out.Mappings = append(out.Mappings, daemonMapping{ServiceID: m.ServiceID, LocalAddr: m.LocalAddr})
	}
	return out
}

// ---------------------------------------------------------------- 监听装配

// listenDaemon 按 sockPath 建控制面监听:"tcp:host:port" 走 TCP 回环(调试用),其余
// 走平台本地 socket —— unix domain socket 或 Windows 命名管道
// (见 daemon_unix.go、daemon_windows.go + pipe_windows.go)。
func listenDaemon(sockPath string) (net.Listener, error) {
	if addr, ok := strings.CutPrefix(sockPath, daemonTCPPrefix); ok {
		return listenTCP(addr)
	}
	return listenLocal(sockPath)
}

// cleanupDaemon 停机收尾:关监听;unix 本地文件模式还要删 socket 文件(否则下次
// 启动会撞「address already in use」,且留下一个可被误连的死文件);Windows 命名
// 管道是内核对象、随句柄关闭消失,只关监听。
func cleanupDaemon(sockPath string, ln net.Listener) {
	if strings.HasPrefix(sockPath, daemonTCPPrefix) {
		_ = ln.Close()
		return
	}
	cleanupLocal(sockPath, ln)
}

// listenTCP 建 TCP 回环监听。**只允许回环**:控制面无应用层鉴权,绑 0.0.0.0
// 或空 host 等于把 map/unmap/stop 交给整个网络,故此处硬拒(不靠文档约束)。
func listenTCP(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("imtreeclient: daemon TCP 地址 %q 非法: %w", addr, err)
	}
	if host != "localhost" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("imtreeclient: daemon TCP 只允许回环地址(拒绝 %q)", addr)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("imtreeclient: daemon 监听 %s: %w", addr, err)
	}
	return ln, nil
}
