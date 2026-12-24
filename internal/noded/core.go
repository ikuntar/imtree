// Package noded:imtree 局域网资源节点守护核心(PROTOCOL §6)。
// 节点向云端出站拨号(TLS,根 CA 校验)→ yamux 隧道 → 首条流(控制流)上跑
// 应用帧协议:AUTH(method=node_cert,证书 CN=node_id;mTLS 已证明节点身份)→
// SVC_REG(带 owner=真实属主账号)→ STREAM_OPEN/CLOSE/DATA 桥接帧循环。
// 任何断线走指数退避(1s→60s)重连;context 取消则干净退出。
package noded

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/frame"
)

// 默认参数(可被字段覆盖的部分见 NodeCore)。
const (
	minBackoff       = time.Second      // 退避下限
	maxBackoff       = 60 * time.Second // 退避上限(§7 断线重连)
	dialTimeout      = 10 * time.Second // TLS 拨号超时
	localDialTimeout = 5 * time.Second  // 桥接本地服务拨号超时
)

// State 节点当前隧道连接状态快照(并发安全读取)。
type State struct {
	Connected bool
	LastErr   string
}

// SvcMeta 可选:service_id → SVC_REG 服务条目的展示/策略元数据。
// 不参与节点侧路由;零值保持原 SVC_REG 字节行为。
type SvcMeta struct {
	Name          string
	RequiredScope string
	Access        string
	DirectHint    string // "lan"|"relay";空=由 SVCLan 推导
	Desc          string
}

// NodeCore 节点守护核心:一条到云端的自愈隧道会话的持有者。
//
// 并发契约:所有配置字段(含 Services/SvcProto/SVCLan/SvcBinds/SvcShares/SvcMeta
// 等 map/切片、路径与内存凭据字段)必须在调用 Run 前一次性设定,Run 期间只读,
// 运行期不得修改这些 map/切片(避免与 svcReg/桥/状态读取并发竞争)。可并发调用
// 的只有 State/SetOnStateChange(以及包内受锁保护的 LAN 入口/会话观测方法)。
type NodeCore struct {
	CloudAddr string            // 云端隧道地址 host:port(PROTOCOL §6,默认 :8445)
	CAPath    string            // 根 CA PEM 路径(客户端 pin 根 CA SPKI,DESIGN 加密裁决)
	CAPEM     []byte            // 根 CA PEM 内存内容(非空时优先于 CAPath)
	NodeID    string            // 节点 ID(SVC_REG.node_id 与设备号后缀)
	Owner     string            // 资源属主真实账号(user id 或用户名;SVC_REG.owner)
	Services  map[string]string // service_id(形如 "node:webdav")→ 本地 TCP 地址
	// SvcProto 可选:service_id → "tcp"|"udp"(缺失=tcp)。仅影响 SVC_REG 广告
	// 的 SvcEntry.Proto;UDP 转发路径由 STREAM_OPEN 的 proto_hint 触发(见
	// core_bridge.go handleUDPStreamOpen),不依赖本表。
	SvcProto map[string]string
	LANAddr  string            // 节点局域网地址 IP:port(兼容保留;svcReg 已改按 SVCLan 服务粒度通告,本字段不再进 Node.lan)
	SVCLan   map[string]string // 直传 opt-in(§6.2):service_id → 局域网可达地址(缺失/空 = 该服务永远 relay)
	// SvcBinds 可选:service_id → 会话 id(服务绑群;SVC_REG 的 v1.1 可选字段
	// bind_conv)。命中的服务在 SVC_REG 条目里带 bind_conv,云端把该服务绑定到
	// 此会话(会话成员即可连接);未配置/空 = 不绑会话,与 v1 行为完全一致。
	// 配置来源:config.node_service_binds,或环境变量 IMTREE_SVC_BINDS(JSON
	// 对象,如 {"node:webdav":"c-xxxx"});本字段非空时优先(见 svcBinds)。
	SvcBinds map[string]string
	// SvcShares 可选:节点共享目录声明,原样进 SVC_REG.shares(云端落 shares 表
	// 并用于挂载发现/ACL=会话)。缺省 nil → 帧里不带该字段 → 云端不落行。
	// 节点侧配置树尚未裁决共享目录字段,故由装配处(或测试)直接填入。
	SvcShares []frame.SvcShare
	Logger    *slog.Logger // nil = slog.Default()

	// UDP 服务转发(Q6)调参;0 = 内置默认(30s 空闲回收 / 64 发送队列)。
	// 仅供配置与测试注入,不参与协议。
	UDPIdleTimeout time.Duration
	UDPSendQueue   int

	// 安全红线三:节点隧道 mTLS 客户端证书(本 CA 签的 EKU ClientAuth 叶)。
	// 节点侧接入(含内置节点/独立 imtree-node)必须配置 ClientCertPath+ClientKeyPath:
	// 云端节点口 RequireAndVerifyClientCert 强制校验,证书 CN 即节点身份;
	// AUTH(method=node_cert) 不再需要用户账号/口令。
	ClientCertPath string // 客户端叶证书 PEM 路径(必填)
	ClientKeyPath  string // 客户端叶私钥 PKCS8 PEM 路径(必填)
	// 内存凭据(App 内嵌节点用):非空时优先于对应路径字段。
	// ClientCertPEM/ClientKeyPEM 必须成对提供。
	ClientCertPEM []byte
	ClientKeyPEM  []byte

	// LAN 转发入口(§6.4,opt-in):LanRelayListen 非空即启用。
	// LanRelayListen 监听 host:port(空=禁用);LanRelayAdvertise 经 SVC_REG.lan_relay
	// 通告给云端的 host:port;LanRelayCertPath/LanRelayKeyPath 为 TLS 1.3 服务端证书
	// (ServerAuth-only,CN/DNS SAN=NodeID)与私钥路径。
	LanRelayListen    string
	LanRelayAdvertise string
	LanRelayCertPath  string
	LanRelayKeyPath   string
	// 内存凭据:优先于对应路径字段,必须成对提供。
	LanRelayCertPEM []byte
	LanRelayKeyPEM  []byte

	// SvcMeta 可选:service_id → SVC_REG 条目的展示/策略字段(Name/RequiredScope/
	// Access/DirectHint/Desc)。缺省/缺键时保持原有行为。
	SvcMeta map[string]SvcMeta

	// 状态快照与变更回调(锁保护;回调在释放锁后调用,panic 内部 recover)。
	stateMu sync.RWMutex
	state   State
	onState func(State)

	// running 防 Run 重入(仅运行期置位,退出复位)。
	running atomic.Bool

	// 当前活跃隧道会话与 LAN listener(由锁保护;LAN 入口跨重连复用同一 listener,
	// 仅切换活跃 session 指针)。lanListener 非导出,仅供测试观测实际监听地址。
	lanMu       sync.Mutex
	lanSession  *session
	lanListener net.Listener

	// testDial 测试钩子:注入自定义拨号(假云端走本地 TCP)。
	// 生产恒为 nil → 走 tlsDial。**仅供包内测试使用,不参与任何配置。**
	testDial func(ctx context.Context) (net.Conn, error)
}

// logger 返回配置日志器,nil 兜底 slog.Default(避免热路径判空散落)。
func (n *NodeCore) logger() *slog.Logger {
	if n.Logger != nil {
		return n.Logger
	}
	return slog.Default()
}

// State 返回当前隧道连接状态快照(并发安全;Stop 后 Connected=false)。
func (n *NodeCore) State() State {
	n.stateMu.RLock()
	defer n.stateMu.RUnlock()
	return n.state
}

// SetOnStateChange 设置状态变更回调(nil=清除)。回调在状态锁外调用,
// 入参为状态值拷贝;回调 panic 会被内部 recover,不影响隧道主循环。
func (n *NodeCore) SetOnStateChange(fn func(State)) {
	n.stateMu.Lock()
	n.onState = fn
	n.stateMu.Unlock()
}

// setState 更新连接状态并在释放锁后通知回调(回调不得持锁)。
func (n *NodeCore) setState(connected bool, err error) {
	lastErr := ""
	if err != nil {
		lastErr = err.Error()
	}
	st := State{Connected: connected, LastErr: lastErr}
	n.stateMu.Lock()
	n.state = st
	fn := n.onState
	n.stateMu.Unlock()
	if fn == nil {
		return
	}
	func() {
		defer func() {
			if r := recover(); r != nil {
				n.logger().Warn("noded: 状态变更回调 panic 已恢复", "panic", r)
			}
		}()
		fn(st)
	}()
}

// Run 主循环:隧道会话 → 断线退避重连,直到 context 取消或遇到不可重试错误。
// context 取消返回 ctx.Err()(cmd 层按 context.Canceled 视为优雅退出)。
// 同一 NodeCore 同时只允许一个 Run;panic 转 error 并由调用方决定是否重启。
func (n *NodeCore) Run(ctx context.Context) (retErr error) {
	if !n.running.CompareAndSwap(false, true) {
		return errors.New("noded: Run 已在运行,禁止重入")
	}
	defer n.running.Store(false)
	log := n.logger()
	defer func() {
		if r := recover(); r != nil {
			log.Error("noded: Run panic 已恢复", "panic", r, "stack", string(debug.Stack()))
			retErr = fmt.Errorf("noded: Run panic: %v", r)
			n.setState(false, retErr)
		}
	}()
	// LAN 转发入口(opt-in):跨隧道重连保留同一 listener;启动失败直接返回错误。
	if strings.TrimSpace(n.LanRelayListen) != "" {
		stopLAN, err := n.startLANRelay(ctx)
		if err != nil {
			return err
		}
		defer stopLAN()
	}
	backoff := minBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		err := n.sessionOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err() // 取消导致的断开不当故障,直接退出
		}
		if errors.Is(err, ErrPermanentAuth) {
			log.Error("noded: 遇到不可重试的认证/证书错误,停止重连", "err", err)
			return err
		}
		if err == nil {
			err = fmt.Errorf("noded: 会话意外正常结束")
		}
		// 会话活过退避上限 → 视为链路稳定,退避重置回 1s(防抖)
		if time.Since(start) >= maxBackoff {
			backoff = minBackoff
		}
		log.Warn("noded: 隧道断线,退避重连", "err", err, "backoff", backoff.String())
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}
