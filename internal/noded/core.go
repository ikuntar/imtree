// Package noded:imtree 局域网资源节点守护核心(PROTOCOL §6)。
// 节点向云端出站拨号(TLS,根 CA 校验)→ yamux 隧道 → 首条流(控制流)上跑
// 应用帧协议:AUTH → SVC_REG → STREAM_OPEN/CLOSE/DATA 桥接帧循环。
// 任何断线走指数退避(1s→60s)重连;context 取消则干净退出。
//
// 身份 v1 过渡方案申报(DESIGN 裁决):节点侧先用 AUTH method=password 的
// agent 账号登录云端,设备号 = "node:<node_id>";node_cert 设备证书鉴权
// 后续替换本实现——届时只改 buildAuthFrame 一处,其余与鉴权方式无关。
package noded

import (
	"context"
	"fmt"
	"log/slog"
	"net"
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

// NodeCore 节点守护核心:一条到云端的自愈隧道会话的持有者。
type NodeCore struct {
	CloudAddr string            // 云端隧道地址 host:port(PROTOCOL §6,默认 :8445)
	CAPath    string            // 根 CA PEM 路径(客户端 pin 根 CA SPKI,DESIGN 加密裁决)
	NodeID    string            // 节点 ID(SVC_REG.node_id 与设备号后缀)
	Username  string            // agent 账号用户名(v1 过渡,见包注)
	Password  string            // agent 账号口令(v1 过渡,见包注)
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
	// 两者都提供时 tlsDial 装载证书链;任一为空则仅服务端校验(兼容旧部署形态,
	// 此时云端节点口若已开 RequireAndVerifyClientCert 会在握手期拒连——申报:
	// 升级顺序=先给节点发证再开网关强校验)。
	ClientCertPath string // 客户端叶证书 PEM 路径(可空)
	ClientKeyPath  string // 客户端叶私钥 PKCS8 PEM 路径(可空)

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

// Run 主循环:隧道会话 → 断线退避重连,直到 context 取消。
// context 取消返回 ctx.Err()(cmd 层按 context.Canceled 视为优雅退出)。
func (n *NodeCore) Run(ctx context.Context) error {
	log := n.logger()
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
