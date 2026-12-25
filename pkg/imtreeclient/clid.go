// Package clid:imtree 小客户端(P3)。网页口令委托的消费端:拿管理员签发的
// 一次性 L1 码 → TLS 拨云端(根 CA 校验,严禁 InsecureSkipVerify)→ transport
// 握手 → AUTH(method=l1_token,Proof.Pubkey=Ed25519 裸公钥 base64url,首用绑
// kid)→ SVC_LIST 服务发现 → 把云端服务映射到本地回环端口,双向泵 DATA
// (本地端口映射,DESIGN §6)。断线退避重连(1s→60s),用 refresh_token 再认证。
// 映射可在运行期增删(runtime.go:Map/Unmap/Status),监听不随会话断开而丢。
//
// 多流并发(云端按 DATA 帧头 RID 做流标签路由):客户端为每条本地连接分配唯一
// 流标签 r(= STREAM_OPEN 帧头 RID),该流双向 DATA 帧头 RID 恒为 r,读者循环
// 按 RID 精确投递到对应本地连接;sinks 表以 r 登记,流结束只注销自己,多路并行
// 互不串流(全局单流闸已移除)。
package imtreeclient

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"
)

// 会话参数(与 noded 对齐)。
const (
	minBackoff        = time.Second      // 退避下限
	maxBackoff        = 60 * time.Second // 退避上限(§7 断线重连)
	dialTimeout       = 10 * time.Second // TLS 拨号超时
	streamOpenTimeout = 10 * time.Second // 等 STREAM_OPEN ACK
	closeAckTimeout   = 5 * time.Second  // 等 CLOSE ACK
	bridgeChunk       = 32 * 1024        // 泵读块(哑管道,一帧一 chunk)
)

// errListDone --list 模式内部哨兵:列完服务干净结束会话,Run 归为正常退出。
var errListDone = errors.New("clid: --list 模式,服务表已列出")

// Client 小客户端核心:一条到云端的自愈会话 + 本地回环端口映射。
type Client struct {
	CloudAddr string // 云端地址 host:port
	CAPath    string // 根 CA PEM 路径(客户端 pin 根 CA,DESIGN 加密裁决)
	// CAPEM 根 CA PEM 字节:非空时优先于 CAPath(移动/嵌入宿主没有文件系统约定时
	// 直接下发字节;RootSPKIPin 校验对两种来源一视同仁)。
	CAPEM []byte
	// RootSPKIPin 可选:根 CA 的 SPKI SHA-256 十六进制 pin(§3.3)。非空时,加载
	// 的根证书与实连链根都必须命中该指纹——除「只信自家 CA 文件」外的第二道 pin
	// (审计 C2-F8)。留空=仅按 CAPath 文件信任根(向后兼容)。
	RootSPKIPin string
	// Store 引擎状态持久面(nil=仅内存,进程重启会丢 refresh 与设备私钥)。
	// 设备号/私钥/refresh 的跨重启稳定性都靠它;宿主可用 FileStore 或系统凭据库实现。
	Store  StateStore
	L1Code string // 管理员签发的一次性 L1 码(首用;换 refresh 后可续)
	// AgentToken 临时转发 agent 凭证（forward-only；method=agent_token；不落盘、不续期）。
	// 设置后 auth 只走 agent_token 分支，不生成/持久化设备密钥，也不使用 refresh/access。
	AgentToken string
	// OnlyService 非空时只允许映射该 service_id（forward-only 纵深：即便服务发现
	// 返回其它服务也拒绝开本地监听）。
	OnlyService string
	// UseSystemRoots 为 true 时 TLS 使用操作系统根证书（公网证书路线）；否则仍按
	// CAPEM/CAPath 的自有根 CA 校验。始终保留服务端叶 EKU 断言。
	UseSystemRoots bool
	// AllowPlaintextDirect 默认 false:忽略服务端通告的无认证明文 LAN 直连提示
	// (direct_hint="lan" + node.lan),防止被诱导明文直连任意私网目标。
	// 仅显式 opt-in(且非 AgentToken 临时分享会话)时允许旧明文直连路径。
	AllowPlaintextDirect bool
	DeviceID             string // 稳定设备号(显式配置优先;留空=从 Store 恢复,再空则生成 eng-<hex16>)
	// DeviceName 可读设备名(空=自动「imtree-cli <GOOS>/<GOARCH>」)。
	DeviceName string
	Mappings   map[string]string // service_id(形如 "node:webdav")→ 本地端口
	// ParentPID 父进程看门(0=关;daemon 模式由宿主传入):父进程消失后引擎自行退出。
	ParentPID int
	ListOnly  bool         // true=只打印服务表,不起映射(--list)
	Logger    *slog.Logger // nil = slog.Default()
	// OnEvent 结构化事件回调(桌面壳/Android/CLI 各自格式化展示;契约见 events.go)。
	// nil = 不回调:引擎退回旧的人读 stdout 打印(向后兼容,文本与旧版一致)。
	// 回调在引擎当前上下文同步执行——必须快速返回,且可能被多个 goroutine 并发调用
	// (映射连接的直传降级在每连接 goroutine 里);回调 panic 会被引擎 recover 忽略。
	OnEvent func(Event)

	refresh string // L1 换取后保留 refresh_token,断线重连再认证用(§3.1)
	// accessToken/accessExpiresAt 最近一次 AUTH_OK 的短时 access token 与到期
	// 时刻(RFC3339)。重连优先复用未临期 token;被服务端拒绝时清空回退 refresh
	// (见 ops.go auth)。跨重启由 State 恢复(session.go ensureKeys)。
	accessToken     string
	accessExpiresAt string
	authRejected    bool   // agent_token 被终端拒绝（过期/撤销）：Run 应停止而非无限重连
	pubB64          string // Ed25519 裸公钥 base64url(kid 首用绑定,跨会话恒定)
	priv            ed25519.PrivateKey
	testDial        func(ctx context.Context) (net.Conn, error) // 仅供包内测试(假云端裸 TCP)
	// testAllowLoopbackDirect 仅供包内测试:允许直传拨号回环地址(生产拒绝,
	// 见 validateLANAddr)。假 LAN 回显服务起在 127.0.0.1。
	testAllowLoopbackDirect bool
	stdout                  io.Writer // 人读输出,默认 os.Stdout

	// 直传候选表(§6.2):service_id → 局域网可达地址;svcList 按 SVC_LIST 整表刷新,
	// 仅 DirectHint=lan 且 lan 非空入表。directMu 保护(serveMappings 各连接 goroutine 并发读写)。
	directMu  sync.Mutex
	directLAN map[string]string
	// directFails 最近一次直传降级的原因(service_id → reason;ERR_DIRECT_FAILED
	// 可观测面:运维/测试可查询回落原因,不改变连接行为)。
	directFails map[string]string

	// mpMu 保护 maps(运行期映射表 service_id → 本地监听)。监听属于宿主:Map 后
	// 一直存在,会话断开/重连不重建(见 runtime.go)。
	mpMu sync.Mutex
	maps map[string]*mapping
	// autoMapped 启动期 Mappings 是否已自动建立(只做一次:重连不重放,防宿主
	// 运行期 Unmap 掉的配置映射在断线重连后复活)。
	autoMapped bool

	// upMu 保护 up(当前上游会话句柄,nil=暂无会话)。accept 循环每条连接取一次
	// 快照:上游换代(重连)后新连接自动走新会话,旧会话的活跃连接由 setUpstream 收尾。
	upMu sync.RWMutex
	up   *upstream

	// stMu 保护 Status 快照字段(与事件同源的 state/services/curDevice)。
	stMu      sync.Mutex
	state     string   // 最近一次 state 事件(空=尚未发起会话)
	services  []string // 最近一次 SVC_LIST 的服务 id 整表
	curDevice string   // 本会话实际使用的设备号(DeviceID 留空时由 Store/生成推导)
}

// validateLANAddr 校验直传候选地址:必须是 IP 字面量 + 合法端口,且仅在私网
// 网段(allowLoopback=false 时回环也拒绝)。目的是让云端下发的 lan 提示不能把
// 本地流量引向任意主机 —— 拒公网、链路本地(如 169.254.169.254 元数据地址)、
// 未指定、多播、生产回环,以及任何主机名(防 DNS 解析绕过)。
func validateLANAddr(addr string, allowLoopback bool) error {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("直传地址 %q 非法: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("直传地址端口非法: %q", addr)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("直传地址必须是 IP 字面量(拒绝主机名): %q", addr)
	}
	ip = ip.Unmap() // ::ffff:127.0.0.1 之类先归一,回环/私网判定才可靠
	if ip.IsPrivate() {
		return nil
	}
	if allowLoopback && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("直传地址非私有网段(拒绝): %q", addr)
}

// logger 返回配置日志器,nil 兜底 slog.Default。
func (c *Client) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.Default()
}

// out 人读输出流,默认标准输出(测试注入 discard)。
func (c *Client) out() io.Writer {
	if c.stdout != nil {
		return c.stdout
	}
	return os.Stdout
}

// Run 主循环:云端会话 → 断线退避重连,直到 context 取消。
// context 取消返回 ctx.Err()(cmd 层按 context.Canceled 视为优雅退出)。
func (c *Client) Run(ctx context.Context) error {
	log := c.logger()
	backoff := minBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		err := c.sessionOnce(ctx)
		if errors.Is(err, errListDone) {
			return nil // --list:一次性任务,列完即退
		}
		// agent 临时凭证被服务端拒绝（过期/撤销/无效）不再退避重试：forward-only
		// 会话应立即结束，让宿主/界面切到已结束状态。
		if c.AgentToken != "" && c.authRejected {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err() // 取消导致的断开不当故障
		}
		if err == nil {
			err = errors.New("clid: 会话意外正常结束")
		}
		// 会话活过退避上限 → 链路稳定,退避重置回 1s(防抖)
		if time.Since(start) >= maxBackoff {
			backoff = minBackoff
		}
		// 事件:state=offline(退避重连前通知宿主,Reason=断开原因)。
		c.noteState(StateOffline)
		c.emit(Event{Kind: KindState, State: StateOffline, Reason: err.Error()})
		log.Warn("clid: 云端断线,退避重连", "err", err, "backoff", backoff.String())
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

// deviceName 上报用设备名(展示用途;空则按平台自动生成)。
func (c *Client) deviceName() string {
	if c.DeviceName != "" {
		return c.DeviceName
	}
	return "imtree-cli " + runtime.GOOS + "/" + runtime.GOARCH
}
