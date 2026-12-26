// 连接注册表:在线会话集(§4.5 投递/§3.4 顶号的唯一真相)。
// 索引二轴:
//   - user → sessions:广播按 store.MemberIDs(conv) 逐成员取在线连接集;
//     多设备(不同 device_id)同收投递(§3.4 裁决);
//   - device → session:同 device_id 重复 AUTH 顶号,旧会话收
//     ERR_SESSION_SUPERSEDED 后被服务端关闭(§3.4)。
//
// 投递为 enqueue(非阻塞):每会话自带 writer goroutine 消费队列,
// 广播方永不被慢连接卡死(v1 队列不设上限——丢消息=协议事故,背压
// 交 TCP;断连时 flush 残留直接丢弃)。
package api

import (
	"context"
	"errors"
	"log"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/frame"
	"imtree/internal/principal"
)

// Registry 并发安全的在线会话表。
type Registry struct {
	mu    sync.RWMutex
	users map[string]map[*Session]bool
	// devices 键 = userID + "\x00" + deviceID(W7):device_id 是客户端自报值,
	// 若只按 device_id 建索引,任何人把 device_id 填成别人的值就能踢掉对方连接。
	devices map[string]*Session
}

// NewRegistry 建空注册表。
func NewRegistry() *Registry {
	return &Registry{users: map[string]map[*Session]bool{}, devices: map[string]*Session{}}
}

// Add 登记已鉴权会话(user 轴;device 轴由 attachDevice 在 AUTH 成功路径调用)。
func (r *Registry) Add(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.users[s.UserID()]
	if set == nil {
		set = map[*Session]bool{}
		r.users[s.UserID()] = set
	}
	set[s] = true
}

// Remove 摘除会话(连接退出路径;幂等)。
func (r *Registry) Remove(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if set := r.users[s.UserID()]; set != nil {
		delete(set, s)
		if len(set) == 0 {
			delete(r.users, s.UserID())
		}
	}
	if k := deviceKey(s.UserID(), s.DeviceID()); k != "" {
		if cur, ok := r.devices[k]; ok && cur == s {
			delete(r.devices, k)
		}
	}
}

// OnlineStats 按主体前缀分桶统计当前在线连接主体数(user:/agent:/node:)。
func (r *Registry) OnlineStats() (users, agents, nodes int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for k, set := range r.users {
		if len(set) == 0 {
			continue
		}
		switch {
		case strings.HasPrefix(k, "user:"):
			users++
		case strings.HasPrefix(k, "agent:"):
			agents++
		case strings.HasPrefix(k, "node:"):
			nodes++
		}
	}
	return users, agents, nodes
}

// HasUserOnline 判断指定用户(裸 ID 或 user:<id>)当前是否有活跃连接。
func (r *Registry) HasUserOnline(userID string) bool {
	if userID == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range userKeys(userID) {
		if len(r.users[k]) > 0 {
			return true
		}
	}
	return false
}

// SessionsOf 某用户的在线连接集(快照副本,调用方遍历无锁竞争)。
func (r *Registry) SessionsOf(userID string) []*Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	set := r.users[userID]
	if len(set) == 0 {
		return nil
	}
	out := make([]*Session, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	return out
}

// attachDevice device 轴登记,返回被顶号的原会话(§3.4;无则 nil)。
func (r *Registry) attachDevice(deviceID string, s *Session) *Session {
	k := deviceKey(s.UserID(), deviceID)
	if k == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.devices[k]
	if old != nil && old != s {
		delete(r.users[old.UserID()], old)
	}
	r.devices[k] = s
	return old
}

// deviceKey 设备轴索引键(空 device 不建索引,避免所有空值互相顶号)。
func deviceKey(userID, deviceID string) string {
	if userID == "" || deviceID == "" {
		return ""
	}
	return userID + "\x00" + deviceID
}

// PARAMS 拍板:发送队列上限——每个 Session 最多 256 帧或 8MiB(先到者),
// 防单个不读数据的客户端令发送队列无界增长至 OOM;超限=真断连(PROTOCOL
// 语义「队列满=断连」),客户端据 ERR_QUEUE_FULL 重连补拉。
const (
	maxPendingFrames = 256
	maxPendingBytes  = 8 << 20 // 8MiB
)

// writeTimeout PARAMS 拍板:每次写帧前的写 deadline(半开连接不再永久阻塞 writer)。
const writeTimeout = 30 * time.Second

// 队列内部哨兵错误。
var (
	errQueueFull     = errors.New("api: 发送队列超限")
	errSessionClosed = errors.New("api: 会话已关闭")
)

// ------------------------------------------------------------------ Session

// Session 一条已建立的帧连接:读循环(本包 Serve) + 独立 writer goroutine。
// 写侧绝不与读循环同栈帧阻塞——net.Pipe/真实 TCP 下同步回写自己都会死锁。
type Session struct {
	srv  *Server
	conn Conn

	// 鉴权前 id 为空串;AUTH 成功后固化(一连接一次鉴权,§3.4)。
	mu           sync.RWMutex
	userID       string
	deviceID     string
	devicePubkey string          // 设备公钥(cnf;可选,来源 AuthResult.DevicePubkey)
	isAgent      bool            // 是否 agent 主体(H-7)
	scopes       map[string]bool // agent 作用域集(H-7)
	expiresAt    time.Time       // 凭证到期时刻(零值=不限;非零到期强制断连)
	authed       bool

	// remoteIP 建连时的远端 IP(transport 层连接自带 RemoteAddr;假连接为空)。
	// AUTH 限速主键与未认证审计 actor(ip:<addr>)都取此值,Q10 要求按 IP 计。
	remoteIP string
	// nodeCN 经 :8445 mTLS 校验通过的客户端证书 CN(空=非 mTLS 节点连接)。
	nodeCN string
	// nodeCertSerial 经 :8445 mTLS 校验通过的客户端证书序列号(空=未提供)。
	nodeCertSerial string
	// nodeCertAuthed 该会话是否经 node_cert 鉴权成功(mTLS 节点口只允许
	// node_cert;SVC_REG/LAN_AUTH_REQ 要求此位为真,堵住 password 绕过)。
	nodeCertAuthed bool

	// 向前兼容计数(§版本化:未知帧型忽略并计数,不断连不回 ERR)。
	unknownFrames int

	// 发送队列:pending + wake 自信号;writer goroutine 独占 conn.Write。
	// pendingBytes/queueFull 支撑发送队列上限(见 maxPendingFrames/maxPendingBytes)。
	wmu          sync.Mutex
	pending      []queuedFrame
	pendingBytes int
	queueFull    bool
	wake         chan struct{}

	// lastInbound 最近一次入站帧时刻(纳秒;心跳失联判定,见 heartbeat.go)。
	lastInbound atomic.Int64

	// closing 关闭流程标志(closeAfter/closeAfterFlush/Close 置位):ServeConn
	// 读循环据此停止消费后续流水帧,关闭后不再分发新帧。
	closing   atomic.Bool
	closeOnce sync.Once
	closed    chan struct{}
	// closeCtx 在 Close 时取消:writeLoop 的带宽等待与 httpproxy 的读限速
	// 据此立即放弃,不阻塞关闭流程。
	closeCtx    context.Context
	closeCancel context.CancelFunc
	// writerDone writer goroutine 退出信号(closeAfterFlush 等待「ERR 已写出」
	// 用;审计 M-4 违例 ③:读循环返回即 Close 会 drain 掉队列里的 ERR)。
	writerDone chan struct{}
}

// queuedFrame 发送队列项:f=待写帧;bwStream/bwUser 非空时,writer 在写帧前
// 向 bwlimit 申请该帧字节配额(D-4:限速计在消费端,下行不阻塞提供方读循环)。
type queuedFrame struct {
	f        *frame.Frame
	bwStream string
	bwUser   string
}

func newSession(srv *Server, conn Conn) *Session {
	nodeCN := ""
	if nc, ok := conn.(NodeCertConn); ok {
		nodeCN = strings.TrimSpace(nc.VerifiedNodeCN())
	}
	nodeSerial := ""
	if sc, ok := conn.(NodeCertSerialConn); ok {
		nodeSerial = strings.TrimSpace(sc.VerifiedNodeCertSerial())
	}
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &Session{srv: srv, conn: conn, wake: make(chan struct{}, 1),
		closed: make(chan struct{}), writerDone: make(chan struct{}),
		closeCtx: closeCtx, closeCancel: closeCancel,
		remoteIP: peerIP(conn), nodeCN: nodeCN, nodeCertSerial: nodeSerial}
}

// UserID / DeviceID / DevicePubkey / IsAuthenticated 只读快照(供测试与注册表)。
func (s *Session) UserID() string   { s.mu.RLock(); defer s.mu.RUnlock(); return s.userID }
func (s *Session) DeviceID() string { s.mu.RLock(); defer s.mu.RUnlock(); return s.deviceID }

// NodeCN 返回经 mTLS 节点口校验的客户端证书 CN(非 mTLS 连接为空)。
func (s *Session) NodeCN() string { return s.nodeCN }

// NodeCertSerial 返回经 mTLS 节点口校验的客户端证书序列号(未知为空)。
func (s *Session) NodeCertSerial() string { return s.nodeCertSerial }

// IsNodeCertAuth 该会话是否经 node_cert 鉴权成功(mTLS 节点口只允许
// node_cert;SVC_REG/LAN_AUTH_REQ 强制要求)。
func (s *Session) IsNodeCertAuth() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nodeCertAuthed
}

// markNodeCertAuth 由 handleNodeCertAuth 在校验通过后调用(finishAuth 之前)。
func (s *Session) markNodeCertAuth() {
	s.mu.Lock()
	s.nodeCertAuthed = true
	s.mu.Unlock()
}

// RemoteIP 建连远端 IP(空=连接不提供地址:测试假连接/内部流)。
// 只读常量字段,无需加锁(构造期写、运行期读)。
func (s *Session) RemoteIP() string { return s.remoteIP }

// DevicePubkey 会话设备公钥(cnf;§6)。来源=Authenticator 的 AuthResult.DevicePubkey
// (L1 首用绑定公钥/指纹);鉴权实现未提供时为空——空值不匹配任何 cnf 绑定。
func (s *Session) DevicePubkey() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.devicePubkey
}

func (s *Session) IsAuthenticated() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authed
}

// IsClosed 非阻塞判定会话是否已进入关闭流程(closed 由 Close 的 once 关闭)。
// 提供方存活位据此即时翻转,避免 Close 后仍报 online=true。
func (s *Session) IsClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// IsClosing 非阻塞判定会话是否已进入关闭流程(closing 由 closeAfter/
// closeAfterFlush/Close 置位)。ServeConn 读循环据此在关闭流程开始后立即
// 停止消费后续流水帧,而不是等 writerDone/Close 才退出。
func (s *Session) IsClosing() bool { return s.closing.Load() }

// UnknownFrameCount 被忽略的未知帧型计数(观测/测试断言)。
func (s *Session) UnknownFrameCount() int { s.mu.RLock(); defer s.mu.RUnlock(); return s.unknownFrames }

func (s *Session) markAuthed(userID, deviceID, devicePubkey string) {
	s.mu.Lock()
	s.userID, s.deviceID, s.devicePubkey, s.authed = userID, deviceID, devicePubkey, true
	s.mu.Unlock()
	s.noteInbound()    // 鉴权帧即入站活动
	s.startHeartbeat() // 服务端主动心跳(鉴权成功才起,见 heartbeat.go)
}

func (s *Session) setExpiresAt(expStr string) {
	if expStr == "" {
		return
	}
	t, err := time.Parse(time.RFC3339, expStr)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.expiresAt = t
	s.mu.Unlock()
}

// ExpiresAt 返回会话凭证到期时间(零值表示未设置)。
func (s *Session) ExpiresAt() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.expiresAt
}

// IsExpired 报告会话凭证在 now 时刻是否已到期。
func (s *Session) IsExpired(now time.Time) bool {
	exp := s.ExpiresAt()
	return !exp.IsZero() && !now.Before(exp)
}

func (s *Session) setAgentScopes(isAgent bool, scopes []string) {
	s.mu.Lock()
	s.isAgent = isAgent
	if len(scopes) > 0 {
		m := make(map[string]bool, len(scopes))
		for _, sc := range scopes {
			m[sc] = true
		}
		s.scopes = m
	} else {
		s.scopes = nil
	}
	s.mu.Unlock()
}

// IsAgent 返回会话是否属于 agent 主体。
func (s *Session) IsAgent() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isAgent || strings.HasPrefix(s.userID, "agent:")
}

// HasScope 校验当前会话是否拥有指定作用域(普通用户恒为 true)。
func (s *Session) HasScope(scope string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !(s.isAgent || strings.HasPrefix(s.userID, "agent:")) {
		return true
	}
	return s.scopes != nil && s.scopes[scope]
}

func (s *Session) countUnknown() {
	s.mu.Lock()
	s.unknownFrames++
	s.mu.Unlock()
}

// closeMarker 入队关闭哨兵:writer 把它之前的帧全部写出(Write 同步返回)后
// 才 Close——修复"队列排空≠写完成"竞态(Write 阻塞中被 Close 会截掉末帧)。
var closeMarker = &frame.Frame{}

// Enqueue 把帧压入会话发送队列(非阻塞;会话已关闭则静默丢弃)。
// 广播/ACK/ERR 全部走此入口,保证帧边界由 writer goroutine 单点序列化。
// 队列达上限(256 帧或 8MiB,PARAMS 拍板)即触发超限收尾(见 queueOverflow)。
func (s *Session) Enqueue(f *frame.Frame) {
	if s.tryEnqueue(f) == errQueueFull {
		s.queueOverflow()
	}
}

// EnqueueStreamData 入队一帧流数据并携带 Q15 计费键(streamID/userID):
// 带宽配额由 writer 在真正写帧前消费(D-4 消费端限速),因此提供方会话的
// 读循环/广播路径永不因慢客户端限速而阻塞。
func (s *Session) EnqueueStreamData(f *frame.Frame, streamID, userID string) {
	q := queuedFrame{f: f, bwStream: streamID, bwUser: userID}
	if s.tryEnqueueItem(q) == errQueueFull {
		s.queueOverflow()
	}
}

// tryEnqueue 单次入队尝试:errQueueFull=本次入队将越限(调用方走超限收尾);
// errSessionClosed=已关闭或超限后,静默丢弃。
func (s *Session) tryEnqueue(f *frame.Frame) error {
	return s.tryEnqueueItem(queuedFrame{f: f})
}

// tryEnqueueItem 带带宽归属的入队实现(Enqueue/EnqueueStreamData 共用)。
func (s *Session) tryEnqueueItem(q queuedFrame) error {
	select {
	case <-s.closed:
		return errSessionClosed
	default:
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.queueFull {
		return errSessionClosed
	}
	size := frameWireSize(q.f)
	if len(s.pending) >= maxPendingFrames || s.pendingBytes+size > maxPendingBytes {
		s.queueFull = true // 后续 Enqueue 一律静默丢弃,防重复触发收尾
		return errQueueFull
	}
	s.pending = append(s.pending, q)
	s.pendingBytes += size
	s.wakeUp()
	return nil
}

// enqueueForce 绕过 queueFull 闸直接排入(仅超限收尾的 ERR 帧用);放不下回 false。
func (s *Session) enqueueForce(f *frame.Frame) bool {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	size := frameWireSize(f)
	if len(s.pending) >= maxPendingFrames || s.pendingBytes+size > maxPendingBytes {
		return false
	}
	s.pending = append(s.pending, queuedFrame{f: f})
	s.pendingBytes += size
	return true
}

// queueOverflow 队列超限收尾:尽力回一帧 ERR_QUEUE_FULL(rid=0,retryable=true),
// writer 写出后即断连(PROTOCOL:队列满=断连);若队列已满到放不下该帧,
// Close 前不再发帧直接关。
func (s *Session) queueOverflow() {
	fr := frame.NewErrFrame(ErrQueueFullCode, "发送队列超限(256 帧或 8MiB),连接关闭(§7)", 0, true, 0)
	if !s.enqueueForce(fr) {
		s.Close()
		return
	}
	s.wakeUp()
}

// frameWireSize 帧线上字节估算(4B 长度前缀 + 8B 帧头 + 载荷),队列字节计量用。
func frameWireSize(f *frame.Frame) int {
	if f == nil {
		return 0
	}
	return 4 + frame.HeaderSize + len(f.Payload)
}

// writeLoop 消费队列写线上;写失败/写超时=对端已断,关会话。
func (s *Session) writeLoop() {
	// goroutine 入口 recover 纵深(与 dispatchSafe 互补):frame.WriteFrame /
	// MustJSONFrame 构造路径若 panic,只收尾本连接(Close 幂等),不许杀进程。
	// writerDone 必须在退出时关闭,closeAfterFlush 的「先回帧后断连」靠它同步。
	defer func() {
		close(s.writerDone)
		if r := recover(); r != nil {
			log.Printf("api: writer goroutine panic,已关闭会话: %v\n%s", r, debug.Stack())
			s.Close()
		}
	}()
	for {
		select {
		case <-s.closed:
			s.drain() // 关闭后残留帧不再有意义,直接丢弃
			return
		case <-s.wake:
		}
		for {
			s.wmu.Lock()
			var item queuedFrame
			if len(s.pending) > 0 {
				item, s.pending = s.pending[0], s.pending[1:]
				if s.pendingBytes -= frameWireSize(item.f); s.pendingBytes < 0 {
					s.pendingBytes = 0
				}
			}
			f := item.f
			full := s.queueFull
			s.wmu.Unlock()
			if f == nil {
				if full {
					s.Close() // 队列超限且已排空(ERR 已写出)→ 真断连
					return
				}
				break
			}
			if f == closeMarker {
				s.Close() // 前序帧(含顶号 ERR)已全部写出
				return
			}
			select {
			case <-s.closed:
				s.drain()
				return
			default:
			}
			// D-4 消费端限速:流数据帧在写出前才向 bwlimit 申请配额。放在
			// writer goroutine 上,慢客户端只阻塞本会话写循环,不阻塞广播方/
			// 提供方读循环。closeCtx 取消 = 会话关闭,立即放弃等待。
			if item.bwStream != "" && s.srv.bw != nil {
				if err := s.srv.bw.Wait(s.closeCtx, item.bwStream, item.bwUser, int64(len(f.Payload))); err != nil {
					s.Close()
					return
				}
			}
			// 每次写帧前设写 deadline(now+30s,PARAMS 拍板):半开连接不再
			// 永久阻塞 writer;写超时/失败即 Close。连接不支持截止期则跳过。
			if dc, ok := s.conn.(deadlineConn); ok {
				_ = dc.SetWriteDeadline(time.Now().Add(writeTimeout))
			}
			if err := frame.WriteFrame(s.conn, f); err != nil {
				s.Close()
				return
			}
		}
	}
}

// drain 清空待发队列(关闭路径)。
func (s *Session) drain() {
	s.wmu.Lock()
	s.pending = nil
	s.pendingBytes = 0
	s.wmu.Unlock()
}

// Close 幂等关闭:摘注册表 → 关 conn → 唤醒读循环。ERR_SESSION_SUPERSEDED
// 等"先回帧后断连"路径靠 Enqueue+Close 组合(队列帧先写出,见 closeAfter)。
func (s *Session) Close() {
	s.closing.Store(true)
	s.closeOnce.Do(func() {
		s.closeCancel()
		close(s.closed)
		// 流经平面清理必须在摘注册表之前:解绑该会话参与的全部流、注销其登记的
		// 服务、向对端回报 CLOSE(见 stream.go cleanupSession;不持 registry 锁)。
		s.srv.cleanupSession(s)
		s.srv.registry.Remove(s)
		_ = s.conn.Close()
		s.wakeUp()
	})
}

// closeAfter 先把帧(如顶号 ERR)入队,再排入关闭哨兵:writer 依序写完
// 帧→哨兵→Close,保证"先回帧后断连"(§3.4/§7)在任何调度下成立。
func (s *Session) closeAfter(f *frame.Frame) {
	s.closing.Store(true)
	s.Enqueue(f)
	s.Enqueue(closeMarker)
}

// flushCloseTimeout 「先回 ERR 后断连」的最大等待(防慢连接拖住读循环)。
const flushCloseTimeout = 2 * time.Second

// waitWriterDone 等待 writer goroutine 真正退出(≤flushCloseTimeout);超时
// 仅记日志并强制 Close(慢连接/写阻塞时读循环不被无限拖住)。writerDone 由
// writeLoop 退出时关闭,closeAfterFlush/关闭后的 ServeConn 都靠它同步。
func (s *Session) waitWriterDone() {
	select {
	case <-s.writerDone:
	case <-time.After(flushCloseTimeout):
		log.Printf("api: 等待 writer 退出超时(%s),强制关闭会话", flushCloseTimeout)
		s.Close()
	}
}

// closeAfterFlush 尽力写出 f 后断连,并**等待 writer 真正写完**(≤flushCloseTimeout)。
// 与 closeAfter 的区别=调用方在此同步等 writerDone:因此不会出现「ServeConn
// 返回 → defer Close 先关连接 → 队列里的 ERR 被 drain 丢弃」的竞态——这正是
// 审计 M-4 违例 ③(声明 20MiB 超限帧只收到静默 EOF、ERR_FRAME_TOO_LARGE 从未
// 送达)的根因。写不进(对端不读/写超时/队列满)时仅记日志并强制 Close。
func (s *Session) closeAfterFlush(f *frame.Frame) {
	s.closing.Store(true)
	if f != nil {
		// 用 tryEnqueue 拿到入队结果:写不进(队列满/已关闭)时记日志,继续走关闭。
		if err := s.tryEnqueue(f); err != nil {
			log.Printf("api: 断连前 ERR 帧未能入队(%v),按尽力而为继续关闭", err)
		}
	}
	s.Enqueue(closeMarker)
	s.waitWriterDone()
}

func (s *Session) wakeUp() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// __APPEND_REGISTRY__

// userKeys 生成用户键候选(经 principal 型解析:裸 uid ↔ user:<id>;
// agent:<id> 仅保留自身键,绝不衍生 user:agent:*)。
func userKeys(userID string) []string {
	if userID == "" {
		return nil
	}
	p, err := principal.ParseOrUser(userID)
	if err != nil {
		// 非规范主体(历史脏值):按原样单键查询,不派生任何前缀候选。
		return []string{userID}
	}
	return p.RegistryKeys()
}

// KickNode 关闭某节点(证书 CN==nodeID)的全部在线会话,返回关闭条数。
// 节点会话在注册表的键是 "node:<cn>",但为防历史/别名键漏网,遍历全部会话
// 并按 NodeCN() 精确匹配去重;快照后锁外关会话(closeAfterFlush 会阻塞等待
// writer 退出,不得持注册表锁)。
func (r *Registry) KickNode(nodeID, code, message string) int {
	if nodeID == "" {
		return 0
	}
	seen := map[*Session]bool{}
	var sessions []*Session
	r.mu.RLock()
	for _, set := range r.users {
		for s := range set {
			if seen[s] || s.NodeCN() != nodeID {
				continue
			}
			seen[s] = true
			sessions = append(sessions, s)
		}
	}
	r.mu.RUnlock()
	for _, s := range sessions {
		s.closeAfterFlush(errFromCode(code, message, 0))
	}
	return len(sessions)
}

// KickDevice 立即关闭某用户指定设备当前在线连接(管理端撤销设备/登出;满足
// adminapi.SessionKicker)。按 userID+deviceID 精确查表,防不同用户同 device_id 误踢。
func (r *Registry) KickDevice(userID, deviceID string) {
	if userID == "" || deviceID == "" {
		return
	}
	r.mu.RLock()
	var s *Session
	for _, k := range userKeys(userID) {
		if sess := r.devices[deviceKey(k, deviceID)]; sess != nil {
			s = sess
			break
		}
	}
	r.mu.RUnlock()
	if s == nil {
		return
	}
	s.closeAfterFlush(errFromCode(ErrSessionSuperseded, "该设备已被管理端撤销(§3.4)", 0))
}

// KickUser 关闭某用户的**全部**在线连接(管理端停用/踢线用)。返回关闭条数。
// code 由调用方给:停用=ERR_ACCOUNT_DISABLED(凭证已吊销,不应重连),排障踢线=
// ERR_SESSION_SUPERSEDED(凭证仍在,可重连)。
func (r *Registry) KickUser(userID, code, message string) int {
	return r.kickUser(userID, "", code, message)
}

// KickUserExcept 关闭某用户除 exceptDeviceID 外的全部在线连接(改密保活发起设备)。
func (r *Registry) KickUserExcept(userID, exceptDeviceID, code, message string) int {
	return r.kickUser(userID, exceptDeviceID, code, message)
}

func (r *Registry) kickUser(userID, exceptDeviceID, code, message string) int {
	// 注册表的 user 轴键是 principal("user:<id>",见 markAuthed),而管理端传的是
	// 裸 uid。两种写法都要认,否则踢线静默变成 0(2026-10-29 定点复现发现)。
	seen := map[*Session]bool{}
	var sessions []*Session
	for _, k := range userKeys(userID) {
		for _, s := range r.SessionsOf(k) {
			if exceptDeviceID != "" && s.DeviceID() == exceptDeviceID {
				continue
			}
			if !seen[s] {
				seen[s] = true
				sessions = append(sessions, s)
			}
		}
	}
	for _, s := range sessions {
		s.closeAfterFlush(errFromCode(code, message, 0))
	}
	return len(sessions)
}
