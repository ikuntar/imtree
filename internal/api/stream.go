// stream.go:流经平面控制面(STREAM_OPEN/CLOSE、SVC_REG/SVC_LIST)+DATA 哑管道路由。
//
// 哑管道不变量(DESIGN 裁决/§6.2,协议级):路由层只按 stream_id/服务条目
// 转发字节与控制帧,禁止解析 DATA 载荷、禁止改写;内层协议对网关不可见。
//
// 已升级为 RID 流标签(v1 无 yamux):§6.2 冻结「DATA 只出现在对应数据流
// 上」,而 v1 帧头无 stream_id 字段——改用帧头 RID 作流标签(协议约定,
// 三包同实现):① 客户端发 STREAM_OPEN 时帧头 RID=r 即该流数据标签,此后
// 该流双向 DATA 的帧头 RID 都等于对应腿的标签;② 提供方腿用网关分配的唯一
// prid(每提供方会话一个单调递增计数器,防不同客户端 RID 撞号),转发
// STREAM_OPEN/上行 DATA 时把帧头 RID 改写为 prid,下行 DATA 按 (提供方会话,
// prid) 反查后改写回客户端 r;③ 改写头 RID 必须拷贝帧(载荷切片共用),
// 严禁原地改;④ DATA 归属只按 RID 查(byCliRID/byProvRID),不再有「单活跃流
// 回退」——随机 RID/迟到 DATA 一律无归属丢弃,防跨流串字节。提供方非会话化时
// provRID=0,上行帧原样透传不改写。CLOSE 仍靠载荷 stream_id 定位,头 RID 不
// 改写。帧二进制格式零改动;yamux 接入时仅替换「DATA 归属判定」一处。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/audit"
	"imtree/internal/bwlimit"
	"imtree/internal/frame"
	"imtree/internal/principal"
	"imtree/internal/services"
)

// PARAMS 并发闸拍板值(流经平面):每用户 in-flight bulk 流上限、每用户等待
// 队列上限、排队超时。超上限入 FIFO 队列(延迟 ACK),队列满即刻回
// ERR_QUEUE_FULL(带 queue_pos);排队超时出队回 ERR_QUEUE_FULL(retryable)。
const (
	MaxUserInflightStreams = 3                // 每用户 in-flight bulk 流 ≤3
	MaxUserStreamQueue     = 20               // 每用户等待队列 ≤20
	MaxUserProxyStreams    = 8                // 每用户 /proxy/ 并发流 ≤8
	maxSvcRegServices      = 64               // 单次 SVC_REG 最大服务条目数
	maxSvcRegShares        = 64               // 单次 SVC_REG 最大共享目录条目数
	streamQueueTimeout     = 10 * time.Minute // 排队超时(超时出队回 ERR_QUEUE_FULL)
)

// queuedOpen 一条因并发闸满而排队的 STREAM_OPEN(延迟 ACK:入队时**不回**任何帧,
// 客户端等 ACK 后才发 DATA)。granted 置位即已授槽(超时回调据此放行,幂等);
// resume 由授槽方调用(绑定+转发提供方+回 ACK),timeout 由排队超时调用(回 ERR)。
type queuedOpen struct {
	userID  string
	client  *Session
	resume  func()
	timeout func()
	timer   *time.Timer
	granted bool
}

// SetServices 注入服务注册表(装配期;nil=STREAM/SVC 帧回 ERR_INTERNAL)。
func (s *Server) SetServices(r *services.Registry) { s.services = r }

// SetStreams 注入 STREAM 路由表(装配期;newStreamRouter() 构造)。
func (s *Server) SetStreams(r *streamRouter) { s.streams = r }

// SetBWLimit 注入三层字节限速器(Q15;nil=不限)。装配期写、运行期只读。
func (s *Server) SetBWLimit(b *bwlimit.Limiter) { s.bw = b }

// streamBinding 一条服务流两端绑定(client=发起端,provider=提供方)。
// streamID 为客户端自选 ID(仅在 client 会话内唯一),provStreamID 为网关
// 分配的全局唯一提供方流 ID(防止跨用户撞号或覆盖提供方 noded.byStream)。
// cliRID/provRID 是两端流标签(帧头 RID):cliRID 客户端自选,provRID 网关
// 分配(每提供方会话单调递增唯一,防不同客户端的 RID 撞号)。
type streamBinding struct {
	streamID       string
	provStreamID   string
	serviceID      string
	client         *Session
	provider       services.Provider
	cliRID         uint32
	provRID        uint32
	shareID        string // 临时转发来源(空=普通流；撤销时 CloseByShare 据此断流)
	proxySlotOwner string // 非空时为 /proxy/ 并发槽归属主体(解绑时释放)
	// ---- 网关内部拨号的附加落点(client==nil 时启用,见 httpproxy.go)----
	// 网关自己作为发起端(HTTP 七层代理)时没有客户端会话可投递:提供方腿的
	// DATA/CLOSE 交 sink,STREAM_OPEN 的 ACK/ERR 交 openAck。client!=nil 的
	// 普通流两个字段均为零值,行为与升级前完全一致。
	sink    func(*frame.Frame)
	openAck chan *frame.Frame
}

// sinkNote 会话拆除时要投递的「内部拨号流收尾通知」(r.mu 外执行,避免回调
// 期间持路由表锁)。
type sinkNote struct {
	streamID string
	sink     func(*frame.Frame)
}

// ridKey (会话,帧头 RID) 复合键:不同会话/不同腿的 RID 相互独立,避免撞号。
type ridKey struct {
	sess *Session
	rid  uint32
}

// cliStreamKey (客户端会话,客户端 stream_id) 复合键:跨用户 stream_id 彻底隔离。
type cliStreamKey struct {
	sess     *Session
	streamID string
}

// StreamAuthorizer 流经平面连接授权器(可选注入面)。CanConnect 判定 userID 是否
// 有权连接服务条目 ent。默认(未注入)=内置模型「仅属主可连」;需要 ACL/grant
// 时由上层注入实现。注意:实现可能被在注册表读锁外调用,但不得重入本包注册表。
type StreamAuthorizer interface {
	CanConnect(userID string, ent *services.Entry) bool
}

// defaultCanConnect 内置默认授权模型(拍板默认,可否决的假设):服务属主
// (Entry.Owner=真实属主账号主体 "user:<uid>")永远可连自己的服务;非属主在
// 无显式授权器时一律拒绝。principal.Same 兼容历史裸 uid/user: 前缀。
func defaultCanConnect(userID string, ent *services.Entry) bool {
	return ent != nil && ent.Owner != "" && principal.Same(ent.Owner, userID)
}

// streamRouter provStreamID ↔ 两端绑定表(并发安全)。
// byStream 以全局唯一 provStreamID 为键;byCliStream 按 (客户端会话,客户端 stream_id)
// 隔离;两轴流标签:byCliRID 按 (客户端,cliRID)、byProvRID 按 (提供方,provRID)。
type streamRouter struct {
	mu            sync.Mutex
	byStream      map[string]*streamBinding
	byCliStream   map[cliStreamKey]*streamBinding
	byCliRID      map[ridKey]*streamBinding
	byProvRID     map[ridKey]*streamBinding
	pridSeq       map[*Session]uint32
	provStreamSeq atomic.Uint64
	// authz 可选授权器(装配期写、运行期只读;nil=内置默认「仅属主可连」)。
	// 经 SetAuthorizer 注入,Server.SetStreamAuthorizer 转调。
	authz StreamAuthorizer
	// registered 记录每会话成功注册过的 nodeID(断连清理时据以 Unregister;
	// 惰性初始化,兼容直接构造 streamRouter{} 的路径)。
	registered map[*Session][]string
	// 并发闸(PARAMS 拍板):每用户 in-flight bulk 流计数 + FIFO 等待队列。
	// 独立 capMu(与 r.mu 分开,避免与绑定路径锁序交叉);惰性初始化。
	capMu         sync.Mutex
	inflight      map[string]int
	proxyInflight map[string]int
	queues        map[string][]*queuedOpen
}

// NewStreamRouter 建空路由表(导出:装配在 cmd 层)。
func NewStreamRouter() *streamRouter {
	return &streamRouter{
		byStream:      map[string]*streamBinding{},
		byCliStream:   map[cliStreamKey]*streamBinding{},
		byCliRID:      map[ridKey]*streamBinding{},
		byProvRID:     map[ridKey]*streamBinding{},
		pridSeq:       map[*Session]uint32{},
		registered:    map[*Session][]string{},
		inflight:      map[string]int{},
		proxyInflight: map[string]int{},
		queues:        map[string][]*queuedOpen{},
	}
}

// nextProvStreamID 生成网关全局唯一的提供方流 ID(普通客户端流与网关拨号互不碰撞)。
func (r *streamRouter) nextProvStreamID() string {
	return fmt.Sprintf("gw-st-%d", r.provStreamSeq.Add(1))
}

// acquireProxySlot 占用一个 /proxy/ 单用户并发槽;超限返回 false。
func (r *streamRouter) acquireProxySlot(principal string) bool {
	if principal == "" {
		return false
	}
	r.capMu.Lock()
	defer r.capMu.Unlock()
	if r.proxyInflight == nil {
		r.proxyInflight = map[string]int{}
	}
	if r.proxyInflight[principal] >= MaxUserProxyStreams {
		return false
	}
	r.proxyInflight[principal]++
	return true
}

// releaseProxySlot 释放一个 /proxy/ 单用户并发槽(幂等,下限 0)。
func (r *streamRouter) releaseProxySlot(principal string) {
	if principal == "" {
		return
	}
	r.capMu.Lock()
	defer r.capMu.Unlock()
	if r.proxyInflight[principal] > 1 {
		r.proxyInflight[principal]--
	} else {
		delete(r.proxyInflight, principal)
	}
}

// SetAuthorizer 注入连接授权器(装配期;nil=回内置「仅属主可连」)。
func (r *streamRouter) SetAuthorizer(a StreamAuthorizer) { r.authz = a }

// canConnect 用注入授权器(或内置默认)判定用户能否连接条目。
func (r *streamRouter) canConnect(userID string, ent *services.Entry) bool {
	if r.authz != nil {
		return r.authz.CanConnect(userID, ent)
	}
	return defaultCanConnect(userID, ent)
}

// SetStreamAuthorizer 为 Server 注入流经平面连接授权器(装配期;可选)。
// 授权器存放于 streamRouter;流经平面未装配时静默忽略(无 STREAM 帧可达)。
// 未注入时回内置模型「仅属主可连」(defaultCanConnect)。
func (s *Server) SetStreamAuthorizer(a StreamAuthorizer) {
	if s.streams != nil {
		s.streams.SetAuthorizer(a)
	}
}

// canConnect 判定 userID 能否连接服务条目 ent:有授权器表则用其(经 streams),
// 否则回内置默认模型(仅属主)+ 服务绑群(bind_conv 成员)+ grants 显式授权
// (拍板1共享入口:非属主持 'svc:connect' 未撤销未过期授权也放行)。
// streams 未装配时同此判定。放行顺序:属主 → 绑定会话成员 → 共享目录会话成员
// → 显式 grant,任一命中即放行(各分支互不短路其它分支的取数)。
//
// devicePubkey=会话设备公钥(§6 cnf):grant 带 cnf 绑定时仅绑定设备放行;
// 取不到会话公钥时传空 → 绑定授权一律拒(安全方向)。会话设备公钥的接线点是
// Authenticator 填 AuthResult.DevicePubkey(见 doc.go):auth 适配器提供后本路径
// 自动启用,当前 auth_adapter 未填=空,故 cnf 绑定授权暂按「拒」处理(明示降级)。
func (s *Server) canConnect(userID, devicePubkey string, ent *services.Entry) bool {
	// 临时访客(App agent token)：只按 temp_sessions 授权，不查 grants；
	// 命中缓存为 O(1)，未命中才读一次 temp 表。
	if s.temp != nil && strings.HasPrefix(userID, "agent:") && ent != nil {
		if s.temp.allowAgent(context.Background(), userID, ent.ID, ownerBare(ent.Owner)) {
			return true
		}
	}
	if s.streams != nil && s.streams.authz != nil {
		// 显式授权器(ACL/上层实现)自行决定策略;其接口不含设备维度,
		// 故 cnf 绑定语义不在此分支生效(需上层自行扩展)。
		return s.streams.authz.CanConnect(userID, ent)
	}
	if defaultCanConnect(userID, ent) {
		return true
	}
	// 第二条放行路径(§6.1 服务 ACL 随会话,G-5 的 conv_share):服务 bind_conv
	// 非空且请求者是该会话成员 → 放行。成员资格每次现查(退群立即失效);
	// 取数/成员判定失败一律不放行(失败方向=拒)。
	if s.svcConvMember(userID, ent) {
		return true
	}
	// 第三/四条放行路径(§4 共享目录):目标服务对应 shares 行,请求者是
	// bind_conv 会话成员,或持有 share 级 dav:mount/file:read 显式授权(与
	// 属主/grant 并列)。未挂载且无授权=拒;取数失败一律不放行(失败方向=拒)。
	if s.shareAccess(userID, devicePubkey, ent) {
		return true
	}
	// 显式授权路径:grants 表判定(principal 裸/前缀双候选由 store 层处理;
	// cnf 绑定比对由 store.CheckGrant 按 devicePubkey 完成;设备公钥来源见
	// AuthResult.DevicePubkey——未接通前传空=绑定授权拒,安全方向)。
	if ent == nil {
		return false
	}
	if gs, ok := s.store.(interface {
		CheckGrant(principal, resource, perm, devicePubkey string, now int64) (bool, error)
	}); ok {
		ok, err := gs.CheckGrant(userID, "svc:"+ent.ID, "svc:connect", devicePubkey, time.Now().Unix())
		return err == nil && ok
	}
	return false
}

// nextProvRID 给提供方会话分配单调递增唯一 prid(每会话独立计数器)。
// ps==nil(提供方非会话化)→ 返回 0 不登记,该流上行 DATA 原样透传不改写。
func (r *streamRouter) nextProvRID(ps *Session) uint32 {
	if ps == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pridSeq[ps]++
	return r.pridSeq[ps]
}

// ---------------------------------------------------------------- 并发闸

// acquireOrEnqueue 每用户并发闸决策:in-flight < MaxUserInflightStreams → 立即
// 授槽(ok=true,计数 +1,调用方随后跑 resume);否则入 FIFO 队列(ok=false,
// pos>0 为队位 1-based);队列已满(≥MaxUserStreamQueue)返回 ok=false,pos=0
// (调用方立即回 ERR_QUEUE_FULL)。resume/timeout 在 capMu 之外执行,绝不嵌套。
func (r *streamRouter) acquireOrEnqueue(userID string, client *Session, resume, timeout func()) (ok bool, pos int) {
	r.capMu.Lock()
	defer r.capMu.Unlock()
	if r.inflight == nil {
		r.inflight = map[string]int{}
	}
	if r.queues == nil {
		r.queues = map[string][]*queuedOpen{}
	}
	if r.inflight[userID] < MaxUserInflightStreams {
		r.inflight[userID]++
		return true, 0
	}
	if len(r.queues[userID]) >= MaxUserStreamQueue {
		return false, 0 // 队列满:由调用方回 ERR_QUEUE_FULL(queue_pos=在飞数)
	}
	qo := &queuedOpen{userID: userID, client: client, resume: resume, timeout: timeout}
	qo.timer = time.AfterFunc(streamQueueTimeout, func() { r.expireQueued(qo) })
	r.queues[userID] = append(r.queues[userID], qo)
	return false, len(r.queues[userID]) // 队位(1-based)
}

// releaseSlot 释放一个 in-flight 槽位:计数递减后,若该用户有排队者则弹出队首
// 授予槽位(计数不变,先递减再递增)并在 capMu 外跑其 resume(绑定+转发+ACK)。
// 由解绑(handleStreamClose)与会话拆除(UnbindSession)路径调用;幂等(下限 0)。
func (r *streamRouter) releaseSlot(userID string) {
	if userID == "" {
		return
	}
	r.capMu.Lock()
	if r.inflight[userID] > 0 {
		r.inflight[userID]--
	}
	var next *queuedOpen
	if q := r.queues[userID]; len(q) > 0 {
		next, r.queues[userID] = q[0], q[1:]
		if len(r.queues[userID]) == 0 {
			delete(r.queues, userID)
		}
		next.granted = true
		if next.timer != nil {
			next.timer.Stop()
		}
		r.inflight[userID]++ // 队首占回刚释放的槽
	}
	r.capMu.Unlock()
	if next != nil && next.resume != nil {
		next.resume()
	}
}

// expireQueued 排队超时回调:仍未被授予槽位 → 出队并回 ERR_QUEUE_FULL(retryable);
// 已授槽(granted)则忽略(竞态下 releaseSlot 已接管)。
func (r *streamRouter) expireQueued(qo *queuedOpen) {
	r.capMu.Lock()
	if qo.granted {
		r.capMu.Unlock()
		return
	}
	q := r.queues[qo.userID]
	for i, x := range q {
		if x == qo {
			q = append(q[:i], q[i+1:]...)
			break
		}
	}
	if len(q) == 0 {
		delete(r.queues, qo.userID)
	} else {
		r.queues[qo.userID] = q
	}
	r.capMu.Unlock()
	if qo.timeout != nil {
		qo.timeout()
	}
}

// dropQueuedForSession 会话拆除:移除该会话的全部排队 STREAM_OPEN(停其超时定时器;
// 排队者未持 in-flight 槽,故不动计数)。须在 UnbindSession 释放槽之前调用,避免把
// 队首授予已死会话。
func (r *streamRouter) dropQueuedForSession(sess *Session) {
	if sess == nil {
		return
	}
	r.capMu.Lock()
	defer r.capMu.Unlock()
	for uid, q := range r.queues {
		kept := q[:0]
		for _, x := range q {
			if x.client == sess {
				if x.timer != nil {
					x.timer.Stop()
				}
				continue
			}
			kept = append(kept, x)
		}
		if len(kept) == 0 {
			delete(r.queues, uid)
		} else {
			r.queues[uid] = kept
		}
	}
}

// inflightOf 某用户当前 in-flight 流数(观测:ERR_QUEUE_FULL 载荷 queue_pos 用)。
func (r *streamRouter) inflightOf(userID string) int {
	r.capMu.Lock()
	defer r.capMu.Unlock()
	return r.inflight[userID]
}

func (r *streamRouter) bind(b *streamBinding) {
	if b.provStreamID == "" {
		b.provStreamID = b.streamID
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byCliStream == nil {
		r.byCliStream = map[cliStreamKey]*streamBinding{}
	}
	r.byStream[b.provStreamID] = b
	// 客户端腿的流标签与会话级 stream_id 无论提供方是否会话化都必须登记,
	// 否则该流只有下行能走、上行 DATA/CLOSE 永远无归属。
	if b.client != nil {
		r.byCliStream[cliStreamKey{b.client, b.streamID}] = b
		r.byCliRID[ridKey{b.client, b.cliRID}] = b
	}
	// 提供方腿标签只在提供方会话化时存在(需会话做键 + prid 分配)。
	if ps, ok := b.provider.Ref.(*Session); ok {
		r.byProvRID[ridKey{ps, b.provRID}] = b
	}
}

// unbind 摘除单条绑定(按 provStreamID)并释放其占用的并发槽。
// 槽释放须在 r.mu 之外执行(授予路径会回调 bind 重新取 r.mu)。
func (r *streamRouter) unbind(provStreamID string) {
	r.mu.Lock()
	b, ok := r.byStream[provStreamID]
	var uid, proxyOwner string
	if ok {
		if b.client != nil {
			uid = b.client.UserID()
		}
		proxyOwner = b.proxySlotOwner
		r.unbindLocked(provStreamID)
	}
	r.mu.Unlock()
	if ok {
		if proxyOwner != "" {
			r.releaseProxySlot(proxyOwner)
		}
		if uid != "" {
			r.releaseSlot(uid)
		}
	}
}

// unbindLocked 摘除单条绑定(调用方须持 r.mu)。仅在映射仍指向本绑定时清理,
// 避免抹掉同会话更新的流(多流并发)。
func (r *streamRouter) unbindLocked(provStreamID string) {
	b, ok := r.byStream[provStreamID]
	if !ok {
		return
	}
	if b.client != nil {
		if r.byCliStream != nil {
			if k := (cliStreamKey{b.client, b.streamID}); r.byCliStream[k] == b {
				delete(r.byCliStream, k)
			}
		}
		if k := (ridKey{b.client, b.cliRID}); r.byCliRID[k] == b {
			delete(r.byCliRID, k)
		}
	}
	if ps, ok := b.provider.Ref.(*Session); ok {
		if k := (ridKey{ps, b.provRID}); r.byProvRID[k] == b {
			delete(r.byProvRID, k)
		}
	}
	delete(r.byStream, provStreamID)
}

// binding 按提供方全局唯一 provStreamID 定位绑定。
func (r *streamRouter) binding(provStreamID string) (*streamBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byStream[provStreamID]
	return b, ok
}

// cliBinding 按 (客户端会话, 客户端 stream_id) 定位绑定。
func (r *streamRouter) cliBinding(sess *Session, streamID string) (*streamBinding, bool) {
	if sess == nil || streamID == "" {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byCliStream == nil {
		return nil, false
	}
	b, ok := r.byCliStream[cliStreamKey{sess, streamID}]
	return b, ok
}

// owns 判定 sess 是否为绑定的一端(发起端或提供方会话,CLOSE 归属校验用)。
// 无锁:只读绑定字段,调用方自行保证绑定的生命周期(取用后不被并发销毁)。
func (r *streamRouter) owns(b *streamBinding, sess *Session) bool {
	if b == nil || sess == nil {
		return false
	}
	if b.client == sess {
		return true
	}
	if ps, ok := b.provider.Ref.(*Session); ok && ps == sess {
		return true
	}
	return false
}

// closeFrameFor 构造会话拆除时发给对端的 CLOSE 帧:error_code/reason 由调用方传入
// (§7)。节点掉线=ERR_NODE_OFFLINE/"node offline";心跳失联=ERR_STREAM_TIMEOUT/
// "session idle timeout"。参照 closeStreamsForSession 的回帧逻辑,参数化错误码/原因。
func closeFrameFor(streamID, code, reason string) *frame.Frame {
	return frame.MustJSONFrame(frame.TypeClose, 0, frame.ClosePayload{
		StreamID: &streamID, Reason: reason, ErrorCode: code,
	})
}

// unbindSessionWithReason 会话拆除/心跳失联的统一解绑路径:摘除该会话参与的
// 全部流绑定(双向对称),向**另一端**发 CLOSE(code/reason 由调用方给),清
// 标签表/计数器,并在锁外投递内部拨号收尾通知、释放每用户并发槽。
//
// 关键安全点:
//   - client==nil 的网关内部拨号流没有会话对端,CLOSE 交 sink;绝不对 nil
//     会话调 Enqueue;
//   - provider 非会话化(ps==nil)时 Send 原样发 CLOSE,不改写;
//   - sink 回调与 releaseSlot 都在 r.mu 之外执行,绝不持路由表锁回调拨号方
//     或授槽 resume;
//   - 先摘本会话排队 STREAM_OPEN,避免释放槽时把队首授予已死会话。
//
// 幂等;锁序:只持 r.mu(及 dropQueued 的 capMu,不嵌套)。
func (r *streamRouter) unbindSessionWithReason(sess *Session, code, reason string) {
	if sess == nil {
		return
	}
	r.dropQueuedForSession(sess)
	r.mu.Lock()
	var released []string      // 本会话摘除的流的发起端 userID(槽释放须在 r.mu 外)
	var releasedProxy []string // 本会话摘除的 /proxy/ 流归属主体(槽释放须在 r.mu 外)
	var internal []sinkNote    // 网关内部拨号流(client==nil)的收尾通知(同样在锁外投递)
	for id, b := range r.byStream {
		if !r.owns(b, sess) {
			continue
		}
		provSID := b.provStreamID
		if provSID == "" {
			provSID = id
		}
		switch {
		case b.client == nil:
			// 网关内部拨号(httpproxy,见 httpproxy.go):没有会话对端可投递,
			// CLOSE 交拨号方 sink,让在途 HTTP 请求立刻失败而不是等到超时。
			if b.sink != nil {
				internal = append(internal, sinkNote{streamID: provSID, sink: b.sink})
			}
		case b.client == sess:
			// 本会话是发起端 → 通知提供方(用提供方流 ID);自环(提供方亦本会话)则不发。
			if ps, ok := b.provider.Ref.(*Session); !ok || ps != sess {
				if b.provider.Send != nil {
					b.provider.Send(closeFrameFor(provSID, code, reason))
				}
			}
		default:
			// 本会话是提供方 → 通知发起端(用客户端原 stream_id)。
			b.client.Enqueue(closeFrameFor(b.streamID, code, reason))
		}
		if b.proxySlotOwner != "" {
			releasedProxy = append(releasedProxy, b.proxySlotOwner)
		}
		if b.client != nil {
			released = append(released, b.client.UserID())
		}
		r.unbindLocked(id)
	}
	// 彻底清扫标签表/计数器里的本会话键(防绑定被并发覆盖后残留导致指针泄漏)。
	for k := range r.byCliStream {
		if k.sess == sess {
			delete(r.byCliStream, k)
		}
	}
	for k := range r.byCliRID {
		if k.sess == sess {
			delete(r.byCliRID, k)
		}
	}
	for k := range r.byProvRID {
		if k.sess == sess {
			delete(r.byProvRID, k)
		}
	}
	delete(r.pridSeq, sess)
	r.mu.Unlock()
	// 内部拨号收尾(锁外投递:不持路由表锁回调拨号方,避免锁序交叉)。
	for _, n := range internal {
		n.sink(closeFrameFor(n.streamID, code, reason))
	}
	// 槽释放(及其触发的队首授槽 resume)在 r.mu 外执行,避免锁序交叉/重入。
	for _, po := range releasedProxy {
		r.releaseProxySlot(po)
	}
	for _, uid := range released {
		r.releaseSlot(uid)
	}
}

// UnbindSession 会话拆除路径(节点掉线):委托统一解绑函数,错误码/原因固定
// ERR_NODE_OFFLINE/"node offline"(§7)。
func (r *streamRouter) UnbindSession(sess *Session) {
	r.unbindSessionWithReason(sess, ErrNodeOfflineCode, "node offline")
}

// noteRegistered 登记某会话成功注册过的 nodeID(断连清理时据以 Unregister)。
func (r *streamRouter) noteRegistered(sess *Session, nodeID string) {
	if sess == nil || nodeID == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.registered == nil {
		r.registered = map[*Session][]string{}
	}
	for _, n := range r.registered[sess] {
		if n == nodeID {
			return
		}
	}
	r.registered[sess] = append(r.registered[sess], nodeID)
}

// takeRegistered 取出并清除某会话登记过的 nodeID 列表(一次性;清理用)。
func (r *streamRouter) takeRegistered(sess *Session) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := r.registered[sess]
	delete(r.registered, sess)
	return ids
}

// lookupByCliRID 按 (客户端会话,帧头 RID) 定位绑定(客户端腿发来的 DATA)。
func (r *streamRouter) lookupByCliRID(sess *Session, rid uint32) (*streamBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byCliRID[ridKey{sess, rid}]
	return b, ok
}

// lookupByProvRID 按 (提供方会话,prid) 定位绑定(提供方腿发来的 DATA)。
func (r *streamRouter) lookupByProvRID(sess *Session, rid uint32) (*streamBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byProvRID[ridKey{sess, rid}]
	return b, ok
}

// ---------------------------------------------------------------- 帧构造

// ackFrame 通用 ACK(rid 回填 + rid_ref,§2.3)。
func ackFrame(rid uint32, detail map[string]any) *frame.Frame {
	ref := uint64(rid)
	ok := true
	return frame.MustJSONFrame(frame.TypeAck, rid, frame.AckPayload{
		RIDRef: &ref, OK: &ok, Detail: detail,
	})
}

// copyWithRID 拷贝帧并改写帧头 RID(帧被多处 Enqueue 共享,严禁原地改);
// 载荷切片共用不做字节拷贝——哑管道禁止触碰 DATA 载荷(§6.2)。
func copyWithRID(f *frame.Frame, rid uint32) *frame.Frame {
	nf := &frame.Frame{Header: f.Header, Payload: f.Payload}
	nf.RID = rid
	return nf
}

// ---------------------------------------------------------------- handlers

type svcOwnerChecker interface {
	CheckNodeServicesOwnership(ctx context.Context, nodeID, registeredBy string, serviceIDs []string) error
}

// handleSvcReg 提供方全量覆盖式注册(§6.1 幂等;冲突→ERR_SVC_CONFLICT)。
func (srv *Server) handleSvcReg(sess *Session, f *frame.Frame) {
	if srv.services == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "服务注册表未装配", f.RID))
		return
	}
	var p frame.SvcRegPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "SVC_REG 载荷非法: "+err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if len(p.Services) > maxSvcRegServices || len(p.Shares) > maxSvcRegShares {
		sess.Enqueue(errFromCode(ErrBadFrameCode,
			fmt.Sprintf("SVC_REG 条目超限(services≤%d, shares≤%d)", maxSvcRegServices, maxSvcRegShares), f.RID))
		return
	}
	if srv.requireNodeMTLS && sess.NodeCN() == "" {
		srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID, "svc_reg_denied:non_mtls", true)
		sess.Enqueue(errFromCode(ErrScopeDenied, "SVC_REG 仅允许经 mTLS 节点口(:8445)注册", f.RID))
		return
	}
	if srv.requireNodeMTLS && !sess.IsNodeCertAuth() {
		srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID, "svc_reg_denied:not_node_cert_auth", true)
		sess.Enqueue(errFromCode(ErrScopeDenied, "SVC_REG 仅允许 node_cert 鉴权的节点会话注册", f.RID))
		return
	}
	if cn := sess.NodeCN(); cn != "" && cn != *p.NodeID {
		srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID, "svc_reg_denied:cn_mismatch:"+cn, true)
		sess.Enqueue(errFromCode(ErrScopeDenied, "节点证书 CN 与 node_id 不一致", f.RID))
		return
	}
	// 资源属主:优先 SVC_REG.owner(真实账号),旧 password 节点会话可回退会话用户;
	// node_cert 节点不建账号,必须显式 owner。解析后注册表/DB 的属主均用它。
	ownerPrincipal, ownerUID, oerr := srv.resolveNodeOwner(sess, &p)
	if oerr != nil {
		if errors.Is(oerr, errNodeOwnerDenied) {
			srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID,
				"svc_reg_denied:owner:"+oerr.Error(), true)
			sess.Enqueue(errFromCode(ErrScopeDenied, oerr.Error(), f.RID))
		} else {
			log.Printf("api: 解析节点属主失败(%s): %v", *p.NodeID, oerr)
			sess.Enqueue(errFromCode(ErrInternalCode, "解析节点属主失败", f.RID))
		}
		return
	}
	// 自助注册节点强制校验:吊销/属主停用 → revoked;属主非绑定账号或证书
	// 序列号非当前会话证书 → self_binding。legacy/静态节点(Found=false 或
	// Source!="self")保持原行为。
	if st, err := srv.nodeEnrollment(*p.NodeID); err != nil {
		srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID, "svc_reg_denied:enroll_lookup_error", true)
		sess.Enqueue(errFromCode(ErrScopeDenied, "节点注册状态查询失败", f.RID))
		return
	} else if st.Found && st.Source == "self" {
		if st.Revoked || st.OwnerDisabled {
			srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID, "svc_reg_denied:revoked", true)
			sess.Enqueue(errFromCode(ErrScopeDenied, "节点已吊销或属主已停用", f.RID))
			return
		}
		if st.EnrolledBy == "" || ownerUID != st.EnrolledBy || !strings.EqualFold(st.CertSerial, sess.NodeCertSerial()) {
			srv.auditEvent(sess.UserID(), audit.ActionAdminOp, "node:"+*p.NodeID, "svc_reg_denied:self_binding", true)
			sess.Enqueue(errFromCode(ErrScopeDenied, "节点属主或证书与登记绑定不一致", f.RID))
			return
		}
		// 安全策略:自助注册节点不允许通告无认证明文 LAN 直连(direct_hint="lan" / node.lan),
		// 强制收敛为 relay(保留 TLS 1.3 + 票据核验的 node.relay / lan_relay 通道)。
		for i := range p.Services {
			if p.Services[i].DirectHint == "lan" {
				p.Services[i].DirectHint = "relay"
			}
			if p.Services[i].Node != nil {
				delete(p.Services[i].Node, "lan")
			}
		}
	}
	if oc, ok := srv.store.(svcOwnerChecker); ok {
		ids := make([]string, 0, len(p.Services))
		for _, e := range p.Services {
			if e.ID != "" {
				ids = append(ids, e.ID)
			}
		}
		if err := oc.CheckNodeServicesOwnership(context.Background(), *p.NodeID, ownerPrincipal, ids); err != nil {
			sess.Enqueue(errFromCode(ErrSvcConflictCode, err.Error(), f.RID))
			return
		}
	}
	// SVC_REG.lan_relay(§6.4 可选字段):节点通告 LAN 转发入口 host:port 时,
	// 把同一入口写入该节点每个服务条目的 node.relay 子键(SVC_LIST 随条目下发);
	// 仅内存注册表条目字段,不新增 DB 列。Node nil 时创建。
	if p.LanRelay != "" {
		for i := range p.Services {
			if p.Services[i].Node == nil {
				p.Services[i].Node = map[string]any{}
			}
			p.Services[i].Node["relay"] = p.LanRelay
		}
	}
	// 服务绑群(v1.1 可选字段 bind_conv):进注册表前摘掉「绑定到不存在/非成员/已解散会话」的
	// 条目,使 SVC_LIST 的字段来源与 DB 授权口径一致;坏绑定不拒注册(可用性优先)。
	srv.cleanSvcEntries(*p.NodeID, ownerUID, p.Services)
	prov := services.Provider{
		Ref: sess,
		// 哑管道:原帧透传进提供方发送队列,不解析不改写
		Send: func(fr *frame.Frame) { sess.Enqueue(fr) },
		// 存活位=已鉴权且未进入关闭流程:Close 后立即 false,不再把半死会话
		// 当提供方(重连换代/节点掉线判定依赖此即时性)。
		Alive: func() bool { return sess.IsAuthenticated() && !sess.IsClosed() },
	}
	if err := srv.services.Register(*p.NodeID, ownerPrincipal, p.Services, prov); err != nil {
		// 唯一已知失败=冲突(§6.1/§7 ERR_SVC_CONFLICT)
		sess.Enqueue(errFromCode(ErrSvcConflictCode, err.Error(), f.RID))
		return
	}
	// 记下本会话注册过的 nodeID(断连清理时据以 Unregister,防条目泄漏)。
	if srv.streams != nil {
		srv.streams.noteRegistered(sess, *p.NodeID)
	}
	// nodes/services/shares 三表消费:节点上线 + 属主绑定 + 服务声明 + 共享目录声明落库
	// (观测面,失败只记日志)。属主=解析后的真实账号。
	srv.persistNodeRegistration(&p, ownerPrincipal, ownerUID)
	// 审计(Q9 分级必录:节点注册/摘除):actor=节点会话主体,security=true。
	srv.auditEvent(sess.UserID(), audit.ActionNodeRegister, "node:"+*p.NodeID,
		nodeAuditDetail(len(p.Services), len(p.Shares)), true)
	sess.Enqueue(ackFrame(f.RID, map[string]any{"registered": len(p.Services)}))
}

// handleSvcList 回服务发现信封(§6.3;svc_schema 独立版本轴)。
// 只回调用者「可连接」的服务(同一授权器过滤):全量泄露=把他人服务名/据点
// 暴露给无授权方,故先取快照再按 canConnect 过滤(过滤在注册表锁外执行)。
func (srv *Server) handleSvcList(sess *Session, f *frame.Frame) {
	if srv.services == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "服务注册表未装配", f.RID))
		return
	}
	uid := sess.UserID()
	devKey := sess.DevicePubkey() // cnf 设备维度(空=未知,绑定授权不放行)
	schema := 1
	sess.Enqueue(frame.MustJSONFrame(frame.TypeSvcList, f.RID, frame.SvcListPayload{
		SvcSchema: &schema,
		Services: srv.services.ListFor(func(e *services.Entry) bool {
			return srv.canConnect(uid, devKey, e)
		}),
	}))
}

// handleStreamOpen 开服务流:查提供方→绑定(含流标签)→转发提供方→ACK(§6.2)。
// 转发给提供方时把帧头 RID 改写为网关分配的 prid(载荷不动);客户端腿标签
// = 原帧头 RID。客户端只收 ACK(rid 回填其原 RID)。
func (srv *Server) handleStreamOpen(sess *Session, f *frame.Frame) {
	if srv.services == nil || srv.streams == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "流经平面未装配", f.RID))
		return
	}
	var p frame.StreamOpenPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "STREAM_OPEN 载荷非法: "+err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	ent, ok := srv.services.Lookup(*p.ServiceID)
	if !ok {
		sess.Enqueue(errFromCode(ErrSvcNotFoundCode, "服务不存在: "+*p.ServiceID, f.RID))
		return
	}
	// 连接授权(必须在 bind 之前):非属主且无显式授权 → 拒绝。为**不泄露
	// 服务是否存在**,授权拒绝回与「服务不存在」完全相同的 ERR_SVC_NOT_FOUND。
	// 默认模型:服务属主(Entry.Owner)永远可连自己的服务(见 defaultCanConnect)。
	// devicePubkey=sess.DevicePubkey()(cnf 绑定授权需设备相符;空=拒绑定授权)。
	if !srv.canConnect(sess.UserID(), sess.DevicePubkey(), ent) {
		sess.Enqueue(errFromCode(ErrSvcNotFoundCode, "服务不存在: "+*p.ServiceID, f.RID))
		return
	}
	if ent.RequiredScope != "" && sess.IsAgent() && !sess.HasScope(ent.RequiredScope) {
		sess.Enqueue(errFromCode(ErrScopeDenied, "agent 缺少服务所需作用域 "+ent.RequiredScope, f.RID))
		return
	}
	// proto_hint 必须与服务声明同向:UDP 服务只接受空/udp,TCP 类服务拒绝 udp。
	// 放在授权之后,未授权者仍只看到「服务不存在」,不泄露服务 proto。
	switch {
	case p.ProtoHint == "udp" && ent.Proto != "udp":
		sess.Enqueue(errFromCode(ErrBadRequestCode,
			"服务 "+*p.ServiceID+" 非 UDP,不接受 proto_hint=udp", f.RID))
		return
	case p.ProtoHint == "tcp" && ent.Proto == "udp":
		sess.Enqueue(errFromCode(ErrBadRequestCode,
			"服务 "+*p.ServiceID+" 为 UDP,proto_hint 须为空或 udp", f.RID))
		return
	}
	if !ent.Provider.Alive() {
		sess.Enqueue(errFromCode(ErrNodeOfflineCode, "提供方离线,退避重连(§7)", f.RID))
		return
	}
	// LAN 转发入口(§6.4):客户端请求 lan_relay 且服务非 UDP、节点通告了合法
	// host:port 入口时,云端仅鉴权/签发一次性 ticket(绑定 uid/设备/节点/服务),
	// 直接回 ACK detail(transport=lan_relay),不占并发槽、不 bind stream、也
	// 不向节点转发 STREAM_OPEN。任一条件不满足则落回原云端 relay 路径(旧客户端
	// /无入口节点行为完全不变)。
	if p.LanRelay && ent.Proto != "udp" {
		if relayAddr, ok := lanRelayAddr(ent); ok {
			if ticket, expiresAt, ok := srv.issueLanTicket(sess, ent); ok {
				sess.Enqueue(ackFrame(f.RID, map[string]any{
					"service_id": ent.ID,
					"transport":  "lan_relay",
					"node_id":    ent.NodeID,
					"relay_addr": relayAddr,
					"ticket":     ticket,
					"expires_at": expiresAt,
				}))
				// 审计:安全事件;target=服务 id,detail 只记阶段,绝不放 ticket 明文。
				srv.auditEvent(sess.UserID(), audit.ActionLanRelay, ent.ID, "issue", true)
				return
			}
		}
	}
	// 客户端 stream_id 仅在本会话内隔离(跨用户彻底不碰撞);同会话复用同
	// stream_id=幂等重开,先向旧提供方发 CLOSE 并拆旧再绑。
	if old, exists := srv.streams.cliBinding(sess, *p.StreamID); exists {
		if ps, ok := old.provider.Ref.(*Session); (!ok || ps != sess) && old.provider.Send != nil {
			oldProvSID := old.provStreamID
			if oldProvSID == "" {
				oldProvSID = old.streamID
			}
			old.provider.Send(closeFrameFor(oldProvSID, ErrNodeOfflineCode, "stream replaced"))
		}
		srv.streams.unbind(old.provStreamID)
	}
	// 并发闸(PARAMS 拍板):每用户 in-flight bulk 流 ≤3;满则 FIFO 排队(≤20,
	// **延迟 ACK**——入队时一律不回帧,客户端等 ACK 后才发 DATA;轮到号时由解绑
	// 路径授予槽并触发 resume);队列满(≥20)立即回 ERR_QUEUE_FULL(queue_pos=在飞数)。
	uid := sess.UserID()
	resume := func() { srv.bindStreamOpen(sess, f, p) }
	timeoutFn := func() {
		sess.Enqueue(errFromCodeQueue(ErrQueueFullCode,
			"排队超时(10min)服务端并发已满,请稍后重试", f.RID, srv.streams.inflightOf(uid)))
	}
	if granted, pos := srv.streams.acquireOrEnqueue(uid, sess, resume, timeoutFn); granted {
		resume() // 立即授槽:绑定 + 转发提供方 + ACK
	} else if pos == 0 {
		// 队列满:立即拒绝(载荷带 queue_pos=当前在飞数,retryable=true)
		sess.Enqueue(errFromCodeQueue(ErrQueueFullCode,
			"服务端并发已满(每用户 in-flight≤3 / 队列≤20),请稍后重试",
			f.RID, srv.streams.inflightOf(uid)))
	}
	// pos>0:已入队等待——延迟 ACK,此处不回任何帧。
}

// bindStreamOpen 实际绑定一条已获并发槽的 STREAM_OPEN:
// 出队授槽时可能已等待数分钟,必须重新校验会话存活、服务存在性、canConnect 授权、
// agent 作用域、proto_hint 与同会话 stream_id 冲突(防 TOCTOU 越权与绑定覆写)。
func (srv *Server) bindStreamOpen(sess *Session, f *frame.Frame, p frame.StreamOpenPayload) {
	uid := sess.UserID()
	if !sess.IsAuthenticated() || sess.IsClosed() || sess.IsClosing() {
		srv.streams.releaseSlot(uid)
		return
	}
	ent, ok := srv.services.Lookup(*p.ServiceID)
	if !ok || !srv.canConnect(uid, sess.DevicePubkey(), ent) {
		sess.Enqueue(errFromCode(ErrSvcNotFoundCode, "服务不存在: "+*p.ServiceID, f.RID))
		srv.streams.releaseSlot(uid)
		return
	}
	if ent.RequiredScope != "" && sess.IsAgent() && !sess.HasScope(ent.RequiredScope) {
		sess.Enqueue(errFromCode(ErrScopeDenied, "agent 缺少服务所需作用域 "+ent.RequiredScope, f.RID))
		srv.streams.releaseSlot(uid)
		return
	}
	switch {
	case p.ProtoHint == "udp" && ent.Proto != "udp":
		sess.Enqueue(errFromCode(ErrBadRequestCode,
			"服务 "+*p.ServiceID+" 非 UDP,不接受 proto_hint=udp", f.RID))
		srv.streams.releaseSlot(uid)
		return
	case p.ProtoHint == "tcp" && ent.Proto == "udp":
		sess.Enqueue(errFromCode(ErrBadRequestCode,
			"服务 "+*p.ServiceID+" 为 UDP,proto_hint 须为空或 udp", f.RID))
		srv.streams.releaseSlot(uid)
		return
	}
	if !ent.Provider.Alive() {
		sess.Enqueue(errFromCode(ErrNodeOfflineCode, "提供方离线,退避重连(§7)", f.RID))
		srv.streams.releaseSlot(uid)
		return
	}
	// 绑定前复查同会话 stream_id 是否在排队期间被同会话复用;若是则先安全拆旧。
	if old, exists := srv.streams.cliBinding(sess, *p.StreamID); exists {
		if ps, isSess := old.provider.Ref.(*Session); (!isSess || ps != sess) && old.provider.Send != nil {
			oldProvSID := old.provStreamID
			if oldProvSID == "" {
				oldProvSID = old.streamID
			}
			old.provider.Send(closeFrameFor(oldProvSID, ErrNodeOfflineCode, "stream replaced"))
		}
		srv.streams.unbind(old.provStreamID)
	}
	// 流标签:客户端腿 = STREAM_OPEN 帧头 RID(f.RID);提供方腿 = 网关分配
	// 的唯一 prid 与全局唯一 provStreamID(防不同客户端撞号)。
	ps, _ := ent.Provider.Ref.(*Session)
	prid := srv.streams.nextProvRID(ps)
	provSID := srv.streams.nextProvStreamID()
	srv.streams.bind(&streamBinding{
		streamID: *p.StreamID, provStreamID: provSID, serviceID: *p.ServiceID,
		client: sess, provider: ent.Provider,
		cliRID: f.RID, provRID: prid,
		shareID: srv.tempShareFor(uid, *p.ServiceID),
	})
	// 转发给提供方的 STREAM_OPEN:使用全局唯一 provStreamID 并清掉 lan_relay。
	provPayload := p
	provPayload.StreamID = &provSID
	provPayload.LanRelay = false
	outRID := f.RID
	if ps != nil {
		outRID = prid
	}
	ent.Provider.Send(frame.MustJSONFrame(frame.TypeStreamOpen, outRID, provPayload))
	sess.Enqueue(ackFrame(f.RID, map[string]any{"service_id": *p.ServiceID, "transport": "relay"}))
	// 审计(Q9:STREAM_OPEN 必录但精简):actor=请求者,target=service_id(不含载荷)。
	// security=true:Q9 把 STREAM_OPEN 列入「必录」集,不能因非安全事件开关被丢弃。
	srv.auditEvent(uid, audit.ActionStreamOpen, *p.ServiceID, "", true)
}

// handleStreamClose 关流:原帧透传对端(翻译 stream_id ↔ provStreamID)+双向解绑+ACK(幂等)。
func (srv *Server) handleStreamClose(sess *Session, f *frame.Frame) {
	if srv.streams == nil {
		sess.Enqueue(errFromCode(ErrInternalCode, "流经平面未装配", f.RID))
		return
	}
	var p frame.ClosePayload
	if err := json.Unmarshal(f.Payload, &p); err != nil || p.Validate() != nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "CLOSE 载荷非法", f.RID))
		return
	}
	// 先查客户端腿(按会话 + 客户端 stream_id 隔离),未命中再查提供方腿(provStreamID)。
	if b, ok := srv.streams.cliBinding(sess, *p.StreamID); ok {
		if ps, isSess := b.provider.Ref.(*Session); !isSess || ps != sess {
			provSID := b.provStreamID
			if provSID == "" {
				provSID = b.streamID
			}
			cp := p
			cp.StreamID = &provSID
			if b.provider.Send != nil {
				b.provider.Send(frame.MustJSONFrame(frame.TypeClose, f.RID, cp))
			}
		}
		srv.streams.unbind(b.provStreamID)
	} else if b, ok := srv.streams.binding(*p.StreamID); ok {
		// 归属校验:提供方腿仅允许该流绑定的提供方会话关闭(防客户端会话误进此分支)。
		if ps, isSess := b.provider.Ref.(*Session); isSess && ps == sess {
			if b.client == nil {
				if b.sink != nil {
					b.sink(f)
				}
			} else {
				cliSID := b.streamID
				cp := p
				cp.StreamID = &cliSID
				b.client.Enqueue(frame.MustJSONFrame(frame.TypeClose, f.RID, cp))
			}
			srv.streams.unbind(b.provStreamID)
		}
	}
	sess.Enqueue(ackFrame(f.RID, nil)) // 幂等:未知流/越权流同样确认
}

// cleanupSession 会话拆除前的流经平面清理(定义在 stream.go;由 registry.go 的
// Session.Close 在 registry.Remove 之前调用,故此处**不持 registry 锁**)。
//  1. 解绑该会话参与的全部流并通知对端 CLOSE(UnbindSession);
//  2. 注销该会话登记过的服务条目(防节点离线后条目泄漏;§6.1 断线条目保留
//     与 session 拆除语义不同——本路径是会话彻底结束);
//  3. 把该会话登记过的节点在 nodes 表置 offline(tunnel_status='down')。
//
// 只短暂持 streamRouter.mu / services.mu,二者互不嵌套。
func (srv *Server) cleanupSession(sess *Session) {
	if sess == nil || srv.streams == nil {
		return
	}
	// 先摘本会话的排队 STREAM_OPEN(否则释放槽时会把队首授予已死会话),
	// 再解绑其绑定流(顺带释放并发槽并把槽授予其余存活会话的队首)。
	srv.streams.dropQueuedForSession(sess)
	srv.streams.UnbindSession(sess)
	nodes := srv.streams.takeRegistered(sess)
	for _, nodeID := range nodes {
		if srv.services != nil {
			// 只摘本会话登记的条目:节点重连后新会话可能已用同一 nodeID 重新登记,
			// 迟到的旧会话清理不得连带删新条目(见 Registry.UnregisterProvider)。
			srv.services.UnregisterProvider(nodeID, sess)
		}
	}
	// nodes 表消费:节点会话结束 → 置离线(挂载发现据此显示 online=false)。
	srv.markNodesOffline(nodes)
}

// handleData DATA 哑管道转发(载荷=裸字节,严禁解析;归属见包注)。
// 归属只认流标签:客户端腿用 cliRID、提供方腿用 prid,跨腿转发时拷贝帧改写
// 头 RID(提供方非会话化 provRID=0 → 原样透传不改写)。查不到 = 无归属,
// 按未知帧容忍丢弃并计数——随机/迟到 RID 绝不回退到「单活跃流」,防串流。
func (srv *Server) handleData(sess *Session, f *frame.Frame) {
	if srv.streams == nil {
		return // 未装配:容忍丢弃(未知帧型容忍语义,不断连)
	}
	var (
		b   *streamBinding
		out *frame.Frame
	)
	if bb, ok := srv.streams.lookupByCliRID(sess, f.RID); ok {
		b, out = bb, f
		if bb.provRID != 0 { // 提供方会话化:改写为该腿唯一标签
			out = copyWithRID(f, bb.provRID)
		}
	} else if bb, ok := srv.streams.lookupByProvRID(sess, f.RID); ok {
		b, out = bb, copyWithRID(f, bb.cliRID) // 提供方腿:改写回 cliRID
	} else {
		sess.countUnknown() // 无归属 DATA 当未知帧容忍,不回错
		return
	}
	// Q15 三层限速(流/用户/节点):整形优先;取消或超限=丢弃计数,
	// 哑管道不回控制帧不解析载荷。D-4:限速计在**消费端**——上行走本帧
	// 发送者的读循环(配额在此申请),下行入客户端 writer 队列时携带计费键,
	// 由 writer 写出前消费;HTTP 拨号方的下行由 streamConn.Read 消费。
	// 这样慢客户端/慢 HTTP 读者不会反压提供方会话的读循环。
	switch {
	case b.client == sess:
		if srv.bw != nil {
			if err := srv.bw.Wait(sess.closeCtx, b.streamID, sess.UserID(), int64(len(f.Payload))); err != nil {
				sess.countUnknown()
				return
			}
		}
		b.provider.Send(out) // 发起端→提供方
	case b.client != nil:
		b.client.EnqueueStreamData(out, b.streamID, b.client.UserID()) // 提供方→发起端(writer 限速)
	case b.sink != nil:
		b.sink(out) // 网关内部拨号(httpproxy):提供方→拨号方 net.Conn(Read 侧限速)
	}
}

// routeProviderAck 把提供方会话回的 ACK/ERR 交给「网关内部拨号」的开流等待者。
// 内部拨号(HTTP 七层代理,见 httpproxy.go)以 client==nil 登记绑定,STREAM_OPEN
// 的应答因此没有客户端会话可投;这里按 (提供方会话, prid) 命中绑定并把帧投进
// 该拨号的 openAck,由 DialStream 判定成功/失败(节点 unknown service、本地拨号
// 失败、桥位满都会走 ERR)。非内部拨号的应答(v1 无回投递路径)返回 false,
// 交回 dispatch 的「未知帧容忍」处理(记数不断连)。
func (srv *Server) routeProviderAck(sess *Session, f *frame.Frame) bool {
	if srv.streams == nil {
		return false
	}
	b, ok := srv.streams.lookupByProvRID(sess, f.RID)
	if !ok || b.client != nil || b.openAck == nil {
		return false
	}
	select {
	case b.openAck <- f:
	default: // 已有应答/等待者已放弃:丢弃,不阻塞会话读循环
	}
	return true
}
