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
// 严禁原地改;④ DATA 归属先按 RID 查(byCliRID/byProvRID),旧客户端
// DATA 用随机 RID 时回退单活跃流 bySess。CLOSE 仍靠载荷 stream_id 定位,
// 头 RID 不改写。帧二进制格式零改动;yamux 接入时仅替换「DATA 归属判定」一处。
package api

import (
	"context"
	"encoding/json"
	"sync"

	"imtree/internal/bwlimit"
	"imtree/internal/frame"
	"imtree/internal/services"
)

// SetServices 注入服务注册表(装配期;nil=STREAM/SVC 帧回 ERR_INTERNAL)。
func (s *Server) SetServices(r *services.Registry) { s.services = r }

// SetStreams 注入 STREAM 路由表(装配期;newStreamRouter() 构造)。
func (s *Server) SetStreams(r *streamRouter) { s.streams = r }

// SetBWLimit 注入三层字节限速器(Q15;nil=不限)。装配期写、运行期只读。
func (s *Server) SetBWLimit(b *bwlimit.Limiter) { s.bw = b }

// streamBinding 一条服务流两端绑定(client=发起端,provider=提供方)。
// cliRID/provRID 是两端流标签(帧头 RID):cliRID 客户端自选,provRID 网关
// 分配(每提供方会话单调递增唯一,防不同客户端的 RID 撞号)。
type streamBinding struct {
	streamID  string
	serviceID string
	client    *Session
	provider  services.Provider
	cliRID    uint32
	provRID   uint32
}

// ridKey (会话,帧头 RID) 复合键:不同会话/不同腿的 RID 相互独立,避免撞号。
type ridKey struct {
	sess *Session
	rid  uint32
}

// StreamAuthorizer 流经平面连接授权器(可选注入面)。CanConnect 判定 userID 是否
// 有权连接服务条目 ent。默认(未注入)=内置模型「仅属主可连」;需要 ACL/grant
// 时由上层注入实现。注意:实现可能被在注册表读锁外调用,但不得重入本包注册表。
type StreamAuthorizer interface {
	CanConnect(userID string, ent *services.Entry) bool
}

// defaultCanConnect 内置默认授权模型(拍板默认,可否决的假设):服务属主
// (Entry.Owner=注册会话主体)永远可连自己的服务;非属主在无显式授权器时一律拒绝。
func defaultCanConnect(userID string, ent *services.Entry) bool {
	return ent != nil && ent.Owner != "" && ent.Owner == userID
}

// streamRouter stream_id ↔ 两端绑定表(并发安全)。除 byStream/bySess 外,
// 增两张流标签表:byCliRID 按 (客户端,cliRID) 定位、byProvRID 按 (提供方,
// provRID) 定位;pridSeq 是每提供方会话的 prid 单调计数器。bySess 仅作旧
// 客户端 DATA 用随机 RID 时的回退归属(见包注)。
type streamRouter struct {
	mu        sync.Mutex
	byStream  map[string]*streamBinding
	bySess    map[*Session]string
	byCliRID  map[ridKey]*streamBinding
	byProvRID map[ridKey]*streamBinding
	pridSeq   map[*Session]uint32
	// authz 可选授权器(装配期写、运行期只读;nil=内置默认「仅属主可连」)。
	// 经 SetAuthorizer 注入,Server.SetStreamAuthorizer 转调。
	authz StreamAuthorizer
	// registered 记录每会话成功注册过的 nodeID(断连清理时据以 Unregister;
	// 惰性初始化,兼容直接构造 streamRouter{} 的路径)。
	registered map[*Session][]string
}

// NewStreamRouter 建空路由表(导出:装配在 cmd 层)。
func NewStreamRouter() *streamRouter {
	return &streamRouter{
		byStream:   map[string]*streamBinding{},
		bySess:     map[*Session]string{},
		byCliRID:   map[ridKey]*streamBinding{},
		byProvRID:  map[ridKey]*streamBinding{},
		pridSeq:    map[*Session]uint32{},
		registered: map[*Session][]string{},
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
// 否则回内置默认模型(仅属主)。streams 未装配时也走默认。
func (s *Server) canConnect(userID string, ent *services.Entry) bool {
	if s.streams != nil {
		return s.streams.canConnect(userID, ent)
	}
	return defaultCanConnect(userID, ent)
}

// nextProvRID 给提供方会话分配单调递增唯一 prid(每会话独立计数器)。
// ps==nil(提供方非会话化)→ 返回 0 不登记,该流退回单活跃流回退路径。
func (r *streamRouter) nextProvRID(ps *Session) uint32 {
	if ps == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pridSeq[ps]++
	return r.pridSeq[ps]
}

func (r *streamRouter) bind(b *streamBinding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byStream[b.streamID] = b
	r.bySess[b.client] = b.streamID
	// 流标签表仅在提供方会话化时启用(两端都需会话做键,且需 prid 分配);
	// 否则该流退回 bySess 单活跃流回退(提供方非会话化的罕见形态,
	// 行为与升级前一致:原帧透传、不改写帧头 RID)。
	if ps, ok := b.provider.Ref.(*Session); ok {
		r.bySess[ps] = b.streamID
		r.byCliRID[ridKey{b.client, b.cliRID}] = b
		r.byProvRID[ridKey{ps, b.provRID}] = b
	}
}

func (r *streamRouter) unbind(streamID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unbindLocked(streamID)
}

// unbindLocked 摘除单条绑定(调用方须持 r.mu)。仅在映射仍指向本绑定时清理,
// 避免抹掉同会话更新的流(多流并发)。
func (r *streamRouter) unbindLocked(streamID string) {
	b, ok := r.byStream[streamID]
	if !ok {
		return
	}
	if r.bySess[b.client] == streamID {
		delete(r.bySess, b.client)
	}
	if k := (ridKey{b.client, b.cliRID}); r.byCliRID[k] == b {
		delete(r.byCliRID, k)
	}
	if ps, ok := b.provider.Ref.(*Session); ok {
		if r.bySess[ps] == streamID {
			delete(r.bySess, ps)
		}
		if k := (ridKey{ps, b.provRID}); r.byProvRID[k] == b {
			delete(r.byProvRID, k)
		}
	}
	delete(r.byStream, streamID)
}

// binding 按 stream_id 定位绑定(无锁返回指针;用于 STREAM_OPEN 冲突判定)。
func (r *streamRouter) binding(streamID string) (*streamBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.byStream[streamID]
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

// offlineCloseFrame 断连清理时发给对端的 CLOSE(error_code=ERR_NODE_OFFLINE,§7)。
func offlineCloseFrame(streamID string) *frame.Frame {
	return frame.MustJSONFrame(frame.TypeClose, 0, frame.ClosePayload{
		StreamID: &streamID, Reason: "peer disconnected", ErrorCode: ErrNodeOfflineCode,
	})
}

// UnbindSession 会话拆除路径:摘除该会话参与的全部流绑定(双向对称)。
// 遍历 byStream,凡 client==sess 或 provider.Ref==sess 者:先向**另一端**
// 发 CLOSE(Enqueue/Send 非阻塞,不阻塞清理),再同步清 byStream/bySess/
// byCliRID/byProvRID;最后清扫该会话残留的标签键与 prid 计数器。
// 幂等;锁序:全程只持 r.mu,绝不回调注册表/服务表(避免与 registry 锁交叉)。
func (r *streamRouter) UnbindSession(sess *Session) {
	if sess == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, b := range r.byStream {
		if !r.owns(b, sess) {
			continue
		}
		if b.client == sess {
			// 本会话是发起端 → 通知提供方;自环(提供方亦本会话)则不发。
			if ps, ok := b.provider.Ref.(*Session); !ok || ps != sess {
				b.provider.Send(offlineCloseFrame(id))
			}
		} else if b.client != nil {
			b.client.Enqueue(offlineCloseFrame(id)) // 本会话是提供方 → 通知发起端
		}
		r.unbindLocked(id)
	}
	// 彻底清扫标签表/计数器里的本会话键(防绑定被并发覆盖后残留导致指针泄漏)。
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
	if _, ok := r.bySess[sess]; ok {
		delete(r.bySess, sess)
	}
	delete(r.pridSeq, sess)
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

// activeOf 会话当前活跃流绑定(回退归属判定)。
func (r *streamRouter) activeOf(sess *Session) (*streamBinding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id, ok := r.bySess[sess]
	if !ok {
		return nil, false
	}
	b, ok := r.byStream[id]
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
	prov := services.Provider{
		Ref: sess,
		// 哑管道:原帧透传进提供方发送队列,不解析不改写
		Send:  func(fr *frame.Frame) { sess.Enqueue(fr) },
		Alive: sess.IsAuthenticated,
	}
	if err := srv.services.Register(*p.NodeID, sess.UserID(), p.Services, prov); err != nil {
		// 唯一已知失败=冲突(§6.1/§7 ERR_SVC_CONFLICT)
		sess.Enqueue(errFromCode(ErrSvcConflictCode, err.Error(), f.RID))
		return
	}
	// 记下本会话注册过的 nodeID(断连清理时据以 Unregister,防条目泄漏)。
	if srv.streams != nil {
		srv.streams.noteRegistered(sess, *p.NodeID)
	}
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
	schema := 1
	sess.Enqueue(frame.MustJSONFrame(frame.TypeSvcList, f.RID, frame.SvcListPayload{
		SvcSchema: &schema,
		Services: srv.services.ListFor(func(e *services.Entry) bool {
			return srv.canConnect(uid, e)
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
	if !srv.canConnect(sess.UserID(), ent) {
		sess.Enqueue(errFromCode(ErrSvcNotFoundCode, "服务不存在: "+*p.ServiceID, f.RID))
		return
	}
	if !ent.Provider.Alive() {
		sess.Enqueue(errFromCode(ErrNodeOfflineCode, "提供方离线,退避重连(§7)", f.RID))
		return
	}
	// stream_id 冲突:已被**其他会话**占用 → 拒绝(防抢注他人流);同会话
	// 复用同 stream_id=幂等重开,先拆旧再绑。
	if old, exists := srv.streams.binding(*p.StreamID); exists {
		if old.client != sess {
			sess.Enqueue(errFromCode(ErrBadFrameCode, "stream_id 已被其他会话占用: "+*p.StreamID, f.RID))
			return
		}
		srv.streams.unbind(*p.StreamID) // 同会话幂等:拆旧绑定后重绑
	}
	// 流标签:客户端腿 = STREAM_OPEN 帧头 RID(f.RID);提供方腿 = 网关分配
	// 的唯一 prid(每提供方会话单调递增,防不同客户端 RID 撞号)。
	ps, _ := ent.Provider.Ref.(*Session)
	prid := srv.streams.nextProvRID(ps)
	srv.streams.bind(&streamBinding{
		streamID: *p.StreamID, serviceID: *p.ServiceID, client: sess, provider: ent.Provider,
		cliRID: f.RID, provRID: prid,
	})
	// 转发 STREAM_OPEN 给提供方:帧头 RID 改写为 prid(载荷一字节不动);
	// 帧被多处共享 → 拷贝帧,严禁原地改。
	if ps != nil {
		ent.Provider.Send(copyWithRID(f, prid))
	} else {
		ent.Provider.Send(f) // 提供方非会话化:退回原帧透传
	}
	sess.Enqueue(ackFrame(f.RID, map[string]any{"service_id": *p.ServiceID, "transport": "relay"}))
}

// handleStreamClose 关流:原帧透传对端+双向解绑+ACK(幂等,未知流也 ACK)。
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
	srv.streams.mu.Lock()
	b, ok := srv.streams.byStream[*p.StreamID]
	srv.streams.mu.Unlock()
	// 归属校验:只有该流的两端(发起端或提供方会话)能关闭它。非归属者
	// 一律当「未知流」——不透传、不解绑,仅回幂等 ACK(不泄露流是否存在的)。
	if ok && srv.streams.owns(b, sess) {
		// 向对端透传(发起端关→给提供方;提供方关→给发起端)
		if b.client == sess {
			if ps, isSess := b.provider.Ref.(*Session); !isSess || ps != sess {
				b.provider.Send(f)
			}
		} else {
			b.client.Enqueue(f)
		}
		srv.streams.unbind(*p.StreamID)
	}
	sess.Enqueue(ackFrame(f.RID, nil)) // 幂等:未知流/越权流同样确认
}

// cleanupSession 会话拆除前的流经平面清理(定义在 stream.go;由 registry.go 的
// Session.Close 在 registry.Remove 之前调用,故此处**不持 registry 锁**)。
//  1. 解绑该会话参与的全部流并通知对端 CLOSE(UnbindSession);
//  2. 注销该会话登记过的服务条目(防节点离线后条目泄漏;§6.1 断线条目保留
//     与 session 拆除语义不同——本路径是会话彻底结束)。
//
// 只短暂持 streamRouter.mu / services.mu,二者互不嵌套。
func (srv *Server) cleanupSession(sess *Session) {
	if sess == nil || srv.streams == nil {
		return
	}
	srv.streams.UnbindSession(sess)
	for _, nodeID := range srv.streams.takeRegistered(sess) {
		if srv.services != nil {
			srv.services.Unregister(nodeID)
		}
	}
}

// handleData DATA 哑管道转发(载荷=裸字节,严禁解析;归属见包注)。
// 归属①:帧头 RID=流标签(客户端腿用 cliRID、提供方腿用 prid),跨腿
// 转发时拷贝帧改写头 RID;归属②回退:按会话单活跃流归属(旧客户端用
// 随机 RID 的 DATA),原样透传。两者都无 → countUnknown。
func (srv *Server) handleData(sess *Session, f *frame.Frame) {
	if srv.streams == nil {
		return // 未装配:容忍丢弃(未知帧型容忍语义,不断连)
	}
	var (
		b   *streamBinding
		out *frame.Frame
	)
	if bb, ok := srv.streams.lookupByCliRID(sess, f.RID); ok {
		b, out = bb, copyWithRID(f, bb.provRID) // 客户端腿:改写为 prid
	} else if bb, ok := srv.streams.lookupByProvRID(sess, f.RID); ok {
		b, out = bb, copyWithRID(f, bb.cliRID) // 提供方腿:改写回 cliRID
	} else if bb, ok := srv.streams.activeOf(sess); ok {
		b, out = bb, f // 回退:原样透传(不改写)
	} else {
		sess.countUnknown() // 无归属 DATA 当未知帧容忍,不回错
		return
	}
	// Q15 三层限速(流/用户/节点):整形优先;取消或超限=丢弃计数,
	// 哑管道不回控制帧不解析载荷。
	if srv.bw != nil {
		if err := srv.bw.Wait(context.Background(), b.streamID, sess.UserID(), int64(len(f.Payload))); err != nil {
			sess.countUnknown()
			return
		}
	}
	if b.client == sess {
		b.provider.Send(out) // 发起端→提供方
	} else {
		b.client.Enqueue(out) // 提供方→发起端
	}
}
