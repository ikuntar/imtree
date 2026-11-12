// core_bridge.go:帧循环与"云 ↔ 本地 TCP 服务"双向哑管道桥。
//
// 多流并发(v2 归属判定,与云端 internal/api/stream.go 同约定):云端转发给节点
// 的 STREAM_OPEN 帧头 RID = prid(该提供方会话内唯一流标签),该流此后双向 DATA
// 帧头 RID 都恒等于该 prid。节点按 prid 维护桥接表并发多桥;CLOSE 靠载荷
// stream_id 反查定位单条流。未升级网关(RID 不设标签)时,DATA 回退归属到
// 『最近一次打开的桥』以保持兼容;会话断开则全部桥就地收敛。
package noded

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime/debug"
	"sync"

	"imtree/internal/frame"
)

// 桥读缓冲大小:哑管道只搬字节,不解析载荷(§6.2;分片语义=v1 一帧一 chunk)。
const bridgeChunk = 32 * 1024

// 节点侧错误码(与云端 §7 码表对齐的字符串;仅日志/对端可读,不参与路由)。
const (
	errSvcNotFound = "ERR_SVC_NOT_FOUND"
	errInternal    = "ERR_INTERNAL"
	errQueueFull   = "ERR_QUEUE_FULL" // 每节点中继桥超上限(PARAMS:≤8)
)

// maxNodeBridges 每节点中继桥上限(PARAMS 拍板:每节点中继流 ≤8)。超限拒绝新桥。
const maxNodeBridges = 8

// bridge 一条活跃服务流:流标签(prid)+ 本地 TCP 连接 + 停止钩子。
type bridge struct {
	prid     uint32 // 流标签 = STREAM_OPEN 帧头 RID;云→节点 DATA 归属判据
	streamID string
	local    net.Conn
	stop     chan struct{} // 关闭 = 令泵 goroutine 立刻收摊
	once     sync.Once
}

// shutdown 幂等关桥(只生效一次)。
func (b *bridge) shutdown() { b.once.Do(func() { close(b.stop); _ = b.local.Close() }) }

// session 帧循环期共享状态:写锁串行化控制流写(泵与循环并发写)、rid 计数、
// 并发多桥表(prid 主表 + stream_id 反查表)、最近打开的桥(DATA 兼容回退)、
// 会话 context(本地拨号可被取消)。
type session struct {
	ctx      context.Context
	ctrl     net.Conn
	writeMu  sync.Mutex
	ridMu    sync.Mutex
	ridSeq   uint32
	mu       sync.Mutex
	bridges  map[uint32]*bridge // prid → 桥(并发多流主表)
	byStream map[string]*bridge // stream_id → 桥(CLOSE 载荷定位反查表)
	last     *bridge            // 最近打开的桥(未升级网关的 DATA 回退目标)
	// UDP 伪连接桥(Q6):每条 STREAM_OPEN(proto_hint=udp)一条 udpBridge,
	// 该服务内多个伪连接共享此流标签(prid=RID);DATA 载荷自带 4B 伪连接标签定位。
	udp       map[uint32]*udpBridge
	udpStream map[string]*udpBridge
}

func (s *session) nextRID() uint32 {
	s.ridMu.Lock()
	defer s.ridMu.Unlock()
	s.ridSeq++
	return s.ridSeq
}

// sendFrame 加锁写一帧(控制流唯一写入口,防泵与循环字节交错)。
func (s *session) sendFrame(f *frame.Frame) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return frame.WriteFrame(s.ctrl, f)
}

// addBridge 登记新桥(以 f.RID 即 prid 为流标签;**不覆盖**同会话既有桥),
// 并更新 stream_id 反查表与『最近打开』指针。超出每节点中继桥上限(≤8)时
// 拒绝登记并返回 false(由调用方回 ERR_QUEUE_FULL;桥关闭时由 removeBridge
// 自动递减,计数即 len(s.bridges))。
func (s *session) addBridge(b *bridge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bridges)+len(s.udp) >= maxNodeBridges {
		return false
	}
	if s.bridges == nil {
		s.bridges = make(map[uint32]*bridge)
	}
	if s.byStream == nil {
		s.byStream = make(map[string]*bridge)
	}
	s.bridges[b.prid] = b
	s.byStream[b.streamID] = b
	s.last = b
	return true
}

// removeBridge 从两张表摘桥,返回它此前是否登记在案(幂等:已摘/被顶替 → false)。
func (s *session) removeBridge(b *bridge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	registered := false
	if cur, ok := s.bridges[b.prid]; ok && cur == b {
		delete(s.bridges, b.prid)
		registered = true
	}
	if cur, ok := s.byStream[b.streamID]; ok && cur == b {
		delete(s.byStream, b.streamID)
	}
	if s.last == b {
		s.last = nil // 回退目标已收敛,不再指它(其余流仍按各自 prid 精确归属)
	}
	return registered
}

// dataTarget 云→本地 DATA 归属:先按帧头 RID(=prid)精确查表;查不到则回退
// 『最近一次打开的桥』(兼容尚未升级、不设流标签的网关);仍无 → nil(容忍丢弃)。
func (s *session) dataTarget(rid uint32) *bridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.bridges[rid]; ok {
		return b
	}
	return s.last
}

// lookupByStream 按 CLOSE 载荷 stream_id 反查桥(可 nil)。
func (s *session) lookupByStream(streamID string) *bridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byStream[streamID]
}

// addUDPBridge 登记 UDP 伪连接桥(与 TCP 桥共用每节点中继桥上限;超限 → false)。
func (s *session) addUDPBridge(b *udpBridge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bridges)+len(s.udp) >= maxNodeBridges {
		return false
	}
	if s.udp == nil {
		s.udp = make(map[uint32]*udpBridge)
	}
	if s.udpStream == nil {
		s.udpStream = make(map[string]*udpBridge)
	}
	s.udp[b.prid] = b
	s.udpStream[b.streamID] = b
	return true
}

// removeUDPBridge 从两张 UDP 表摘桥(幂等:被顶替/已摘 → 无操作)。
func (s *session) removeUDPBridge(b *udpBridge) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.udp[b.prid]; ok && cur == b {
		delete(s.udp, b.prid)
	}
	if cur, ok := s.udpStream[b.streamID]; ok && cur == b {
		delete(s.udpStream, b.streamID)
	}
}

// udpTarget 云→本地 DATA 归属:按 RID(=prid)精确查 UDP 桥(可 nil)。
// UDP 无『最近活跃』回退——载荷自带伪连接标签,归属必须精确(误发=丢)。
func (s *session) udpTarget(rid uint32) *udpBridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udp[rid]
}

// lookupUDPByStream 按 CLOSE 载荷 stream_id 反查 UDP 桥(可 nil)。
func (s *session) lookupUDPByStream(streamID string) *udpBridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.udpStream[streamID]
}

// closeAll 会话断开:清空各表并就地收敛全部桥(TCP+UDP;帧循环退出兜底,幂等)。
func (s *session) closeAll() {
	s.mu.Lock()
	all := make([]*bridge, 0, len(s.bridges))
	for _, b := range s.bridges {
		all = append(all, b)
	}
	udpAll := make([]*udpBridge, 0, len(s.udp))
	for _, b := range s.udp {
		udpAll = append(udpAll, b)
	}
	s.bridges, s.byStream, s.last = nil, nil, nil
	s.udp, s.udpStream = nil, nil
	s.mu.Unlock()
	for _, b := range all {
		b.shutdown()
	}
	for _, b := range udpAll {
		b.shutdown()
	}
}

// frameLoop 控制流帧循环:分发 STREAM_OPEN/CLOSE/DATA/ERR,未知帧型容忍忽略
// (§2.2);IO 错误(含 ctx 取消掐流)→ 上抛断连语义。
func (n *NodeCore) frameLoop(ctx context.Context, ctrl net.Conn, rid *ridRef) error {
	s := &session{ctx: ctx, ctrl: ctrl, ridSeq: rid.next} // 延续会话 rid 序列
	defer s.closeAll()                                    // 会话断开:全部桥就地收敛
	for {
		f, err := frame.ReadFrame(ctrl)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr // 取消导致的掐流:如实归因
			}
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("noded: 云端干净断流(帧边界 EOF)")
			}
			return fmt.Errorf("noded: 帧循环读: %w", err)
		}
		switch f.Type {
		case frame.TypeStreamOpen:
			if err := n.handleStreamOpen(s, f); err != nil {
				return err
			}
		case frame.TypeClose:
			n.handleClose(s, f)
		case frame.TypeData:
			n.handleData(s, f)
		case frame.TypePing:
			// 服务端心跳(§2.3):必须回 PONG(rid/nonce 回填)。此前这里落到
			// default 分支被静默忽略 —— 云端连续 3 个周期(45s)收不到入站帧
			// 就按失联拆会话,表现正是「隧道约 45s 被 ERR_BAD_FRAME 断开」。
			var p frame.PingPayload
			if err := f.DecodeJSON(&p); err != nil {
				n.logger().Warn("noded: PING 载荷非法,仍回空 nonce", "err", err)
			}
			if err := s.sendFrame(frame.MustJSONFrame(frame.TypePong, f.RID, frame.PongPayload{Nonce: p.Nonce})); err != nil {
				return fmt.Errorf("noded: 回 PONG: %w", err)
			}
		case frame.TypePong:
			// 对端对节点心跳的应答:入站活动本身已由读循环记入,无需处理。
		case frame.TypeErr:
			// 云端错误通告:记日志,不断连(§7:是否重连由码表 retryable 决定,
			// v1 节点侧先全部容忍;致命错最终体现为云端关流 → 帧循环 EOF)
			n.logger().Warn("noded: 云端 ERR", "detail", errDetail(f))
		default:
			// 未知/未实现帧型:向前兼容忽略(§2.2)
		}
	}
}

// handleStreamOpen 查 services → 拨本地 TCP → 以 f.RID(=prid)登记新桥(不覆盖
// 既有桥,支持并发多流)→ 起泵 → ACK(rid 对齐)。
func (n *NodeCore) handleStreamOpen(s *session, f *frame.Frame) error {
	var p frame.StreamOpenPayload
	if err := f.DecodeJSON(&p); err != nil {
		return fmt.Errorf("noded: STREAM_OPEN 载荷非法: %w", err)
	}
	if err := p.Validate(); err != nil {
		n.sendErr(s, f.RID, errSvcNotFound, err.Error())
		return nil // 协议级错:回 ERR,不断会话
	}
	// proto_hint=udp:走伪连接桥(Q6,见 handleUDPStreamOpen);其余(tcp/空)照旧。
	if p.ProtoHint == "udp" {
		return n.handleUDPStreamOpen(s, f, p)
	}
	localAddr, ok := n.Services[*p.ServiceID]
	if !ok {
		n.sendErr(s, f.RID, errSvcNotFound, "本地未配置服务: "+*p.ServiceID)
		return nil
	}
	d := &net.Dialer{Timeout: localDialTimeout}
	local, err := d.DialContext(s.ctx, "tcp", localAddr)
	if err != nil {
		n.sendErr(s, f.RID, errInternal, "拨本地服务失败: "+err.Error())
		return nil
	}
	b := &bridge{prid: f.RID, streamID: *p.StreamID, local: local, stop: make(chan struct{})}
	// 并发多流:以 STREAM_OPEN 帧头 RID 为流标签登记,不覆盖任何既有桥。
	// 每节点中继桥 ≤8(PARAMS):超限拒新桥,关本地连接并回 ERR_QUEUE_FULL。
	if !s.addBridge(b) {
		_ = local.Close()
		n.sendErr(s, f.RID, errQueueFull, "节点并发中继桥已达上限(8)")
		return nil
	}
	// 本地→云泵:本地读到数据即造 DATA 帧回云(哑管道,不解析)。
	go n.pumpLocalToCloud(s, b)
	n.logger().Info("noded: 服务流已桥接", "prid", b.prid, "stream", b.streamID,
		"service", *p.ServiceID, "local", localAddr)
	return n.sendAck(s, f.RID)
}

// handleUDPStreamOpen 开 UDP 服务流(STREAM_OPEN proto_hint=udp,Q6):绑本地 UDP
// 监听(local_addr)→ 登记伪连接桥 → ACK(附 udp_local=实际监听地址,便于本机
// 联通形态与测试取址)。UDP 无拨号语义,故不 Dial;桥自带回收/安全/背压
// (见 udp_pconn.go / udp_bridge.go)。
func (n *NodeCore) handleUDPStreamOpen(s *session, f *frame.Frame, p frame.StreamOpenPayload) error {
	localAddr, ok := n.Services[*p.ServiceID]
	if !ok {
		n.sendErr(s, f.RID, errSvcNotFound, "本地未配置服务: "+*p.ServiceID)
		return nil
	}
	ub, err := n.startUDPBridge(s, f.RID, *p.StreamID, *p.ServiceID, localAddr)
	if err != nil {
		n.sendErr(s, f.RID, errInternal, "绑定本地 UDP 失败: "+err.Error())
		return nil
	}
	if !s.addUDPBridge(ub) {
		ub.shutdown()
		n.sendErr(s, f.RID, errQueueFull, "节点并发中继桥已达上限(8)")
		return nil
	}
	n.logger().Info("noded: UDP 服务流已桥接", "prid", ub.prid, "stream", ub.streamID,
		"service", *p.ServiceID, "local", ub.local.String())
	return n.sendAckDetail(s, f.RID, map[string]any{"udp_local": ub.local.String()})
}

// handleClose 云端关流:按载荷 stream_id 反查单条桥 → 关桥并从两表摘除(其它桥
// 不受影响)+ ACK(幂等;未知/已关的流同样 ACK,§6.2)。
func (n *NodeCore) handleClose(s *session, f *frame.Frame) {
	var p frame.ClosePayload
	if err := f.DecodeJSON(&p); err != nil || p.StreamID == nil {
		n.sendErr(s, f.RID, errSvcNotFound, "CLOSE 载荷非法")
		return
	}
	if ub := s.lookupUDPByStream(*p.StreamID); ub != nil {
		s.removeUDPBridge(ub)
		ub.shutdown()
		n.logger().Info("noded: UDP 服务流已关闭", "prid", ub.prid, "stream", ub.streamID)
	}
	if b := s.lookupByStream(*p.StreamID); b != nil {
		s.removeBridge(b)
		b.shutdown()
		n.logger().Info("noded: 服务流已关闭", "prid", b.prid, "stream", b.streamID)
	}
	_ = n.sendAck(s, f.RID)
}

// handleData 云→本地:DATA 裸字节写进 RID 所指桥(prid 命中);RID 未命中(未升级
// 网关)回退最近打开的桥;都无归属则容忍丢弃(与云端无归属语义对称)。
func (n *NodeCore) handleData(s *session, f *frame.Frame) {
	// UDP 伪连接桥优先:按 RID(=prid)精确定位;载荷自带 4B 伪连接标签分发回程。
	// 无归属即丢(不学 TCP 回退最近活跃:UDP 无连接,误发比丢弃更糟)。
	if ub := s.udpTarget(f.RID); ub != nil {
		ub.deliver(f.Payload)
		return
	}
	b := s.dataTarget(f.RID)
	if b == nil {
		return // 无归属 DATA:忽略不断连(§2.2 未知容忍面)
	}
	if _, err := b.local.Write(f.Payload); err != nil {
		n.logger().Warn("noded: 写本地失败,收敛桥", "prid", b.prid, "stream", b.streamID, "err", err)
		s.removeBridge(b)
		b.shutdown()
	}
}

// pumpLocalToCloud 本地连接 → 云:循环读块并写 DATA 帧,帧头 RID 用该桥的 prid
// (云端按此归属回流);读 EOF/错误 = 本地侧收敛,关桥并尽力通告 CLOSE。
func (n *NodeCore) pumpLocalToCloud(s *session, b *bridge) {
	// goroutine 入口 recover 纵深:单条服务流的泵 panic(MustJSONFrame/
	// NewDataFrame 构造或本地连接异常)只收敛该桥,不许杀节点进程。
	defer func() {
		if r := recover(); r != nil {
			n.logger().Error("noded: 上行泵 panic,收敛桥", "prid", b.prid,
				"stream", b.streamID, "panic", r, "stack", string(debug.Stack()))
			s.removeBridge(b)
			b.shutdown()
		}
	}()
	buf := make([]byte, bridgeChunk)
	for {
		select {
		case <-b.stop:
			return
		default:
		}
		m, err := b.local.Read(buf)
		if m > 0 {
			chunk := make([]byte, m)
			copy(chunk, buf[:m])
			if werr := s.sendFrame(frame.NewDataFrame(b.prid, chunk)); werr != nil {
				n.logger().Warn("noded: DATA 上云失败", "prid", b.prid, "stream", b.streamID, "err", werr)
				s.removeBridge(b)
				b.shutdown()
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				n.logger().Info("noded: 本地侧收敛", "prid", b.prid, "stream", b.streamID)
			} else {
				n.logger().Warn("noded: 本地读失败", "prid", b.prid, "stream", b.streamID, "err", err)
			}
			if s.removeBridge(b) { // 仍登记在案才代关云端流
				n.sendClose(s, b.streamID, "local_eof")
			}
			b.shutdown()
			return
		}
	}
}

// sendAck 回通用 ACK(rid 回填请求帧 rid + rid_ref 对齐,§2.1/§2.3)。
func (n *NodeCore) sendAck(s *session, rid uint32) error {
	return n.sendAckDetail(s, rid, nil)
}

// sendAckDetail 回带 detail 的 ACK(UDP 服务流附 udp_local=本机监听地址;
// detail=nil 时与 sendAck 等价,载荷省略 detail 键)。
func (n *NodeCore) sendAckDetail(s *session, rid uint32, detail map[string]any) error {
	ref := uint64(rid)
	ok := true
	return s.sendFrame(frame.MustJSONFrame(frame.TypeAck, rid,
		frame.AckPayload{RIDRef: &ref, OK: &ok, Detail: detail}))
}

// sendErr 回 ERR 帧(rid 回填;节点→云方向 §7 码,尽力发送,失败仅记日志)。
func (n *NodeCore) sendErr(s *session, rid uint32, code, msg string) {
	if err := s.sendFrame(frame.NewErrFrame(code, msg, rid, false, 0)); err != nil {
		n.logger().Warn("noded: ERR 帧发送失败", "err", err)
	}
}

// sendClose 节点主动代关服务流(本地 EOF 时云端尚不知晓)。
func (n *NodeCore) sendClose(s *session, streamID, reason string) {
	sid := streamID
	if err := s.sendFrame(frame.MustJSONFrame(frame.TypeClose, s.nextRID(),
		frame.ClosePayload{StreamID: &sid, Reason: reason})); err != nil {
		n.logger().Warn("noded: CLOSE 帧发送失败", "err", err)
	}
}
