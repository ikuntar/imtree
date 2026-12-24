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
	"time"

	"imtree/internal/frame"
)

// 桥读缓冲大小:哑管道只搬字节,不解析载荷(§6.2;分片语义=v1 一帧一 chunk)。
const bridgeChunk = 32 * 1024

// 云→本地方向每流缓冲上限(4MiB)与单次写 deadline。溢出只收敛该流,绝不
// 阻塞 frameLoop(一个慢本地服务不得拖死同会话其它流)。真正的流级信用
// 窗口留待协议 v1.1。
const (
	bridgeMaxPending   = 4 << 20
	bridgeWriteTimeout = 30 * time.Second
)

// 节点侧错误码(与云端 §7 码表对齐的字符串;仅日志/对端可读,不参与路由)。
const (
	errSvcNotFound = "ERR_SVC_NOT_FOUND"
	errInternal    = "ERR_INTERNAL"
	errQueueFull   = "ERR_QUEUE_FULL"  // 每节点中继桥超上限(PARAMS:≤8)
	errBadRequest  = "ERR_BAD_REQUEST" // proto_hint 与服务声明不同向
)

// maxNodeBridges 每节点中继桥上限(PARAMS 拍板:每节点中继流 ≤8)。超限拒绝新桥。
const maxNodeBridges = 8

// bridge 一条活跃服务流:流标签(prid)+ 本地 TCP 连接 + 停止钩子 + 有界队列。
// 云→本地 DATA 由 frameLoop 非阻塞入队,专用 pumpCloudToLocal 串行写入本地连接;
// 队列按字节封顶(bridgeMaxPending),溢出只收敛本桥,绝不阻塞 frameLoop。
type bridge struct {
	prid     uint32 // 流标签 = STREAM_OPEN 帧头 RID;云→节点 DATA 归属判据
	streamID string
	local    net.Conn
	stop     chan struct{} // 关闭 = 令泵 goroutine 立刻收摊
	once     sync.Once

	qmu    sync.Mutex
	queue  [][]byte
	qbytes int
	wake   chan struct{} // 非阻塞唤醒(pumpCloudToLocal 消费)
}

// enqueue 非阻塞入队;false=已关闭或本桥待写字节将超过 4MiB(调用方收敛该桥)。
func (b *bridge) enqueue(p []byte) bool {
	b.qmu.Lock()
	defer b.qmu.Unlock()
	select {
	case <-b.stop:
		return false
	default:
	}
	if b.qbytes+len(p) > bridgeMaxPending {
		return false
	}
	b.queue = append(b.queue, p)
	b.qbytes += len(p)
	select {
	case b.wake <- struct{}{}:
	default:
	}
	return true
}

// dequeue 取下一块待写字节(无数据回 nil)。
func (b *bridge) dequeue() []byte {
	b.qmu.Lock()
	defer b.qmu.Unlock()
	if len(b.queue) == 0 {
		return nil
	}
	p := b.queue[0]
	b.queue[0] = nil
	b.queue = b.queue[1:]
	b.qbytes -= len(p)
	return p
}

// shutdown 幂等关桥(只生效一次):停泵、关本地连接、释放剩余队列。
func (b *bridge) shutdown() {
	b.once.Do(func() {
		close(b.stop)
		_ = b.local.Close()
		b.qmu.Lock()
		b.queue, b.qbytes = nil, 0
		b.qmu.Unlock()
	})
}

// session 帧循环期共享状态:写锁串行化控制流写(泵与循环并发写)、rid 计数、
// 并发多桥表(prid 主表 + stream_id 反查表)、会话 context(本地拨号可被取消)。
type session struct {
	ctx      context.Context
	ctrl     net.Conn
	writeMu  sync.Mutex
	ridMu    sync.Mutex
	ridSeq   uint32
	mu       sync.Mutex
	bridges  map[uint32]*bridge // prid → 桥(并发多流主表)
	byStream map[string]*bridge // stream_id → 桥(CLOSE 载荷定位反查表)
	// UDP 伪连接桥(Q6):每条 STREAM_OPEN(proto_hint=udp)一条 udpBridge,
	// 该服务内多个伪连接共享此流标签(prid);DATA 载荷自带 4B 伪连接标签定位。
	udp       map[uint32]*udpBridge
	udpStream map[string]*udpBridge
	// LAN 转发入口票据核验:rid→等待应答(单帧缓冲 chan);frameLoop 收
	// LAN_AUTH_RESP/ERR 按 rid 投递,未知 rid 忽略(不阻塞帧循环)。
	lanMu          sync.Mutex
	lanPending     map[uint32]chan *frame.Frame
	done           chan struct{} // 会话结束信号(closeAll 关闭)
	doneOnce       sync.Once
	lanAuthTimeout time.Duration // 0=默认 5s;测试可注入短值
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

// registerLanPending 登记一个 LAN_AUTH_REQ 的等待通道(rid 唯一)。
func (s *session) registerLanPending(rid uint32) chan *frame.Frame {
	ch := make(chan *frame.Frame, 1)
	s.lanMu.Lock()
	if s.lanPending == nil {
		s.lanPending = make(map[uint32]chan *frame.Frame)
	}
	s.lanPending[rid] = ch
	s.lanMu.Unlock()
	return ch
}

// unregisterLanPending 摘除等待项(仅摘自己,幂等)。
func (s *session) unregisterLanPending(rid uint32, ch chan *frame.Frame) {
	s.lanMu.Lock()
	if cur, ok := s.lanPending[rid]; ok && cur == ch {
		delete(s.lanPending, rid)
	}
	s.lanMu.Unlock()
}

// deliverLanPending 按帧头 rid 把 LAN_AUTH_RESP/ERR 投递给等待者;非阻塞,
// 未知 rid 返回 false(由调用方容忍忽略)。
func (s *session) deliverLanPending(f *frame.Frame) bool {
	s.lanMu.Lock()
	ch, ok := s.lanPending[f.RID]
	if ok {
		delete(s.lanPending, f.RID)
	}
	s.lanMu.Unlock()
	if !ok {
		return false
	}
	select {
	case ch <- f:
	default:
	}
	return true
}

// shutdownDone 发出会话结束信号(幂等;唤醒在途 requestLanAuth)。
func (s *session) shutdownDone() {
	if s.done == nil {
		return
	}
	s.doneOnce.Do(func() { close(s.done) })
}

// requestLanAuth 经当前隧道向云端发 LAN_AUTH_REQ 并等待 LAN_AUTH_RESP。
// rid 取本会话唯一序列(避让启动期 AUTH/SVC_REG rid);超时默认 5s;
// 会话结束/ctx 取消立即返回错误。TypeErr 视为失败。
func (s *session) requestLanAuth(ctx context.Context, ticket string) (*frame.LanAuthRespPayload, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req := frame.LanAuthReqPayload{Ticket: &ticket}
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("noded: LAN_AUTH_REQ 载荷非法: %w", err)
	}
	rid := s.nextRID()
	ch := s.registerLanPending(rid)
	defer s.unregisterLanPending(rid, ch)
	if err := s.sendFrame(frame.MustJSONFrame(frame.TypeLanAuthReq, rid, &req)); err != nil {
		return nil, fmt.Errorf("noded: 发 LAN_AUTH_REQ: %w", err)
	}
	timeout := s.lanAuthTimeout
	if timeout <= 0 {
		timeout = lanAuthTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, errors.New("noded: 隧道会话已结束,无法核验 LAN ticket")
	case <-timer.C:
		return nil, errors.New("noded: 等 LAN_AUTH_RESP 超时")
	case f := <-ch:
		if f.Type == frame.TypeErr {
			return nil, fmt.Errorf("noded: LAN_AUTH 被拒: %s", errDetail(f))
		}
		if f.Type != frame.TypeLanAuthResp {
			return nil, fmt.Errorf("noded: LAN_AUTH 应答帧型异常 0x%02X", f.Type)
		}
		var resp frame.LanAuthRespPayload
		if err := f.DecodeJSON(&resp); err != nil {
			return nil, fmt.Errorf("noded: LAN_AUTH_RESP 载荷非法: %w", err)
		}
		if err := resp.Validate(); err != nil {
			return nil, fmt.Errorf("noded: LAN_AUTH_RESP 校验失败: %w", err)
		}
		return &resp, nil
	}
}

// addBridge 登记新桥(以 f.RID 即 prid 为流标签;**不覆盖**同会话既有桥),
// 并更新 stream_id 反查表。超出每节点中继桥上限(≤8)时拒绝登记并返回 false
// (由调用方回 ERR_QUEUE_FULL;桥关闭时由 removeBridge 自动递减,计数即
// len(s.bridges))。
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
	return registered
}

// dataTarget 云→本地 DATA 归属:只按帧头 RID(=prid)精确查表;查不到 → nil
// (容忍丢弃)。不设「最近打开」回退——随机/迟到 RID 绝不跨流串字节。
func (s *session) dataTarget(rid uint32) *bridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bridges[rid]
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
	s.shutdownDone()
	s.mu.Lock()
	all := make([]*bridge, 0, len(s.bridges))
	for _, b := range s.bridges {
		all = append(all, b)
	}
	udpAll := make([]*udpBridge, 0, len(s.udp))
	for _, b := range s.udp {
		udpAll = append(udpAll, b)
	}
	s.bridges, s.byStream = nil, nil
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
	s := &session{ctx: ctx, ctrl: ctrl, ridSeq: rid.next, done: make(chan struct{})} // 延续会话 rid 序列
	// 认证/注册完成后发布活跃会话给 LAN 转发入口;退出时仅清理自己。
	n.setActiveLanSession(s)
	defer s.closeAll() // 会话断开:全部桥就地收敛 + 唤醒在途 LAN 核验
	defer n.clearActiveLanSession(s)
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
		case frame.TypeLanAuthResp:
			// LAN 票据核验应答:按 rid 投递给等待者,未知 rid 容忍忽略(§2.2)。
			s.deliverLanPending(f)
		case frame.TypeErr:
			// 云端错误通告:命中在途 LAN 核验则投递给等待者;其余记日志不断连
			// (§7:是否重连由码表 retryable 决定,v1 节点侧先全部容忍;致命错
			// 最终体现为云端关流 → 帧循环 EOF)
			if s.deliverLanPending(f) {
				n.logger().Warn("noded: 云端 ERR(LAN 核验)", "detail", errDetail(f))
				break
			}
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
	// 服务声明的 proto 与 STREAM_OPEN 的 proto_hint 必须同向(网关已先校验,
	// 节点侧再验一层,防直连/旧网关把 UDP 流误当 TCP 拨号,或反之):
	//   - SvcProto[svc]=="udp":hint 只能空或 udp,走伪连接桥(Q6);
	//   - 其余(tcp/http/缺省):hint=udp 一律拒绝(ERR_BAD_REQUEST)。
	if svcProto := n.SvcProto[*p.ServiceID]; svcProto == "udp" {
		if p.ProtoHint != "" && p.ProtoHint != "udp" {
			n.sendErr(s, f.RID, errBadRequest, "服务为 UDP,proto_hint 须为空或 udp: "+*p.ServiceID)
			return nil
		}
		return n.handleUDPStreamOpen(s, f, p)
	} else if p.ProtoHint == "udp" {
		n.sendErr(s, f.RID, errBadRequest, "服务非 UDP,不接受 proto_hint=udp: "+*p.ServiceID)
		return nil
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
	b := &bridge{prid: f.RID, streamID: *p.StreamID, local: local,
		stop: make(chan struct{}), wake: make(chan struct{}, 1)}
	// 并发多流:以 STREAM_OPEN 帧头 RID 为流标签登记,不覆盖任何既有桥。
	// 每节点中继桥 ≤8(PARAMS):超限拒新桥,关本地连接并回 ERR_QUEUE_FULL。
	if !s.addBridge(b) {
		_ = local.Close()
		n.sendErr(s, f.RID, errQueueFull, "节点并发中继桥已达上限(8)")
		return nil
	}
	// 本地→云泵 + 云→本地点泵:双向各自独立,互不阻塞 frameLoop。
	go n.pumpLocalToCloud(s, b)
	go n.pumpCloudToLocal(s, b)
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

// handleData 云→本地:DATA 裸字节交给 RID(=prid)所指桥的字节有界队列;
// RID 未命中则容忍丢弃(没有「最近打开」回退,随机/迟到 DATA 绝不串流)。
// frameLoop 永不因单个慢本地服务阻塞:队列超 4MiB 只收敛该桥并代发 CLOSE。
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
	// 拷贝载荷:队列跨 goroutine 持有,帧/读缓冲可能被复用;只拷 DATA 字节,
	// 不解析(哑管道红线)。
	payload := make([]byte, len(f.Payload))
	copy(payload, f.Payload)
	if b.enqueue(payload) {
		return
	}
	// 溢出/已关闭:只拆这一条慢流,不阻塞 frameLoop、不影响同会话其它桥。
	n.logger().Warn("noded: 云→本地缓冲超限,收敛桥", "prid", b.prid,
		"stream", b.streamID, "queued", b.qbytes)
	s.removeBridge(b)
	b.shutdown()
	_ = n.sendClose(s, b.streamID, "local_backpressure")
}

// pumpCloudToLocal 云→本地写泵:串行消费桥的有界队列写入本地连接。独立
// goroutine 保证 frameLoop 的非阻塞入队语义;写 deadline 30s 防本地服务
// 卡死;panic/写失败只收敛本桥(recover 纵深),不杀节点进程。
func (n *NodeCore) pumpCloudToLocal(s *session, b *bridge) {
	defer func() {
		if r := recover(); r != nil {
			n.logger().Error("noded: 下行泵 panic,收敛桥", "prid", b.prid,
				"stream", b.streamID, "panic", r, "stack", string(debug.Stack()))
		}
		s.removeBridge(b)
		b.shutdown()
	}()
	for {
		select {
		case <-b.stop:
			return
		case <-b.wake:
		}
		for {
			p := b.dequeue()
			if p == nil {
				break
			}
			_ = b.local.SetWriteDeadline(time.Now().Add(bridgeWriteTimeout))
			if _, err := b.local.Write(p); err != nil {
				if !errors.Is(err, net.ErrClosed) {
					n.logger().Warn("noded: 写本地失败,收敛桥", "prid", b.prid,
						"stream", b.streamID, "err", err)
				}
				return
			}
		}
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
func (n *NodeCore) sendClose(s *session, streamID, reason string) error {
	sid := streamID
	if err := s.sendFrame(frame.MustJSONFrame(frame.TypeClose, s.nextRID(),
		frame.ClosePayload{StreamID: &sid, Reason: reason})); err != nil {
		n.logger().Warn("noded: CLOSE 帧发送失败", "err", err)
		return err
	}
	return nil
}
