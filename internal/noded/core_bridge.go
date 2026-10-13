// core_bridge.go:帧循环与"云 ↔ 本地 TCP 服务"双向哑管道桥。
//
// 过渡态申报(与云端 internal/api/stream.go 同语义):v1 帧头无 stream_id,
// DATA 帧只按会话当前**单活跃流**归属——新 STREAM_OPEN 覆盖旧桥(旧桥被
// 关闭并尽力通告 CLOSE);yamux 数据流分通道后,此处仅替换归属判定一处。
package noded

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"imtree/internal/frame"
)

// 桥读缓冲大小:哑管道只搬字节,不解析载荷(§6.2;分片语义=v1 一帧一 chunk)。
const bridgeChunk = 32 * 1024

// 节点侧错误码(与云端 §7 码表对齐的字符串;仅日志/对端可读,不参与路由)。
const (
	errSvcNotFound = "ERR_SVC_NOT_FOUND"
	errInternal    = "ERR_INTERNAL"
)

// bridge 一条活跃服务流:本地 TCP 连接 + 停止钩子。
type bridge struct {
	streamID string
	local    net.Conn
	stop     chan struct{} // 关闭 = 令泵 goroutine 立刻收摊
	once     sync.Once
}

// shutdown 幂等关桥(只生效一次)。
func (b *bridge) shutdown() { b.once.Do(func() { close(b.stop); _ = b.local.Close() }) }

// session 帧循环期共享状态:写锁串行化控制流写(泵与循环并发写)、rid 计数、
// 单活跃桥指针、会话 context(本地拨号可被取消)。
type session struct {
	ctx     context.Context
	ctrl    net.Conn
	writeMu sync.Mutex
	ridMu   sync.Mutex
	ridSeq  uint32
	mu      sync.Mutex
	active  *bridge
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

// setActive 装新桥;返回被覆盖的旧桥(单活跃流:新流覆盖旧桥,见包注)。
func (s *session) setActive(b *bridge) *bridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.active
	s.active = b
	return old
}

// clearActive 摘桥(仅当当前活跃就是它;防误摘被新流覆盖的旧绑定)。
func (s *session) clearActive(b *bridge) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == b {
		s.active = nil
		return true
	}
	return false
}

// getActive 当前活跃桥(可 nil)。
func (s *session) getActive() *bridge {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// frameLoop 控制流帧循环:分发 STREAM_OPEN/CLOSE/DATA/ERR,未知帧型容忍忽略
// (§2.2);IO 错误(含 ctx 取消掐流)→ 上抛断连语义。
func (n *NodeCore) frameLoop(ctx context.Context, ctrl net.Conn, rid *ridRef) error {
	s := &session{ctx: ctx, ctrl: ctrl, ridSeq: rid.next} // 延续会话 rid 序列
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
		case frame.TypeErr:
			// 云端错误通告:记日志,不断连(§7:是否重连由码表 retryable 决定,
			// v1 节点侧先全部容忍;致命错最终体现为云端关流 → 帧循环 EOF)
			n.logger().Warn("noded: 云端 ERR", "detail", errDetail(f))
		default:
			// 未知/未实现帧型:向前兼容忽略(§2.2)
		}
	}
}

// handleStreamOpen 查 services → 拨本地 TCP → 装单活跃桥 → ACK(rid 对齐)。
func (n *NodeCore) handleStreamOpen(s *session, f *frame.Frame) error {
	var p frame.StreamOpenPayload
	if err := f.DecodeJSON(&p); err != nil {
		return fmt.Errorf("noded: STREAM_OPEN 载荷非法: %w", err)
	}
	if err := p.Validate(); err != nil {
		n.sendErr(s, f.RID, errSvcNotFound, err.Error())
		return nil // 协议级错:回 ERR,不断会话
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
	b := &bridge{streamID: *p.StreamID, local: local, stop: make(chan struct{})}
	// 单活跃流过渡态:新流覆盖旧桥(见包注申报)——旧桥就地收敛。
	if old := s.setActive(b); old != nil {
		n.logger().Warn("noded: 新流覆盖旧活跃桥", "old", old.streamID, "new", b.streamID)
		old.shutdown()
	}
	// 本地→云泵:本地读到数据即造 DATA 帧回云(哑管道,不解析)。
	go n.pumpLocalToCloud(s, b)
	n.logger().Info("noded: 服务流已桥接", "stream", b.streamID,
		"service", *p.ServiceID, "local", localAddr)
	return n.sendAck(s, f.RID)
}

// handleClose 云端关流:关桥 + ACK(幂等;未知/已覆盖的流同样 ACK,§6.2)。
func (n *NodeCore) handleClose(s *session, f *frame.Frame) {
	var p frame.ClosePayload
	if err := f.DecodeJSON(&p); err != nil || p.StreamID == nil {
		n.sendErr(s, f.RID, errSvcNotFound, "CLOSE 载荷非法")
		return
	}
	if b := s.getActive(); b != nil && b.streamID == *p.StreamID {
		s.clearActive(b)
		b.shutdown()
		n.logger().Info("noded: 服务流已关闭", "stream", b.streamID)
	}
	_ = n.sendAck(s, f.RID)
}

// handleData 云→本地:DATA 裸字节写进当前活跃桥(哑管道;无活跃桥则容忍丢弃,
// 与云端 handleData 的无归属语义对称)。
func (n *NodeCore) handleData(s *session, f *frame.Frame) {
	b := s.getActive()
	if b == nil {
		return // 无归属 DATA:忽略不断连(§2.2 未知容忍面)
	}
	if _, err := b.local.Write(f.Payload); err != nil {
		n.logger().Warn("noded: 写本地失败,收敛桥", "stream", b.streamID, "err", err)
		s.clearActive(b)
		b.shutdown()
	}
}

// pumpLocalToCloud 本地连接 → 云:循环读块并写 DATA 帧;读 EOF/错误 =
// 本地侧收敛,关桥并尽力通告 CLOSE。
func (n *NodeCore) pumpLocalToCloud(s *session, b *bridge) {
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
			if werr := s.sendFrame(frame.NewDataFrame(s.nextRID(), chunk)); werr != nil {
				n.logger().Warn("noded: DATA 上云失败", "stream", b.streamID, "err", werr)
				s.clearActive(b)
				b.shutdown()
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				n.logger().Info("noded: 本地侧收敛", "stream", b.streamID)
			} else {
				n.logger().Warn("noded: 本地读失败", "stream", b.streamID, "err", err)
			}
			if s.clearActive(b) { // 仍是最活跃流才代关云端流
				n.sendClose(s, b.streamID, "local_eof")
			}
			b.shutdown()
			return
		}
	}
}

// sendAck 回通用 ACK(rid 回填请求帧 rid + rid_ref 对齐,§2.1/§2.3)。
func (n *NodeCore) sendAck(s *session, rid uint32) error {
	ref := uint64(rid)
	ok := true
	return s.sendFrame(frame.MustJSONFrame(frame.TypeAck, rid,
		frame.AckPayload{RIDRef: &ref, OK: &ok}))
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
