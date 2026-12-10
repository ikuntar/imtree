// heartbeat.go:服务端主动心跳 + 空闲/读超时(PARAMS 拍板:服务端发起 PING)。
// 语义:对已认证会话每 interval 发 PING{nonce 随机};连续 3 个 interval 无 PONG
// 且无任何入站帧 → 先对该会话绑定的流逐个回 CLOSE(ERR_STREAM_TIMEOUT),再断连。
// 读循环每帧前设 3×interval 读 deadline 防 slowloris(见 server.go setReadDeadline)。
// PING/PONG 直接 Enqueue,不经 bulk(DATA)字节限速器。
package api

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"runtime/debug"
	"sync/atomic"
	"time"

	"imtree/internal/frame"
)

// 心跳参数(PARAMS 拍板)。默认 interval 15s(测试可经 SetHeartbeatInterval 注入)。
const (
	defaultHeartbeatInterval = 15 * time.Second
	heartbeatMissLimit       = 3 // 连续 3 个 interval 无入站活动 → 拆流/断连
)

// heartbeatIntervalNanos 心跳间隔(纳秒);0=用默认值。原子读写:测试注入与
// 运行期 goroutine 并发安全。
var heartbeatIntervalNanos atomic.Int64

// SetHeartbeatInterval 注入心跳间隔(测试/装配用;≤0 回落默认 15s)。
func SetHeartbeatInterval(d time.Duration) { heartbeatIntervalNanos.Store(int64(d)) }

// heartbeatInterval 当前生效心跳间隔(≤0 用默认)。
func heartbeatInterval() time.Duration {
	if v := heartbeatIntervalNanos.Load(); v > 0 {
		return time.Duration(v)
	}
	return defaultHeartbeatInterval
}

// readTimeout 读循环 deadline = 3×interval(slowloris/半开连接防护)。
func readTimeout() time.Duration { return 3 * heartbeatInterval() }

// startHeartbeat 起服务端心跳 goroutine(仅鉴权成功后调用;会话关闭即退)。
func (s *Session) startHeartbeat() {
	if interval := heartbeatInterval(); interval > 0 {
		go s.heartbeatLoop(interval)
	}
}

// heartbeatLoop 每 interval 发 PING 并检查入站活动;连续 heartbeatMissLimit
// 个周期无任何入站帧 → 心跳失联收尾。入站活动(含客户端 PONG)由读循环
// noteInbound 打点。
func (s *Session) heartbeatLoop(interval time.Duration) {
	// goroutine 入口 recover 纵深(与 dispatchSafe 互补):serverPingFrame/
	// Enqueue 内的 MustJSONFrame 序列化若 panic,只收尾本会话,不许杀进程。
	defer func() {
		if r := recover(); r != nil {
			log.Printf("api: heartbeat goroutine panic,已关闭会话: %v\n%s", r, debug.Stack())
			s.Close()
		}
	}()
	t := time.NewTicker(interval)
	defer t.Stop()
	misses := 0
	last := s.lastInboundAt()
	for {
		select {
		case <-s.closed:
			return
		case <-t.C:
			if !s.IsAuthenticated() {
				continue
			}
			s.Enqueue(serverPingFrame())
			if cur := s.lastInboundAt(); cur > last {
				last, misses = cur, 0
			} else {
				misses++
			}
			if misses >= heartbeatMissLimit {
				s.onHeartbeatTimeout()
				return
			}
		}
	}
}

// serverPingFrame 服务端 PING(随机 nonce,rid=0;客户端按 §2.3 回 PONG 回填)。
func serverPingFrame() *frame.Frame {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return frame.MustJSONFrame(frame.TypePing, 0, frame.PingPayload{Nonce: hex.EncodeToString(b[:])})
}

// onHeartbeatTimeout 心跳失联收尾:先对该会话绑定流回 CLOSE(ERR_STREAM_TIMEOUT),
// 再真断连。
func (s *Session) onHeartbeatTimeout() {
	if s.srv != nil {
		s.srv.closeStreamsForSession(s)
	}
	s.Close()
}

// PONG(0x03)没有专用 handler:入站活动计数已由读循环逐帧 noteInbound 覆盖
// (见 server.go ServeConn),这里不留 dead code(此前 handlePong 无分发调用点)。
// PONG 因此落 dispatch default 的未知帧容忍面(只计数、不回帧、不断连)。

// lastInboundAt / noteInbound 入站活动时间戳(纳秒;原子读写)。
func (s *Session) lastInboundAt() int64 { return s.lastInbound.Load() }
func (s *Session) noteInbound()         { s.lastInbound.Store(time.Now().UnixNano()) }

// closeStreamsForSession 心跳失联收尾:走路由表统一解绑路径,错误码固定
// ERR_STREAM_TIMEOUT/"session idle timeout"。解绑后随后 Close 的 UnbindSession
// 不会二次回报 ERR_NODE_OFFLINE;内部拨号流(client==nil)交 sink、nil 会话
// 不 Enqueue、并发槽在 r.mu 外释放(见 unbindSessionWithReason)。
func (srv *Server) closeStreamsForSession(sess *Session) {
	if srv.streams == nil || sess == nil {
		return
	}
	srv.streams.unbindSessionWithReason(sess, ErrStreamTimeoutCode, "session idle timeout")
}
