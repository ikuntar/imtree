package tunnel

// Server 是云端(网关)侧的隧道会话封装:节点从外面连进来,TLS 握手后的
// net.Conn 交给 NewServer,内部起 yamux.Server 会话。
//
// 控制流约定(PROTOCOL §6):第一个被对端开出来、被 Accept 到的流 = 控制流,
// 由 Control() 阻塞获取;之后的流一律视为数据流,由 AcceptData() 获取。
// 网关侧也可主动 OpenStream 给下行 STREAM 帧对应的数据流使用。
// 控制流/数据流的具体帧协议不在本包,本包只交付 net.Conn 语义的双向流。

import (
	"fmt"
	"net"
	"sync"

	"github.com/hashicorp/yamux"
)

// Server 管理云端侧一条 yamux 隧道会话的生命周期。
type Server struct {
	sess *yamux.Session

	mu         sync.Mutex
	control    net.Conn // 首条被 Accept 的流,懒获取后缓存
	controlGot bool
	closed     bool
}

// NewServer 在已建立的连接(通常是 TLS 握手完成的 net.Conn,测试可用
// net.Pipe/TCP loopback)上起服务端会话。cfg 为 nil 时用 DefaultConfig()。
func NewServer(conn net.Conn, cfg *yamux.Config) (*Server, error) {
	if conn == nil {
		return nil, fmt.Errorf("tunnel: nil conn")
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}
	sess, err := yamux.Server(conn, cfg)
	if err != nil {
		return nil, fmt.Errorf("tunnel: yamux.Server: %w", err)
	}
	return &Server{sess: sess}, nil
}

// Control 获取控制流:阻塞直到对端开出第一条流(约定首条=控制流)。
// 重复调用返回同一条流;拿到后其余流归 AcceptData 管。
// 注意:等待期间不持有会话锁,不阻塞 AcceptData/OpenStream。
func (s *Server) Control() (net.Conn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, yamux.ErrSessionShutdown
	}
	if s.controlGot {
		c := s.control
		s.mu.Unlock()
		return c, nil
	}
	s.mu.Unlock()

	stream, err := s.sess.Accept()
	if err != nil {
		return nil, fmt.Errorf("tunnel: wait control stream: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.controlGot {
		s.control, s.controlGot = stream, true
		return s.control, nil
	}
	// 并发调用竞争:控制流已被别的调用拿走,本条按数据流语义返回给调用方
	// (上层不应并发调 Control,此分支仅是兜底,不做不可行的"退回"操作)。
	return stream, nil
}

// AcceptData 接受一条数据流(节点为某次传输开出来的 yamux 流)。
func (s *Server) AcceptData() (net.Conn, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, yamux.ErrSessionShutdown
	}
	stream, err := s.sess.Accept()
	if err != nil {
		return nil, fmt.Errorf("tunnel: accept data stream: %w", err)
	}
	return stream, nil
}

// OpenStream 由网关侧主动开一条数据流(下行 STREAM 帧对应通道)。
func (s *Server) OpenStream() (net.Conn, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, yamux.ErrSessionShutdown
	}
	stream, err := s.sess.Open()
	if err != nil {
		return nil, fmt.Errorf("tunnel: open stream: %w", err)
	}
	return stream, nil
}

// IsClosed 报告隧道会话是否已关闭(显式 Close 或 yamux 会话已终止;
// sess 为 nil 的零值/未装配句柄一律视为关闭)。
func (s *Server) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed || s.sess == nil || s.sess.IsClosed()
}

// Alive 存活位(上层 Provider.Alive/重连换代判定用)。
func (s *Server) Alive() bool { return !s.IsClosed() }

// Close 关闭会话(向对端发 shutdown),幂等:重复调用返回 nil。
// 注意:关闭会话后 Control/AcceptData/OpenStream 均报错,上层应重建隧道。
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	return closeSession(s.sess)
}
