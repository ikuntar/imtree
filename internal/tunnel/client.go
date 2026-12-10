package tunnel

// Client 是节点(资源方)侧的隧道会话封装:节点出站连到云端,TLS 握手
// 后的 net.Conn 交给 NewClient,内部起 yamux.Client 会话。
// 按 §6 约定,节点主动开出第一条流作为控制流(OpenControl),与云端
// Server.Control() 的"首个 Accept=控制流"配对。断线退避重连逻辑不在本包
// (本包只管一条隧道会话的生命周期,重连由上层拿新 conn 重建 Client)。

import (
	"fmt"
	"net"
	"sync"

	"github.com/hashicorp/yamux"
)

// Client 管理节点侧一条 yamux 隧道会话的生命周期。
type Client struct {
	sess *yamux.Session

	mu         sync.Mutex
	control    net.Conn // 首条流=控制流,懒开一次后缓存
	controlGot bool
	closed     bool
}

// NewClient 在已建立的出站连接上起客户端会话。cfg 为 nil 时用 DefaultConfig()。
func NewClient(conn net.Conn, cfg *yamux.Config) (*Client, error) {
	if conn == nil {
		return nil, fmt.Errorf("tunnel: nil conn")
	}
	if cfg == nil {
		cfg = DefaultConfig()
	}
	sess, err := yamux.Client(conn, cfg)
	if err != nil {
		return nil, fmt.Errorf("tunnel: yamux.Client: %w", err)
	}
	return &Client{sess: sess}, nil
}

// OpenControl 打开控制流(第一条流)。重复调用返回同一条流。
// 等待期间不持有会话锁(Open 可能阻塞到 StreamOpenTimeout)。
func (c *Client) OpenControl() (net.Conn, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, yamux.ErrSessionShutdown
	}
	if c.controlGot {
		conn := c.control
		c.mu.Unlock()
		return conn, nil
	}
	c.mu.Unlock()

	stream, err := c.sess.Open()
	if err != nil {
		return nil, fmt.Errorf("tunnel: open control stream: %w", err)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.controlGot {
		c.control, c.controlGot = stream, true
		return c.control, nil
	}
	// 并发竞争兜底:控制流已被别的调用取得,本条按普通数据流返回。
	return stream, nil
}

// AcceptData 接受云端(网关)主动开出来的数据流(下行 STREAM 通道)。
func (c *Client) AcceptData() (net.Conn, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, yamux.ErrSessionShutdown
	}
	stream, err := c.sess.Accept()
	if err != nil {
		return nil, fmt.Errorf("tunnel: accept data stream: %w", err)
	}
	return stream, nil
}

// OpenStream 开一条新数据流(上传时 STREAM_OPEN 后的 DATA 通道)。
func (c *Client) OpenStream() (net.Conn, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, yamux.ErrSessionShutdown
	}
	stream, err := c.sess.Open()
	if err != nil {
		return nil, fmt.Errorf("tunnel: open stream: %w", err)
	}
	return stream, nil
}

// IsClosed 报告隧道会话是否已关闭(显式 Close 或 yamux 会话已终止;
// sess 为 nil 的零值/未装配句柄一律视为关闭)。
func (c *Client) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed || c.sess == nil || c.sess.IsClosed()
}

// Alive 存活位(节点重连/上层存活判定用)。
func (c *Client) Alive() bool { return !c.IsClosed() }

// Close 关闭会话(向云端发 shutdown,云端据此回 ERR_NODE_OFFLINE),
// 幂等:重复调用返回 nil。
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.mu.Unlock()
	return closeSession(c.sess)
}
