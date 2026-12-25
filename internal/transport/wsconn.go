// wsConn:WebSocket → api.Conn 字节流适配器(PROTOCOL §2.1)。
// 读侧抹平 WS 消息边界为连续字节流(帧层按 4B 长度前缀自同步);
// 写侧一次 Write = 一条二进制消息——api 会话循环每帧恰好一次
// WriteFrame→Write,消息边界与帧边界天然对齐。
package transport

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"imtree/internal/frame"
)

// maxConsecutiveNonBinary 连续跳过非二进制 WS 消息的上限,防文本帧泛洪空转 CPU。
const maxConsecutiveNonBinary = 16

type wsConn struct {
	ws         *websocket.Conn
	overrideIP string

	wmu sync.Mutex // gorilla 写不并发安全
	rmu sync.Mutex // 读缓冲互斥
	buf []byte     // 当前消息未消费字节
}

func newWSConn(ws *websocket.Conn) *wsConn { return &wsConn{ws: ws} }

func newWSConnWithIP(ws *websocket.Conn, ip string) *wsConn {
	return &wsConn{ws: ws, overrideIP: ip}
}

// Read 连续读字节;WS 消息耗尽则取下一条二进制消息。文本等非协议消息
// 宽容忽略(向前兼容),连续超限则按 BAD_FRAME 拒绝;控制帧由 gorilla 内部处理。
func (c *wsConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	skipped := 0
	for len(c.buf) == 0 {
		mt, b, err := c.ws.ReadMessage()
		if err != nil {
			if errors.Is(err, websocket.ErrReadLimit) {
				return 0, frame.ErrFrameTooLarge
			}
			return 0, err
		}
		if mt != websocket.BinaryMessage {
			skipped++
			if skipped > maxConsecutiveNonBinary {
				return 0, frame.ErrBadFrame
			}
			continue
		}
		c.buf = b
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

// Write 一次写出即一条二进制消息(帧边界对齐,§2.1);拷贝防调用方复用缓冲。
func (c *wsConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	b := make([]byte, len(p))
	copy(b, p)
	if err := c.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close 幂等关闭底层连接(解锁阻塞读)。
func (c *wsConn) Close() error { return c.ws.Close() }

// RemoteAddr 委托底层连接(可选能力):api 会话层据此取远端 IP 做 AUTH
// 限速主键与未认证审计 actor(ip:<addr>,M-2)。当经可信反代解析出真实客户端 IP
// 时返回该 IP。
func (c *wsConn) RemoteAddr() net.Addr {
	if c.overrideIP != "" {
		if ip := net.ParseIP(c.overrideIP); ip != nil {
			return &net.TCPAddr{IP: ip}
		}
	}
	return c.ws.RemoteAddr()
}

// SetReadDeadline/SetWriteDeadline 委托底层 gorilla 连接(deadlineConn 能力;
// api 会话层的读/写超时经此生效,与裸 TCP 同语义)。
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }

// SetReadLimit 调整底层 WS 单消息读上限(鉴权前收紧为 PreAuthMaxFrameBytes,鉴权后放宽)。
func (c *wsConn) SetReadLimit(n int64) { c.ws.SetReadLimit(n) }
