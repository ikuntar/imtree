// connlimits_test.go:连接生命周期治理回归(审计整改批次2,2026-10-16):
// 发送队列上限(256 帧/8MiB → ERR_QUEUE_FULL 真断连)、写前 deadline+写失败断连、
// 心跳失联 3 周期拆连。
package api

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
)

// blockConn 可控假连接:Write 可拦(gate)/可错(werr),记录写入字节与
// SetWriteDeadline 调用;实现 deadlineConn。Read 永久阻塞至 Close。
type blockConn struct {
	mu     sync.Mutex
	rd     chan struct{}
	gate   chan struct{} // 非 nil:Write 阻塞到该 chan 关闭
	writes [][]byte
	setWD  int
	werr   error
}

func newBlockConn() *blockConn { return &blockConn{rd: make(chan struct{})} }

func (c *blockConn) Read(p []byte) (int, error) {
	<-c.rd
	return 0, net.ErrClosed
}

func (c *blockConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	g, err := c.gate, c.werr
	c.mu.Unlock()
	if g != nil {
		<-g
	}
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	c.mu.Unlock()
	return len(p), nil
}

func (c *blockConn) Close() error {
	select {
	case <-c.rd:
	default:
		close(c.rd)
	}
	return nil
}

func (c *blockConn) SetWriteDeadline(time.Time) error {
	c.mu.Lock()
	c.setWD++
	c.mu.Unlock()
	return nil
}

func (c *blockConn) SetReadDeadline(time.Time) error { return nil }

// ① 队列超限 → 回 ERR_QUEUE_FULL(rid=0,retryable)后真断连(PROTOCOL:队列满=断连)。
func TestQueueOverflowEmitsErrFrameAndCloses(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	c := newBlockConn()
	c.gate = make(chan struct{}) // writer 先堵住,让队列积压
	sess := newSession(srv, c)
	go sess.writeLoop()

	// 64KiB 载荷/帧:约 128 帧即超 8MiB 字节上限(先于 256 帧上限触发)
	big := &frame.Frame{Header: frame.Header{Ver: frame.Version, Type: frame.TypePing},
		Payload: make([]byte, 64<<10)}
	for i := 0; i < 200; i++ {
		sess.Enqueue(big)
	}
	close(c.gate) // 放行:writer 排空 → 队列满收尾 → Close

	select {
	case <-sess.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("队列超限排空后会话未关闭(未真断连)")
	}
	c.mu.Lock()
	stream := bytes.Join(c.writes, nil)
	c.mu.Unlock()
	// 拼接写入字节流,逐帧解;最后一帧应是 ERR_QUEUE_FULL
	r := bytes.NewReader(stream)
	var last *frame.Frame
	for {
		f, err := frame.ReadFrame(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("解帧: %v", err)
		}
		last = f
	}
	if last == nil || last.Type != frame.TypeErr {
		t.Fatalf("末帧应为 ERR,实际 %+v", last)
	}
	var p frame.ErrPayload
	if err := last.DecodeJSON(&p); err != nil {
		t.Fatal(err)
	}
	if *p.Code != ErrQueueFullCode || !p.Retryable {
		t.Fatalf("应为 ERR_QUEUE_FULL(retryable),实际 %s(retryable=%v)", *p.Code, p.Retryable)
	}
}

// ② 写超时/写失败 → 会话关闭;写帧前必须设 SetWriteDeadline。
func TestWriteTimeoutClosesSession(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	c := newBlockConn()
	c.werr = os.ErrDeadlineExceeded // 写即超时
	sess := newSession(srv, c)
	go sess.writeLoop()
	sess.Enqueue(frame.MustJSONFrame(frame.TypePing, 0, frame.PingPayload{Nonce: "n"}))

	select {
	case <-sess.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("写超时后会话未关闭")
	}
	if c.setWD == 0 {
		t.Fatal("写帧前未设置 SetWriteDeadline(写超时防护缺失)")
	}
}

// ③ 心跳失联:3 个周期无入站 → 服务端拆连(间隔注入 30ms;不回 PONG)。
func TestHeartbeatTimeoutClosesSession(t *testing.T) {
	SetHeartbeatInterval(30 * time.Millisecond)
	defer SetHeartbeatInterval(0)
	srv := NewServer(newStubStore(), &stubAuth{})
	s := login(t, srv, 1, "d1") // markAuthed 起心跳

	deadline := time.After(2 * time.Second)
	for {
		select {
		case r := <-s.outc:
			if r.err != nil {
				return // 连接被服务端关闭 = 预期
			}
			if r.f.Type != frame.TypePing {
				t.Fatalf("心跳期只应收到 PING,实际 0x%02X", r.f.Type)
			}
		case <-deadline:
			t.Fatal("心跳失联后 2s 内未拆连")
		}
	}
}
