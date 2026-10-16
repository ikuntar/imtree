// sendqueue_contract_test.go:审计 D2 #12 —— 发送队列慢消费者契约回归。
// 复用 connlimits_test.go 的 blockConn(可控写闸:非 nil gate 时 Write 阻塞)。
//
// 契约(按修复后语义):
//
//	① 未超限时帧不丢不乱(慢消费者下逐帧字节比对);
//	② 会话关闭后 Enqueue 静默丢弃、不 panic;
//	③ 超限(8MiB;先于 256 帧触发)→ 回一帧 ERR_QUEUE_FULL(retryable)后真断连
//	   (PROTOCOL「队列满=断连」口径,与 connlimits_test.go 同路径)。
package api

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	"imtree/internal/frame"
)

// waitWrites 轮询等待 blockConn 至少写入 n 次(每次 Write=一帧);超时返回 false。
func waitWrites(c *blockConn, n int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		got := len(c.writes)
		c.mu.Unlock()
		if got >= n {
			return true
		}
		time.Sleep(2 * time.Millisecond)
	}
	return false
}

func TestSendQueueSlowConsumerContract(t *testing.T) {
	t.Run("frames_preserved_in_order", func(t *testing.T) {
		// ① 慢消费者(不读)下灌 M 帧:放行后逐帧字节比对,验证不丢不乱。
		srv := NewServer(newStubStore(), &stubAuth{})
		c := newBlockConn()
		c.gate = make(chan struct{}) // writer 先堵住(模拟消费者不读)
		sess := newSession(srv, c)
		defer sess.Close()
		go sess.writeLoop()

		const m = 50 // 远低于 256 帧/8MiB 上限 → 无超限收尾
		want := make([]*frame.Frame, m)
		for i := 0; i < m; i++ {
			want[i] = &frame.Frame{
				Header:  frame.Header{Ver: frame.Version, Type: frame.TypePing, RID: uint32(i)},
				Payload: []byte(fmt.Sprintf("slow-frame-%03d", i)),
			}
			sess.Enqueue(want[i])
		}
		close(c.gate) // 放行:writer 排空积压
		if !waitWrites(c, m, 2*time.Second) {
			c.mu.Lock()
			got := len(c.writes)
			c.mu.Unlock()
			t.Fatalf("2s 内应写出 %d 帧,实际 %d", m, got)
		}
		c.mu.Lock()
		got := append([][]byte(nil), c.writes...)
		c.mu.Unlock()
		if len(got) != m {
			t.Fatalf("应写满 %d 帧,实际 %d(丢帧/重复)", m, len(got))
		}
		for i := 0; i < m; i++ {
			if !bytes.Equal(got[i], want[i].Bytes()) {
				t.Fatalf("第 %d 帧线上字节不一致(乱序/失真)\n got=%q\nwant=%q",
					i, got[i], want[i].Bytes())
			}
		}
	})

	t.Run("enqueue_after_close_is_silent", func(t *testing.T) {
		// ② 会话关闭后 Enqueue 静默丢弃、不 panic、不再写线。
		srv := NewServer(newStubStore(), &stubAuth{})
		c := newBlockConn()
		sess := newSession(srv, c)
		defer sess.Close()
		go sess.writeLoop()

		sess.Enqueue(frame.MustJSONFrame(frame.TypePing, 1, frame.PingPayload{Nonce: "n"}))
		if !waitWrites(c, 1, 2*time.Second) {
			t.Fatal("首帧未写出")
		}
		sess.Close()
		c.mu.Lock()
		before := len(c.writes)
		c.mu.Unlock()

		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("会话关闭后 Enqueue 不应 panic:%v", r)
			}
		}()
		for i := 0; i < maxPendingFrames+8; i++ { // 远超上限也不触发超限编排
			sess.Enqueue(frame.MustJSONFrame(frame.TypePing, uint32(i), frame.PingPayload{Nonce: "x"}))
		}
		time.Sleep(80 * time.Millisecond)
		c.mu.Lock()
		after := len(c.writes)
		c.mu.Unlock()
		if after != before {
			t.Fatalf("关闭后 Enqueue 应静默丢弃,实际新增写帧 %d", after-before)
		}
	})

	t.Run("overflow_emits_err_then_closes", func(t *testing.T) {
		// ③ 超限(8MiB 先于 256 帧触发)→ 回 ERR_QUEUE_FULL 后真断连。
		srv := NewServer(newStubStore(), &stubAuth{})
		c := newBlockConn()
		c.gate = make(chan struct{}) // 堵住 writer,让队列积压
		sess := newSession(srv, c)
		defer sess.Close()
		go sess.writeLoop()

		// 64KiB 载荷/帧:约 128 帧即超 8MiB 字节上限(先于 256 帧上限)。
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
		// 末帧应为 ERR_QUEUE_FULL(retryable);拼接写入字节流逐帧解析。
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
		if p.Code == nil || *p.Code != ErrQueueFullCode || !p.Retryable {
			t.Fatalf("应为 ERR_QUEUE_FULL(retryable),实际 %v(retryable=%v)", p.Code, p.Retryable)
		}
	})
}
