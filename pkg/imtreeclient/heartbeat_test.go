package imtreeclient

import (
	"context"
	"net"
	"testing"
	"time"

	"imtree/internal/frame"
)

// TestClientAnswersPingWithPong 回归:引擎必须回 PONG。
// 背景(2026-11-12):读循环把 PING 落进 default 分支忽略,云端 3×15s 收不到
// 入站帧即判失联 —— 引擎会话每 45 秒掉线重连一次(state 抖动),重连窗口内
// 在飞请求全部失败。此测试防再犯。
func TestClientAnswersPingWithPong(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	var cc net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for {
		fc.mu.Lock()
		n, conn := fc.authOK, fc.conn
		fc.mu.Unlock()
		if n > 0 && conn != nil {
			cc = conn
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("客户端未完成 AUTH")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := frame.WriteFrame(cc, frame.MustJSONFrame(frame.TypePing, 99,
		frame.PingPayload{Nonce: "c-1"})); err != nil {
		t.Fatalf("写 PING 失败: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		fc.mu.Lock()
		n := len(fc.pongs)
		rid, nonce := uint32(0), ""
		if n > 0 {
			nonce, rid = fc.pongs[n-1].Nonce, fc.pongRID[n-1]
		}
		fc.mu.Unlock()
		if n > 0 {
			if rid != 99 {
				t.Fatalf("PONG 应回填 rid=99,实际 %d", rid)
			}
			if nonce != "c-1" {
				t.Fatalf("PONG nonce 应回填 c-1,实际 %q", nonce)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("3 秒内没有收到 PONG(引擎读循环忽略 PING?)")
}
