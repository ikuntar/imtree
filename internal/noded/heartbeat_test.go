package noded

import (
	"context"
	"testing"
	"time"

	"imtree/internal/frame"
)

// TestNodeAnswersPingWithPong 回归:节点必须回 PONG。
// 背景(2026-11-12):节点帧循环把 PING 落进 default 分支忽略,服务端 3×15s
// 收不到入站帧即按失联拆会话 —— 每条隧道活不过 45 秒,表现为
// ERR_BAD_FRAME「长度前缀截断(i/o deadline reached)」。此测试防再犯。
func TestNodeAnswersPingWithPong(t *testing.T) {
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": "127.0.0.1:1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()

	cs := cloud.nextSession(t)
	if err := frame.WriteFrame(cs.ctrl, frame.MustJSONFrame(frame.TypePing, 7,
		frame.PingPayload{Nonce: "n-abc"})); err != nil {
		t.Fatalf("写 PING 失败: %v", err)
	}
	_ = cs.ctrl.SetReadDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = cs.ctrl.SetReadDeadline(time.Time{}) }()

	f, err := frame.ReadFrame(cs.ctrl)
	if err != nil {
		t.Fatalf("等 PONG 失败(节点没有回心跳应答?): %v", err)
	}
	if f.Type != frame.TypePong {
		t.Fatalf("应答帧型应为 PONG(0xF1),实际 0x%02X", f.Type)
	}
	if f.RID != 7 {
		t.Fatalf("PONG 应回填 PING 的 rid=7,实际 %d", f.RID)
	}
	var p frame.PongPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatalf("PONG 载荷非法: %v", err)
	}
	if p.Nonce != "n-abc" {
		t.Fatalf("PONG nonce 应回填 n-abc,实际 %q", p.Nonce)
	}
}
