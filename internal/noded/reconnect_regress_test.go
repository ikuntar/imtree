// reconnect_regress_test.go:Q2 挂钩三——断线后 ≤5s 全服务恢复。
// 复用 noded_test.go 的假云端桩;方法学见 internal/regress/README.md。
package noded

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"imtree/internal/frame"
)

// startEcho 起本地 TCP 回显服务(桥接目标)。
func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c) // 原样回显
			}(c)
		}
	}()
	return ln.Addr().String()
}

// TestRegress_断线5s恢复:暴力掐断隧道,重新注册 ≤5s(退避下限 1s 拍板值),
// 且重连后 STREAM 桥接回显仍通。
func TestRegress_断线5s恢复(t *testing.T) {
	echoAddr := startEcho(t)
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": echoAddr})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()

	s1 := cloud.nextSession(t) // 首次注册
	if got := cloud.regRids.Load(); got < 1 {
		t.Fatalf("首次注册未观测到(regRids=%d)", got)
	}

	// 暴力掐断:关控制流并结束 handler(yamux 会话随之拆毁)
	t0 := time.Now()
	_ = s1.ctrl.Close()
	close(s1.done)

	s2 := cloud.nextSession(t) // 重连注册
	elapsed := time.Since(t0)
	if elapsed > 5*time.Second {
		t.Fatalf("断线恢复耗时 %v 超 5s(Q2 钩子)", elapsed)
	}

	// 重连后桥接回显:STREAM_OPEN → DATA ping → DATA echo
	sid, svc := "r1", "node:echo"
	writeFrame(t, s2.ctrl, frame.MustJSONFrame(frame.TypeStreamOpen, 10,
		frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}))
	for i := 0; i < 8; i++ { // 跳透传/竞态帧,等 ACK
		f := readFrameTo(t, s2.ctrl, 5*time.Second)
		if f.Type == frame.TypeAck {
			break
		}
	}
	writeFrame(t, s2.ctrl, &frame.Frame{
		Header:  frame.Header{Ver: 1, Type: frame.TypeData, RID: 10}, // = STREAM_OPEN RID(该流标签)
		Payload: []byte("ping-after-recover"),
	})
	for i := 0; i < 8; i++ {
		f := readFrameTo(t, s2.ctrl, 5*time.Second)
		if f.Type == frame.TypeData {
			if string(f.Payload) != "ping-after-recover" {
				t.Fatalf("回显失真: %q", f.Payload)
			}
			t.Logf("断线恢复 %v,桥接回显完好", elapsed)
			_ = s2.ctrl.Close()
			close(s2.done)
			return
		}
	}
	t.Fatal("重连后未收到桥接回显")
}
