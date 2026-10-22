// deliver_rid_test.go:PROTOCOL §2.1 不变量 —— 广播投递帧 rid 恒 0。
//
// 背景(前端来件 2026-10-22 第 1 条):deliver() 曾把发送方的帧原样转发,接收端
// 会拿自己同号 rid 的请求去匹配,把别人发来的消息误判成自己的应答。修法=投递前
// 复制帧头并把 RID 置 0,发送方的应答仍带原 rid。
package api

import (
	"testing"

	"imtree/internal/frame"
)

func TestDeliveredFrameRIDIsZero(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{}) // 同一用户 u1 两个设备:发送方 + 接收方
	send := login(t, srv, 1, "d1")
	recv := login(t, srv, 2, "d2")

	const myRID = 42
	send.send(t, msgFrame(myRID, "cm-rid", "hi"))

	// 发送方:MSG_ACK 回填自己的 rid(应答语义不变)。
	f := send.next(t)
	if f.Type != frame.TypeMsgAck || f.RID != myRID {
		t.Fatalf("发送方应收到 rid=%d 的 MSG_ACK,实际 type=0x%02X rid=%d", myRID, f.Type, f.RID)
	}

	// 接收方:MSG 投递帧 rid 必须为 0,不能带发送方的 42。
	g := recv.next(t)
	if g.Type != frame.TypeMsg {
		t.Fatalf("接收方应收到 MSG,实际 0x%02X", g.Type)
	}
	if g.RID != 0 {
		t.Fatalf("投递帧 rid 必须为 0(PROTOCOL §2.1),实际 %d", g.RID)
	}
}
