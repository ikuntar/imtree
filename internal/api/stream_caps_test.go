// stream_caps_test.go:并发闸(PARAMS 拍板:每用户 in-flight bulk ≤3、等待队列
// ≤20、队列满回 ERR_QUEUE_FULL 带 queue_pos)。复用 api_test.go/stream_test.go 桩。
package api

import (
	"testing"
	"time"

	"imtree/internal/frame"
)

// setupCap 装配流经平面:提供方注册 node:echo,返回 (prov, cli) 两端。
func setupCap(t *testing.T) (*side, *side) {
	t.Helper()
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcReg(t, prov, 10, "n1", "node:echo")
	return prov, cli
}

// sendStreamOpen 客户端发一条 STREAM_OPEN(rid=r,stream_id=sid,服务 node:echo)。
// 注:不复用 stream_multi_test.go 的 openStream(其内部已消费 ACK/提供方帧)。
func sendStreamOpen(t *testing.T, cli *side, rid uint32, sid string) {
	t.Helper()
	svc := "node:echo"
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, rid, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
}

// nextErrPayload 读下一帧并要求为 ERR,解出载荷(含 queue_pos)。
func nextErrPayload(t *testing.T, s *side) frame.ErrPayload {
	t.Helper()
	f := s.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("期望 ERR 帧,实际 0x%02X %s", f.Type, f.Payload)
	}
	var p frame.ErrPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

// ① 同用户第 4 条 STREAM_OPEN 入队 → 延迟 ACK(窗口内无帧);前 3 条不受影响。
func TestStreamOpenInflightQueues(t *testing.T) {
	prov, cli := setupCap(t)
	ids := []string{"s1", "s2", "s3"}
	rids := []uint32{20, 21, 22}
	for i := range ids {
		sendStreamOpen(t, cli, rids[i], ids[i])
		if f := cli.next(t); f.Type != frame.TypeAck {
			t.Fatalf("第 %d 条应 ACK,实际 0x%02X", i+1, f.Type)
		}
	}
	// 前 3 条已透传提供方(不受并发闸影响)
	for i := 0; i < 3; i++ {
		if f := prov.next(t); f.Type != frame.TypeStreamOpen {
			t.Fatalf("提供方第 %d 条应收 STREAM_OPEN,实际 0x%02X", i+1, f.Type)
		}
	}
	// 第 4 条:in-flight 已满 → 入队(延迟 ACK),窗口内既无 ACK 也无 ERR
	sendStreamOpen(t, cli, 23, "s4")
	cli.expectNone(t, 250*time.Millisecond)
}

// ② 关流释放并发槽:in-flight 3 关 1 后可再开(第 4 条直接 ACK,不再排队)。
func TestStreamOpenSlotReleased(t *testing.T) {
	prov, cli := setupCap(t)
	ids := []string{"s1", "s2", "s3"}
	rids := []uint32{20, 21, 22}
	for i := range ids {
		sendStreamOpen(t, cli, rids[i], ids[i])
		cli.next(t)  // ACK
		prov.next(t) // 透传 STREAM_OPEN
	}
	sid := "s1"
	cli.send(t, frame.MustJSONFrame(frame.TypeClose, 30, frame.ClosePayload{StreamID: &sid}))
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("CLOSE 应 ACK,实际 0x%02X", f.Type)
	}
	prov.next(t) // 透传 CLOSE
	// 槽已释放:第 4 条直接 ACK
	sendStreamOpen(t, cli, 40, "s4")
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("关流后第 4 条应 ACK,实际 0x%02X %s", f.Type, f.Payload)
	}
}

// ③ 队列满(20+1)回 ERR_QUEUE_FULL 且载荷带 queue_pos(=在飞数 3)。
func TestStreamQueueFull(t *testing.T) {
	_, cli := setupCap(t)
	ids := []string{"s1", "s2", "s3"}
	for i, rid := range []uint32{20, 21, 22} {
		sendStreamOpen(t, cli, rid, ids[i])
		cli.next(t) // ACK
	}
	// 填满队列:后 20 条(s4..s23)入队,均无回帧(延迟 ACK)
	for i := 0; i < 20; i++ {
		sendStreamOpen(t, cli, uint32(100+i), "q"+string(rune('a'+i)))
	}
	// 第 21 条排队请求(队列已满 ≥20)→ 立即 ERR_QUEUE_FULL(queue_pos=在飞数 3)
	sendStreamOpen(t, cli, 200, "overflow")
	p := nextErrPayload(t, cli)
	if p.Code == nil || *p.Code != ErrQueueFullCode {
		t.Fatalf("应 ERR_QUEUE_FULL,得到 %v", p.Code)
	}
	if !p.Retryable {
		t.Fatal("ERR_QUEUE_FULL 应 retryable=true")
	}
	if p.QueuePos != 3 {
		t.Fatalf("queue_pos 应=在飞数 3,得到 %d", p.QueuePos)
	}
}
