// stream_multi_test.go:RID 流标签多流并发归属(§6.2 / §9 TV-05)。
// 复用 api_test.go 的会话桩与 stream_test.go 的 dataFrame/newStreamServer/svcReg。
//
// 协议约定(见 stream.go 包注):客户端 STREAM_OPEN 帧头 RID=r 即该流数据
// 标签;提供方腿用网关分配的唯一 prid,网关按标签改写帧头 RID 双向搬运。
// 本文件只驱动两端字节级行为,验证「按 RID 流标签路由 + 载荷/字节序不失真」。
package api

import (
	"bytes"
	"fmt"
	"testing"

	"imtree/internal/frame"
)

// openStream 客户端开流:发 STREAM_OPEN(帧头 RID=cliRID)→ 收 ACK,
// 返回提供方端收到的 STREAM_OPEN 帧头 RID(即网关为该流分配的 prid),
// 并校验网关未改载荷(stream_id 原样)。
func openStream(t *testing.T, cli, prov *side, sid, svc string, cliRID uint32) uint32 {
	t.Helper()
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, cliRID, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("STREAM_OPEN 应 ACK,实际 0x%02X %s", f.Type, f.Payload)
	}
	f := prov.next(t)
	if f.Type != frame.TypeStreamOpen {
		t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
	}
	var p frame.StreamOpenPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatal(err)
	}
	if p.StreamID == nil || *p.StreamID == "" || *p.StreamID == sid {
		t.Fatalf("STREAM_OPEN 转发到提供方应使用网关分配的隔离 provStreamID(不同于客户端 %q),实际 %v", sid, p.StreamID)
	}
	return f.RID // = 网关分配的 prid
}

// TestMultiStreamInterleave 同一客户端并发多条流(不同 RID/stream_id),
// 每流用自己 RID 发带标签 "S<n>:<seq>" 的 DATA,提供方按收到的 prid 原样
// RID 回显:断言每条流回显只出现自己的标签、字节序保持(无串流/失真)。
// 并发闸(PARAMS/E-2A):每用户 in-flight bulk ≤3,超限入 FIFO 队列并延迟 ACK,
// 故并发数取上限 3(原 TV-05 的 8 条从第 4 条起会被排队、收不到 ACK)。
func TestMultiStreamInterleave(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcReg(t, prov, 10, "n1", "node:echo")

	const n = 3 // 每用户 in-flight ≤3(PARAMS 并发闸)
	cliRID := func(i int) uint32 { return 100 + uint32(i) }
	sid := func(i int) string { return fmt.Sprintf("s%d", i) }

	// 开 8 条流:prid 单调唯一(防不同客户端 RID 撞号)。
	seen := make(map[uint32]bool, n)
	for i := 0; i < n; i++ {
		p := openStream(t, cli, prov, sid(i), "node:echo", cliRID(i))
		if seen[p] {
			t.Fatalf("prid 撞号:%d 重复", p)
		}
		seen[p] = true
	}

	// 交错上行:轮流把 8 条流各自的 DATA 全发出去(靠各自 RID 定流)。
	const rounds = 3
	for r := 0; r < rounds; r++ {
		for i := 0; i < n; i++ {
			cli.send(t, dataFrame(cliRID(i), []byte(fmt.Sprintf("S%d:%d", i, r))))
		}
	}
	// 提供方按收到的 prid 原样 RID 回显(哑管道:载荷一字节不动)。
	for k := 0; k < n*rounds; k++ {
		f := prov.next(t)
		if f.Type != frame.TypeData {
			t.Fatalf("提供方应收 DATA,实际 0x%02X", f.Type)
		}
		prov.send(t, dataFrame(f.RID, f.Payload))
	}
	// 客户端按发送序收回显:第 k 帧应属第 k%n 条流、第 k/n 轮。
	for k := 0; k < n*rounds; k++ {
		f := cli.next(t)
		i, r := k%n, k/n
		if f.Type != frame.TypeData {
			t.Fatalf("第 %d 帧应为 DATA,实际 0x%02X", k, f.Type)
		}
		if want := cliRID(i); f.RID != want {
			t.Fatalf("第 %d 帧 RID 应 %d(流 %d),实际 %d —— 串流", k, want, i, f.RID)
		}
		if want := []byte(fmt.Sprintf("S%d:%d", i, r)); !bytes.Equal(f.Payload, want) {
			t.Fatalf("第 %d 帧载荷应 %q,实际 %q —— 标签/字节序失真", k, want, f.Payload)
		}
	}
}

// TestTwoClientsSameRID 两个不同客户端会话用相同 RID 开流到同一提供方:
// 网关按 (客户端会话,RID) 分键并分配各自 prid,断言互不串流。
func TestTwoClientsSameRID(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cliA := login(t, srv, 2, "dA")
	cliB := login(t, srv, 3, "dB")
	svcReg(t, prov, 10, "n1", "node:echo")

	const sameRID = 7 // 两客户端故意撞同一 RID
	pa := openStream(t, cliA, prov, "sA", "node:echo", sameRID)
	pb := openStream(t, cliB, prov, "sB", "node:echo", sameRID)
	if pa == pb {
		t.Fatalf("两客户端同 RID 应分配不同 prid,均得 %d", pa)
	}

	// 两客户端各用相同 RID 发 DATA,载荷可区分。
	cliA.send(t, dataFrame(sameRID, []byte("A-payload")))
	cliB.send(t, dataFrame(sameRID, []byte("B-payload")))

	// 提供方收两帧(各自 prid),原样 RID 回显。
	seen := map[uint32]bool{}
	for k := 0; k < 2; k++ {
		f := prov.next(t)
		if f.Type != frame.TypeData {
			t.Fatalf("提供方应收 DATA,实际 0x%02X", f.Type)
		}
		seen[f.RID] = true
		prov.send(t, dataFrame(f.RID, f.Payload))
	}
	if !seen[pa] || !seen[pb] {
		t.Fatalf("提供方应按各自 prid 收帧,期望 {%d,%d} 实际 %v", pa, pb, seen)
	}

	// 各客户端只收自己的载荷(RID 改回 sameRID,互不串流)。
	assertEcho := func(name string, s *side, want string) {
		t.Helper()
		f := s.next(t)
		if f.Type != frame.TypeData || f.RID != sameRID || !bytes.Equal(f.Payload, []byte(want)) {
			t.Fatalf("%s 应收回显 %q(rid=%d),实际 type=0x%02X rid=%d 载荷 %q",
				name, want, sameRID, f.Type, f.RID, f.Payload)
		}
	}
	assertEcho("cliA", cliA, "A-payload")
	assertEcho("cliB", cliB, "B-payload")
}
