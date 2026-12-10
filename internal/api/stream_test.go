// stream_test.go:流经平面哑管道路由(STREAM_OPEN/DATA/CLOSE + SVC_REG/SVC_LIST)。
// 复用 api_test.go 的 stubStore/stubAuth/start/login 会话桩。
package api

import (
	"encoding/json"
	"testing"

	"imtree/internal/frame"
	"imtree/internal/services"
)

// dataFrame 构造 DATA 帧(载荷=裸字节,§6.2)。
func dataFrame(rid uint32, payload []byte) *frame.Frame {
	return &frame.Frame{
		Header:  frame.Header{Ver: 1, Type: frame.TypeData, RID: rid},
		Payload: payload,
	}
}

// newStreamServer 装配流经平面的服务。
func newStreamServer() *Server {
	srv := NewServer(newStubStore(), &stubAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())
	return srv
}

// svcReg 提供方注册一条服务并断言 ACK。
func svcReg(t *testing.T, prov *side, rid uint32, node, svcID string) {
	t.Helper()
	n := node
	prov.send(t, frame.MustJSONFrame(frame.TypeSvcReg, rid, frame.SvcRegPayload{
		NodeID:   &n,
		Services: []frame.SvcEntry{{ID: svcID, Proto: "tcp"}},
	}))
	f := prov.next(t)
	if f.Type != frame.TypeAck {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X 载荷 %s", f.Type, f.Payload)
	}
}

func TestStreamEcho(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp") // 提供方会话
	cli := login(t, srv, 2, "dc")  // 发起端会话
	svcReg(t, prov, 10, "n1", "node:echo")

	// 开流:发起端 ACK + 提供方收透传 STREAM_OPEN
	sid, svc := "s1", "node:echo"
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("STREAM_OPEN 应 ACK,实际 0x%02X %s", f.Type, f.Payload)
	}
	if f := prov.next(t); f.Type != frame.TypeStreamOpen {
		t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
	}

	// DATA 上行(哑管道:载荷原样;帧头 RID 必须等于该流标签=STREAM_OPEN rid=20)
	cli.send(t, dataFrame(20, []byte("hello")))
	f := prov.next(t)
	if f.Type != frame.TypeData || string(f.Payload) != "hello" {
		t.Fatalf("上行 DATA 失真: 0x%02X %q", f.Type, f.Payload)
	}
	// DATA 下行(帧头 RID=网关分配的提供方流标签;首条提供方流 prid=1)
	prov.send(t, dataFrame(1, []byte("world")))
	f = cli.next(t)
	if f.Type != frame.TypeData || string(f.Payload) != "world" {
		t.Fatalf("下行 DATA 失真: 0x%02X %q", f.Type, f.Payload)
	}

	// CLOSE:发起端 ACK + 提供方收透传 CLOSE
	cli.send(t, frame.MustJSONFrame(frame.TypeClose, 22, frame.ClosePayload{StreamID: &sid}))
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("CLOSE 应 ACK,实际 0x%02X", f.Type)
	}
	if f := prov.next(t); f.Type != frame.TypeClose {
		t.Fatalf("提供方应收透传 CLOSE,实际 0x%02X", f.Type)
	}
}

func TestStreamUnknownService(t *testing.T) {
	srv := newStreamServer()
	cli := login(t, srv, 2, "dc")
	sid, svc := "s1", "node:不存在"
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 30, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	code, rid := cli.nextErr(t)
	if code != ErrSvcNotFoundCode {
		t.Fatalf("应 ERR_SVC_NOT_FOUND,得到 %s", code)
	}
	if rid != 30 {
		t.Fatalf("rid 应 30,得到 %d", rid)
	}
}

func TestSvcListEnvelope(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcReg(t, prov, 10, "n1", "node:echo")

	cli.send(t, frame.MustJSONFrame(frame.TypeSvcList, 40, frame.SvcListPayload{}))
	f := cli.next(t)
	if f.Type != frame.TypeSvcList {
		t.Fatalf("应 SVC_LIST 应答,实际 0x%02X", f.Type)
	}
	var p frame.SvcListPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.SvcSchema == nil || *p.SvcSchema != 1 {
		t.Fatalf("svc_schema 应 =1,得到 %v", p.SvcSchema)
	}
	if len(p.Services) != 1 || p.Services[0].ID != "node:echo" {
		t.Fatalf("信封服务集不符: %+v", p.Services)
	}
}

// TestStreamNodeOfflineClose 节点(提供方会话)掉线时,该流对端(发起端)必收
// CLOSE{stream_id, reason="node offline", error_code=ERR_NODE_OFFLINE}(§6.2/§7):
// 建流后强杀节点侧会话 → 服务端读循环 EOF → cleanupSession→UnbindSession 回收
// 绑定并回帧。断言错误码/原因/stream_id 三字段。
func TestStreamNodeOfflineClose(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp") // 提供方会话(节点侧)
	cli := login(t, srv, 2, "dc")  // 发起端会话(客户端)
	svcReg(t, prov, 10, "n1", "node:echo")

	sid, svc := "s1", "node:echo"
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("STREAM_OPEN 应 ACK,实际 0x%02X %s", f.Type, f.Payload)
	}
	if f := prov.next(t); f.Type != frame.TypeStreamOpen {
		t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
	}

	// 强杀节点侧会话:关其连接 → 服务端读循环 EOF → 会话拆除 → 对端回报 CLOSE。
	_ = prov.c.Close()

	f := cli.next(t)
	if f.Type != frame.TypeClose {
		t.Fatalf("发起端应收 CLOSE,实际 0x%02X 载荷 %s", f.Type, f.Payload)
	}
	var cp frame.ClosePayload
	if err := f.DecodeJSON(&cp); err != nil {
		t.Fatal(err)
	}
	if cp.ErrorCode != ErrNodeOfflineCode {
		t.Fatalf("CLOSE.error_code 应 %s,得到 %q", ErrNodeOfflineCode, cp.ErrorCode)
	}
	if cp.Reason != "node offline" {
		t.Fatalf("CLOSE.reason 应 \"node offline\",得到 %q", cp.Reason)
	}
	if cp.StreamID == nil || *cp.StreamID != sid {
		t.Fatalf("CLOSE.stream_id 应 %q,得到 %v", sid, cp.StreamID)
	}
}
