package api

import (
	"net"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/services"
)

func TestNoCrossStreamDataBleed(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcReg(t, prov, 10, "n1", "node:echo")

	sid, svc := "s-only", "node:echo"
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := cli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("STREAM_OPEN 应 ACK,实际 0x%02X", f.Type)
	}
	if f := prov.next(t); f.Type != frame.TypeStreamOpen {
		t.Fatalf("提供方应收 STREAM_OPEN,实际 0x%02X", f.Type)
	}

	// 错误 RID 的 DATA 绝不得回退串流到 s-only
	cli.send(t, dataFrame(999, []byte("stray-data")))
	select {
	case r := <-prov.outc:
		t.Fatalf("错误 RID 不得串流到提供方,收到 0x%02X", r.f.Type)
	case <-time.After(60 * time.Millisecond):
	}
}

func TestCloseStreamsForSession_NilClientAndSlotRelease(t *testing.T) {
	srv := newStreamServer()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	provSess := newSession(srv, c1)
	provSess.markAuthed("user:prov", "dev-p", "")

	// 1) client == nil (httpproxy 内部拨号流)不得 nil 解引用 panic
	sinkCalled := false
	srv.streams.bind(&streamBinding{
		streamID:  "proxy-internal",
		serviceID: "node:http",
		client:    nil,
		provider:  services.Provider{Ref: provSess, Send: func(*frame.Frame) {}, Alive: func() bool { return true }},
		provRID:   1,
		sink:      func(*frame.Frame) { sinkCalled = true },
	})

	// 2) 带 client 的流应释放其 inflight 并发槽
	cliSess := newSession(srv, c2)
	cliSess.markAuthed("user:cli", "dev-c", "")
	if granted, _ := srv.streams.acquireOrEnqueue("user:cli", cliSess, func() {}, func() {}); !granted {
		t.Fatal("首次授槽应成功")
	}
	srv.streams.bind(&streamBinding{
		streamID:  "cli-stream",
		serviceID: "node:http",
		client:    cliSess,
		provider:  services.Provider{Ref: provSess, Send: func(*frame.Frame) {}, Alive: func() bool { return true }},
		cliRID:    7,
		provRID:   2,
	})

	srv.closeStreamsForSession(provSess)

	if !sinkCalled {
		t.Fatal("内部拨号流应在 closeStreamsForSession 时收到 CLOSE sink 回调")
	}
	if got := srv.streams.inflightOf("user:cli"); got != 0 {
		t.Fatalf("closeStreamsForSession 应释放 client 并发槽,实际 inflight=%d", got)
	}
}

func TestProviderAliveFalseAfterSessionClose(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	svcReg(t, prov, 10, "n1", "node:echo")

	ent, ok := srv.services.Lookup("node:echo")
	if !ok {
		t.Fatal("服务应已注册")
	}
	if !ent.Provider.Alive() {
		t.Fatal("关闭前 Provider.Alive() 应为 true")
	}
	ps, ok := ent.Provider.Ref.(*Session)
	if !ok {
		t.Fatal("Provider.Ref 应为 *Session")
	}
	ps.Close()
	if ent.Provider.Alive() {
		t.Fatal("Session.Close() 后 Provider.Alive() 应立即返回 false")
	}
}

func TestStreamOpen_UDPProtoHintMismatch(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcReg(t, prov, 10, "n1", "node:tcp")

	sid, svc := "s-mismatch", "node:tcp"
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 21, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc, ProtoHint: "udp",
	}))
	if code, rid := cli.nextErr(t); code != ErrBadRequestCode || rid != 21 {
		t.Fatalf("TCP 服务传 proto_hint=udp 应回 %s(rid=21),实际 %s(rid=%d)", ErrBadRequestCode, code, rid)
	}
}

type shareGrantStub struct {
	*stubStore
	grants map[string]bool
}

func (g *shareGrantStub) CheckGrant(principal, resource, perm, _ string, _ int64) (bool, error) {
	return g.grants[principal+"|"+resource+"|"+perm], nil
}

func TestStreamOpen_ShareGrant(t *testing.T) {
	srv := newPocServer()
	base := srv.store.(*stubStore)
	gs := &shareGrantStub{stubStore: base, grants: map[string]bool{}}
	srv.store = gs

	prov := loginWithToken(t, srv, 1, "password", "a-prov", "alice", "")
	svcReg(t, prov, 10, "n1", "node:webdav")
	bob := loginWithToken(t, srv, 2, "password", "b-cli", "bob", "")

	gs.shares["n1/webdav"] = ShareInfo{
		ID: "share:n1:webdav", NodeID: "n1", Name: "webdav", Path: "/srv/dav", Online: true,
	}

	// 未挂载且无 share 授权 → 拒
	sid1, svc := "s-deny", "node:webdav"
	bob.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 30, frame.StreamOpenPayload{
		StreamID: &sid1, ServiceID: &svc,
	}))
	if code, _ := bob.nextErr(t); code != ErrSvcNotFoundCode {
		t.Fatalf("未挂载且无 grant 应回 %s,实际 %s", ErrSvcNotFoundCode, code)
	}

	// 授 dav:mount → 放行
	gs.grants["bob|share:n1:webdav|dav:mount"] = true
	sid2 := "s-dav"
	bob.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 31, frame.StreamOpenPayload{
		StreamID: &sid2, ServiceID: &svc,
	}))
	if f := bob.next(t); f.Type != frame.TypeAck || f.RID != 31 {
		t.Fatalf("share dav:mount 授权后应 ACK,实际 0x%02X(rid=%d)", f.Type, f.RID)
	}
	if f := prov.next(t); f.Type != frame.TypeStreamOpen {
		t.Fatalf("提供方应收 STREAM_OPEN,实际 0x%02X", f.Type)
	}

	// 改授 file:read → 同样放行
	delete(gs.grants, "bob|share:n1:webdav|dav:mount")
	gs.grants["bob|share:n1:webdav|file:read"] = true
	sid3 := "s-fread"
	bob.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 32, frame.StreamOpenPayload{
		StreamID: &sid3, ServiceID: &svc,
	}))
	if f := bob.next(t); f.Type != frame.TypeAck || f.RID != 32 {
		t.Fatalf("share file:read 授权后应 ACK,实际 0x%02X(rid=%d)", f.Type, f.RID)
	}
}
