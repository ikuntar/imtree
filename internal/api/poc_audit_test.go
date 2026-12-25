// poc_audit_test.go:2026-10-16 审计发现的复现测试——**已转正式回归**(整改批次1
// 修复后预期全绿,红=回归)。每个用例对应一条审计发现,保留 PoC 前缀作溯源。
package api

import (
	"encoding/json"
	"testing"
	"time"

	"imtree/internal/frame"
)

// userAuth 按 device_id 前缀分用户:"a-*"→alice、"b-*"→bob(桩,仅 PoC 用)。
type userAuth struct{}

func (userAuth) Authenticate(method string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	uid := "bob"
	if len(*p.DeviceID) > 1 && (*p.DeviceID)[0] == 'a' {
		uid = "alice"
	}
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: uid, SessionID: "sess-" + *p.DeviceID,
			ExpiresAt:    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			DevicePubkey: "devpub-" + *p.DeviceID},
		OK: &frame.AuthOKPayload{},
	}, nil
}

func newPocServer() *Server {
	srv := newStreamServer()
	srv.auth = userAuth{}
	return srv
}

// PoC-1(审计 B/E P0):缺 client_msg_id 的 MSG 不应崩进程(应回 ERR_BAD_FRAME)。
func TestPoC_MsgMissingClientMsgID_NoPanic(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	_ = login(t, srv, 1, "d1")
	conv, kind, body := "c1", "text", "x"
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("P0 已证实:缺 client_msg_id 触发 panic:%v", r)
		}
	}()
	// 直接调 handler 以便捕获 panic(真实路径里 panic 会杀整个进程)
	f := frame.MustJSONFrame(frame.TypeMsg, 9, frame.MsgPayload{ConvID: &conv, Kind: &kind, Body: body})
	srv.handleMsg(srv.registry.SessionsOf("u1")[0], f)
}

// PoC-2(审计 B/C P0):bob 能否打开 alice 注册的服务流(无 grant/ACL 检查)。
func TestPoC_StreamOpen_NoAuthorization(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov") // alice 的节点
	svcReg(t, prov, 10, "alice-node", "alice:private")
	bob := login(t, srv, 2, "b-cli") // bob:无任何授权
	sid, svc := "s1", "alice:private"
	bob.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	f := bob.next(t)
	if f.Type == frame.TypeAck {
		t.Fatalf("P0 已证实:bob(无授权)成功打开 alice 的服务流 → 可访问他人局域网资源")
	}
}

// PoC-3(审计 B/E P1):客户端断连后流绑定应被清理(否则泄漏+残留路由)。
func TestPoC_DisconnectCleansStreamBindings(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov")
	svcReg(t, prov, 10, "n1", "node:echo")
	cli := login(t, srv, 2, "a-cli")
	openStream(t, cli, prov, "s1", "node:echo", 7)
	// 客户端异常断开
	srv.registry.SessionsOf("alice")[1].Close() // [0]=a-prov [1]=a-cli(按 Add 序;下方以 byStream 判定)
	time.Sleep(100 * time.Millisecond)
	srv.streams.mu.Lock()
	left := len(srv.streams.byStream)
	srv.streams.mu.Unlock()
	if left != 0 {
		t.Fatalf("P1 已证实:客户端断连后 byStream 残留 %d 条绑定(泄漏)", left)
	}
}

// PoC-4(审计 B/C P1):SVC_LIST 不应把他人服务泄露给无授权者(全量泄露)。
func TestPoC_SvcList_NoLeak(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov") // alice 节点注册服务
	svcReg(t, prov, 10, "alice-node", "alice:private")
	bob := login(t, srv, 2, "b-cli") // bob:无任何授权
	bob.send(t, frame.MustJSONFrame(frame.TypeSvcList, 40, frame.SvcListPayload{}))
	f := bob.next(t)
	if f.Type != frame.TypeSvcList {
		t.Fatalf("应 SVC_LIST 应答,实际 0x%02X", f.Type)
	}
	var p frame.SvcListPayload
	if err := json.Unmarshal(f.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Services) != 0 {
		t.Fatalf("P1 已证实:SVC_LIST 向 bob 泄露 %d 条他人服务", len(p.Services))
	}
}

// PoC-5(审计 B/E P1):越权 CLOSE 他人流不应成功——不透传、不解绑,
// 仅回幂等 ACK(不泄露流是否存在)。
func TestPoC_CloseOtherUsersStream_Rejected(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov")
	svcReg(t, prov, 10, "n1", "node:echo")
	cli := login(t, srv, 2, "a-cli")
	openStream(t, cli, prov, "s1", "node:echo", 7) // alice 的流已建立
	bob := login(t, srv, 3, "b-cli")
	sid := "s1"
	bob.send(t, frame.MustJSONFrame(frame.TypeClose, 50, frame.ClosePayload{StreamID: &sid}))
	if f := bob.next(t); f.Type != frame.TypeAck {
		t.Fatalf("越权 CLOSE 应回幂等 ACK,实际 0x%02X", f.Type)
	}
	// 绑定仍在:未被 bob 拆除
	srv.streams.mu.Lock()
	found := false
	for _, b := range srv.streams.byStream {
		if b.streamID == "s1" && b.client != nil && b.client.DeviceID() == "a-cli" {
			found = true
			break
		}
	}
	srv.streams.mu.Unlock()
	if !found {
		t.Fatalf("P1 已证实:越权 CLOSE 解绑了他人流")
	}
	// 提供方不应收到透传的 CLOSE
	prov.expectNone(t, 200*time.Millisecond)
}
