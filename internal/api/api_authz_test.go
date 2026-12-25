// api_authz_test.go:审计 D2 回归(#6 会话成员闸 / #9 STREAM_OPEN 属主授权)。
// 修复后语义:非成员 PULL/MSG/revoke 一律 ERR_NOT_MEMBER,且不落库、不向其他
// 成员投递;STREAM_OPEN 非属主无显式授权 → 拒(错误码 ERR_SVC_NOT_FOUND,与
// 「服务不存在」同码,不泄露存在性),属主对自己注册的服务 → ACK + 绑定成功。
//
// 复用:api_test.go 的 stubStore/newStubStore/login/side;
// stream_test.go 的 newStreamServer/svcReg;poc_audit_test.go 的 userAuth;
// stream_multi_test.go 的 openStream。
package api

import (
	"strings"
	"testing"
	"time"

	"imtree/internal/frame"
)

// roleAuth 按 device_id 前缀分用户:u1-* → u1(成员)、u2-* → u2(成员,在线观察)、
// 其余 → u9(非成员)。与 stubStore(c1={u1,u2})配套,用于区分成员/非成员会话。
type roleAuth struct{}

func (roleAuth) Authenticate(method string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	uid := "u9"
	switch {
	case strings.HasPrefix(*p.DeviceID, "u1"):
		uid = "u1"
	case strings.HasPrefix(*p.DeviceID, "u2"):
		uid = "u2"
	}
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: uid, SessionID: "sess-" + *p.DeviceID,
			ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		OK: &frame.AuthOKPayload{},
	}, nil
}

// countInserts 某会话成功落库的消息数(stubStore.seq 计数);非成员请求不得抬升。
func (s *stubStore) countInserts(convID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int(s.seq[convID])
}

// TestNonMemberPullAndMsgDenied(审计 D2 #6):非成员对会话的读/写/撤回请求全部被
// 成员闸拒绝(ERR_NOT_MEMBER,rid 对齐),不落库、不投递;成员同请求正常。
func TestNonMemberPullAndMsgDenied(t *testing.T) {
	st := newStubStore() // members: c1 = {u1, u2}
	srv := NewServer(st, roleAuth{})
	member := login(t, srv, 1, "u1-a")   // 成员 A = u1
	observer := login(t, srv, 1, "u2-c") // 成员 u2(在线,验证无投递)
	outsider := login(t, srv, 1, "u9-b") // 非成员 B = u9

	cv := "c1"
	since := uint64(0)

	// ① 非成员 PULL → ERR_NOT_MEMBER(rid 对齐)
	outsider.send(t, frame.MustJSONFrame(frame.TypePull, 11, frame.PullPayload{
		ConvID: &cv, SinceSeq: &since,
	}))
	if code, rid := outsider.nextErr(t); code != ErrNotMember || rid != 11 {
		t.Fatalf("非成员 PULL 期望 %s(rid=11),实际 %s(rid=%d)", ErrNotMember, code, rid)
	}

	// ② 非成员 MSG → ERR_NOT_MEMBER,不落库、其他成员无投递
	cmid, kind := "cmid-outside", "text"
	outsider.send(t, frame.MustJSONFrame(frame.TypeMsg, 12, frame.MsgPayload{
		ConvID: &cv, ClientMsgID: &cmid, Kind: &kind, Body: "nope",
	}))
	if code, rid := outsider.nextErr(t); code != ErrNotMember || rid != 12 {
		t.Fatalf("非成员 MSG 期望 %s(rid=12),实际 %s(rid=%d)", ErrNotMember, code, rid)
	}
	if n := st.countInserts(cv); n != 0 {
		t.Fatalf("非成员 MSG 不得落库,实际插入 %d 条", n)
	}
	observer.expectNone(t, 200*time.Millisecond)
	member.expectNone(t, 100*time.Millisecond)

	// ③ 非成员 kind=revoke → 同拒(不落库、不投递)
	rkind := "revoke"
	outsider.send(t, frame.MustJSONFrame(frame.TypeMsg, 13, frame.MsgPayload{
		ConvID: &cv, ClientMsgID: &cmid, Kind: &rkind,
		Head: map[string]any{"reply": float64(1)},
	}))
	if code, rid := outsider.nextErr(t); code != ErrNotMember || rid != 13 {
		t.Fatalf("非成员 revoke 期望 %s(rid=13),实际 %s(rid=%d)", ErrNotMember, code, rid)
	}
	if n := st.countInserts(cv); n != 0 {
		t.Fatalf("非成员 revoke 不得落库,实际 %d 条", n)
	}
	observer.expectNone(t, 100*time.Millisecond)

	// ④ 成员 A 同请求正常:PULL→PULL_RESP、MSG→MSG_ACK+落库+投递、revoke→MSG_ACK
	member.send(t, frame.MustJSONFrame(frame.TypePull, 21, frame.PullPayload{
		ConvID: &cv, SinceSeq: &since,
	}))
	if f := member.next(t); f.Type != frame.TypePullResp {
		t.Fatalf("成员 PULL 应 PULL_RESP,实际 0x%02X", f.Type)
	}
	mcmid, mkind := "cmid-member", "text"
	member.send(t, frame.MustJSONFrame(frame.TypeMsg, 22, frame.MsgPayload{
		ConvID: &cv, ClientMsgID: &mcmid, Kind: &mkind, Body: "ok",
	}))
	if f := member.next(t); f.Type != frame.TypeMsgAck {
		t.Fatalf("成员 MSG 应 MSG_ACK,实际 0x%02X", f.Type)
	}
	if n := st.countInserts(cv); n != 1 {
		t.Fatalf("成员 MSG 应落库 1 条,实际 %d", n)
	}
	if f := observer.next(t); f.Type != frame.TypeMsg {
		t.Fatalf("在线成员应收到投递 MSG,实际 0x%02X", f.Type)
	}
	member.send(t, frame.MustJSONFrame(frame.TypeMsg, 23, frame.MsgPayload{
		ConvID: &cv, ClientMsgID: &mcmid, Kind: &rkind,
		Head: map[string]any{"reply": float64(1)},
	}))
	if f := member.next(t); f.Type != frame.TypeMsgAck {
		t.Fatalf("成员 revoke 应 MSG_ACK,实际 0x%02X", f.Type)
	}
}

// TestStreamOpenAuthorizationRequired(审计 D2 #9):非属主无显式授权打开他人注册
// 的服务流 → 拒(非 ACK、无流绑定、不向提供方透传);属主对自己注册的服务 →
// ACK + 绑定成功 + 提供方收透传 STREAM_OPEN。双向正负对照。
func TestStreamOpenAuthorizationRequired(t *testing.T) {
	srv := newStreamServer()
	srv.auth = userAuth{}                 // 按 device_id 前缀区分 alice("a-*")/bob("b-*")
	prov := login(t, srv, 1, "a-prov")    // alice:服务属主/提供方
	own := login(t, srv, 2, "a-cli")      // alice:属主客户端
	outsider := login(t, srv, 3, "b-cli") // bob:非属主
	svcReg(t, prov, 10, "alice-node", "alice:private")

	// —— 负向:非属主无授权 → ERR_SVC_NOT_FOUND(与不存在同码,不泄露存在性),
	//         且非 ACK、无流绑定、未向提供方透传。
	sid, svc := "s-neg", "alice:private"
	outsider.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	f := outsider.next(t)
	if f.Type == frame.TypeAck {
		t.Fatalf("非属主无授权打开他人服务流竟 ACK(越权放行)")
	}
	if f.Type != frame.TypeErr {
		t.Fatalf("非属主 STREAM_OPEN 应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrSvcNotFoundCode {
		t.Fatalf("授权拒绝应回 %s(与不存在同码),实际 %v", ErrSvcNotFoundCode, ep.Code)
	}
	if f.RID != 20 {
		t.Fatalf("ERR rid 应回填 20,实际 %d", f.RID)
	}
	srv.streams.mu.Lock()
	_, bound := srv.streams.byStream[sid]
	total := len(srv.streams.byStream)
	srv.streams.mu.Unlock()
	if bound || total != 0 {
		t.Fatalf("越权 STREAM_OPEN 不得建立流绑定(byStream=%d,bound=%v)", total, bound)
	}
	prov.expectNone(t, 200*time.Millisecond) // 未向提供方透传

	// —— 正向:属主对自己注册的服务 → ACK + 绑定成功 + 提供方收透传 STREAM_OPEN。
	ownSid := "s-own"
	_ = openStream(t, own, prov, ownSid, svc, 30)
	srv.streams.mu.Lock()
	var b *streamBinding
	var ok bool
	for _, cand := range srv.streams.byStream {
		if cand.streamID == ownSid && cand.client != nil && cand.client.DeviceID() == "a-cli" {
			b, ok = cand, true
			break
		}
	}
	srv.streams.mu.Unlock()
	if !ok {
		t.Fatalf("属主 STREAM_OPEN 后应建立流绑定,实际无")
	}
	if b.serviceID != svc {
		t.Fatalf("绑定 service_id 应 %q,实际 %q", svc, b.serviceID)
	}
	ps, isSess := b.provider.Ref.(*Session)
	if !isSess || ps.UserID() != "alice" {
		t.Fatalf("绑定提供方应为 alice 会话,实际 %+v", b.provider.Ref)
	}
}
