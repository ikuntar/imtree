package api

import (
	"encoding/binary"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/services"
)

// scopedAuth 按 method/token 区分普通用户与带作用域的 agent(测试桩)。
type scopedAuth struct{}

func (scopedAuth) Authenticate(method string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	switch p.Token {
	case "agent-msg":
		return &AuthenticateResult{
			AuthResult: AuthResult{
				UserID: "agent:a-msg", SessionID: "sess-" + *p.DeviceID, ExpiresAt: exp,
				IsAgent: true, Scopes: []string{"msg:send"},
			},
			OK: &frame.AuthOKPayload{},
		}, nil
	case "agent-svc":
		return &AuthenticateResult{
			AuthResult: AuthResult{
				UserID: "agent:a-svc", SessionID: "sess-" + *p.DeviceID, ExpiresAt: exp,
				IsAgent: true, Scopes: []string{"svc:connect"},
			},
			OK: &frame.AuthOKPayload{},
		}, nil
	default:
		uid := "user:" + p.Username
		if p.Username == "" {
			uid = "user:u1"
		}
		return &AuthenticateResult{
			AuthResult: AuthResult{
				UserID: uid, SessionID: "sess-" + *p.DeviceID, ExpiresAt: exp,
				DevicePubkey: "devpub-" + *p.DeviceID,
			},
			OK: &frame.AuthOKPayload{},
		}, nil
	}
}

func loginWithToken(t *testing.T, srv *Server, rid uint32, method, device, user, token string) *side {
	t.Helper()
	s := start(t, srv)
	v := 1
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &v, Method: &method, DeviceID: &device, Username: user, Token: token,
	}))
	f := s.next(t)
	if f.Type != frame.TypeAuthOK {
		t.Fatalf("期望 AUTH_OK,实际 0x%02X %s", f.Type, f.Payload)
	}
	return s
}

func TestAgentScope_MsgSend(t *testing.T) {
	st := newStubStore()
	st.members["c1"] = []string{"u1", "u2", "agent:a-msg"}
	srv := NewServer(st, scopedAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())

	s := loginWithToken(t, srv, 1, "agent_token", "d-agent-1", "", "agent-msg")

	// 允许 MSG / PULL / NOTE
	s.send(t, msgFrame(10, "cmid-a1", "hello"))
	if f := s.next(t); f.Type != frame.TypeMsgAck || f.RID != 10 {
		t.Fatalf("agent msg:send 发 MSG 应回 MSG_ACK,实际 0x%02X", f.Type)
	}

	cv, since := "c1", uint64(0)
	s.send(t, frame.MustJSONFrame(frame.TypePull, 11, frame.PullPayload{ConvID: &cv, SinceSeq: &since}))
	if f := s.next(t); f.Type != frame.TypePullResp || f.RID != 11 {
		t.Fatalf("agent msg:send 发 PULL 应回 PULL_RESP,实际 0x%02X", f.Type)
	}

	nt := "read"
	s.send(t, frame.MustJSONFrame(frame.TypeNote, 12, frame.NotePayload{ConvID: &cv, Type: &nt, Seq: 1}))
	if f := s.next(t); f.Type != frame.TypeAck || f.RID != 12 {
		t.Fatalf("agent msg:send 发 NOTE 应回 ACK,实际 0x%02X", f.Type)
	}

	// 拒绝 STREAM_OPEN / SVC_LIST / GRP_ADD / SVC_REG
	sid, svc := "st-1", "node:echo"
	s.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 20 {
		t.Fatalf("STREAM_OPEN 应回 ERR_SCOPE_DENIED(rid=20),实际 %s(rid=%d)", code, rid)
	}

	s.send(t, frame.MustJSONFrame(frame.TypeSvcList, 21, frame.SvcListPayload{}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 21 {
		t.Fatalf("SVC_LIST 应回 ERR_SCOPE_DENIED(rid=21),实际 %s(rid=%d)", code, rid)
	}

	s.send(t, frame.MustJSONFrame(frame.TypeGrpAdd, 22, frame.GrpAddPayload{ConvID: &cv, Members: []string{"u2"}}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 22 {
		t.Fatalf("GRP_ADD 应回 ERR_SCOPE_DENIED(rid=22),实际 %s(rid=%d)", code, rid)
	}

	nid := "n-agent"
	s.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 23, frame.SvcRegPayload{
		NodeID: &nid, Services: []frame.SvcEntry{{ID: "node:x", Proto: "tcp"}},
	}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 23 {
		t.Fatalf("SVC_REG 应回 ERR_SCOPE_DENIED(rid=23),实际 %s(rid=%d)", code, rid)
	}
}

func TestAgentScope_SvcConnect(t *testing.T) {
	st := newStubStore()
	st.members["c1"] = []string{"u1", "u2", "agent:a-svc"}
	st.grants["agent:a-svc|svc:node:dav|svc:connect"] = true
	srv := NewServer(st, scopedAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())

	prov := loginWithToken(t, srv, 1, "password", "d-prov", "u1", "")
	nid := "n1"
	prov.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 2, frame.SvcRegPayload{
		NodeID: &nid,
		Services: []frame.SvcEntry{
			{ID: "node:dav", Proto: "tcp", RequiredScope: "dav:mount"},
		},
	}))
	if f := prov.next(t); f.Type != frame.TypeAck {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X", f.Type)
	}

	s := loginWithToken(t, srv, 3, "agent_token", "d-agent-2", "", "agent-svc")

	// 允许 SVC_LIST
	s.send(t, frame.MustJSONFrame(frame.TypeSvcList, 30, frame.SvcListPayload{}))
	if f := s.next(t); f.Type != frame.TypeSvcList || f.RID != 30 {
		t.Fatalf("agent svc:connect 发 SVC_LIST 应成功,实际 0x%02X", f.Type)
	}

	// 拒绝 MSG / SVC_REG
	s.send(t, msgFrame(31, "cmid-a2", "hi"))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 31 {
		t.Fatalf("MSG 应回 ERR_SCOPE_DENIED(rid=31),实际 %s(rid=%d)", code, rid)
	}

	s.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 32, frame.SvcRegPayload{
		NodeID: &nid, Services: []frame.SvcEntry{{ID: "node:y", Proto: "tcp"}},
	}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 32 {
		t.Fatalf("SVC_REG 应回 ERR_SCOPE_DENIED(rid=32),实际 %s(rid=%d)", code, rid)
	}

	// 服务要求 dav:mount 时即便是已授权 svc:connect 的 agent 也应 ERR_SCOPE_DENIED
	sid, svc := "st-dav", "node:dav"
	s.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 33, frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 33 {
		t.Fatalf("要求 dav:mount 的服务应回 ERR_SCOPE_DENIED(rid=33),实际 %s(rid=%d)", code, rid)
	}
}

func TestPreAuth_FrameTooLargeCloses(t *testing.T) {
	srv := NewServer(newStubStore(), scopedAuth{})
	s := start(t, srv)

	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(17*1024+frame.HeaderSize))
	if _, err := s.c.Write(prefix[:]); err != nil {
		t.Fatalf("写超限长度前缀: %v", err)
	}

	code, _ := s.nextErr(t)
	if code != ErrFrameTooLargeCode {
		t.Fatalf("AUTH 前超 16KiB 帧应回 %s,实际 %s", ErrFrameTooLargeCode, code)
	}
	select {
	case r := <-s.outc:
		if r.err == nil {
			t.Fatalf("回 ERR_FRAME_TOO_LARGE 后应断连,却收到帧 0x%02X", r.f.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("等待连接关闭超时")
	}
}

func TestKickDevice_IsolatedByUserID(t *testing.T) {
	srv := NewServer(newStubStore(), scopedAuth{})
	s1 := loginWithToken(t, srv, 1, "password", "shared-dev", "u1", "")
	s2 := loginWithToken(t, srv, 2, "password", "shared-dev", "u2", "")

	srv.Registry().KickDevice("u1", "shared-dev")

	code, _ := s1.nextErr(t)
	if code != ErrSessionSuperseded {
		t.Fatalf("u1 会话应被踢并收 ERR_SESSION_SUPERSEDED,实际 %s", code)
	}
	s2.expectNone(t, 150*time.Millisecond)

	s2.send(t, frame.MustJSONFrame(frame.TypePing, 77, frame.PingPayload{Nonce: "ok"}))
	if f := s2.next(t); f.Type != frame.TypePong || f.RID != 77 {
		t.Fatalf("u2 会话应保持存活并正常响应 PONG,实际 0x%02X", f.Type)
	}
}
