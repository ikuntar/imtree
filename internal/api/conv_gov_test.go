// conv_gov_test.go:会话治理(冻结/解散)在帧面的准入契约。
//
// 冻结=只读:新消息与群成员变更拒(ERR_CONV_FROZEN),撤回与退群放行(消息不可编辑);
// 解散=成员关系已清空,任何成员路径回 ERR_CONV_NOT_FOUND。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// msgFrameGov 普通文本帧(与 msgFrame 同形,独立命名避免与既有 helper 冲突)。
func msgFrameGov(rid uint32, convID, cmid, body string) *frame.Frame {
	k := "text"
	return frame.MustJSONFrame(frame.TypeMsg, rid, frame.MsgPayload{
		ConvID: &convID, ClientMsgID: &cmid, Kind: &k, Body: body,
	})
}

// TestFrozenBlocksNewMessage 冻结期间新消息被拒,且不落库。
func TestFrozenBlocksNewMessage(t *testing.T) {
	st := newStubStore()
	st.convState["c1"] = [2]bool{true, false} // frozen
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	s1.send(t, msgFrameGov(10, "c1", "cm-frozen", "hi"))
	f := s1.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("冻结期间发送应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrConvFrozen {
		t.Fatalf("应回 %s,实际 %v", ErrConvFrozen, ep.Code)
	}
	if st.seq["c1"] != 0 {
		t.Fatalf("被拒消息不得占用 seq,实际 %d", st.seq["c1"])
	}
}

// TestFrozenAllowsRevoke 治理目的是停止生产内容,不是阻止撤回纠错(消息不可编辑)。
func TestFrozenAllowsRevoke(t *testing.T) {
	st := newStubStore()
	st.convState["c1"] = [2]bool{true, false}
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	cv, cm, k, reply := "c1", "cm-revoke-frozen", "revoke", float64(7)
	s1.send(t, frame.MustJSONFrame(frame.TypeMsg, 11, frame.MsgPayload{
		ConvID: &cv, ClientMsgID: &cm, Kind: &k, Head: map[string]any{"reply": reply},
	}))
	if f := s1.next(t); f.Type != frame.TypeMsgAck && f.Type != frame.TypeAck {
		t.Fatalf("冻结期间撤回应仍被允许,实际 0x%02X", f.Type)
	}
}

// TestFrozenBlocksGrpOpsButAllowsLeave 冻结禁止加人/踢人,但允许退群。
func TestFrozenBlocksGrpOpsButAllowsLeave(t *testing.T) {
	st := grpStore()
	st.convState["c1"] = [2]bool{true, false}
	srv := NewServer(st, roleAuth{})
	owner := login(t, srv, 1, "u1-own")
	member := login(t, srv, 1, "u2-mem") // 同 id 复用便于直接发帧

	owner.send(t, grpAddFrame(12, "c1", "u3"))
	f := owner.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("冻结期间 GRP_ADD 应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrConvFrozen {
		t.Fatalf("应回 %s,实际 %v", ErrConvFrozen, ep.Code)
	}
	if stubContains(st.members["c1"], "u3") {
		t.Fatal("冻结期间加人不得生效")
	}

	// 退群放行:冻结不该把人关在群里。
	member.send(t, grpLeaveFrame(13, "c1"))
	if f := member.next(t); f.Type == frame.TypeErr {
		t.Fatalf("冻结期间退群应放行,实际 ERR 0x%02X", f.Type)
	}
}

// TestDissolvedConvRejected 解散后(成员关系已清)任何成员路径回 CONV_NOT_FOUND。
func TestDissolvedConvRejected(t *testing.T) {
	st := newStubStore()
	st.convState["c1"] = [2]bool{false, true}
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	s1.send(t, msgFrameGov(14, "c1", "cm-dissolved", "hi"))
	f := s1.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("解散后发送应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrConvNotFound {
		t.Fatalf("应回 %s,实际 %v", ErrConvNotFound, ep.Code)
	}
}
