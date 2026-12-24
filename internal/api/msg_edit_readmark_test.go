// msg_edit_readmark_test.go:消息不可编辑(2026-12-24 移除编辑)+ NOTE(read) 已读水位
// 与 PULL_RESP.last_read_seq 回归。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// noteReadFrame NOTE(read) 帧(§2.3)。
func noteReadFrame(rid uint32, seq uint64) *frame.Frame {
	cv, ty := "c1", "read"
	return frame.MustJSONFrame(frame.TypeNote, rid, frame.NotePayload{ConvID: &cv, Type: &ty, Seq: seq})
}

// TestMsgEditRemovedRejected 消息编辑已移除:任何 kind=edit 帧(旧形状)按未知 kind
// 回 ERR_BAD_FRAME,不落库、不广播。
func TestMsgEditRemovedRejected(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	conv, kind, seq := "c1", "edit", uint64(7)
	s1.send(t, frame.MustJSONFrame(frame.TypeMsg, 10, frame.MsgPayload{
		ConvID: &conv, Kind: &kind, Seq: &seq, Body: "新内容",
	}))
	f := s1.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("kind=edit 应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrBadFrameCode {
		t.Fatalf("kind=edit 应回 %s,实际 %v", ErrBadFrameCode, ep.Code)
	}
	if st.seq["c1"] != 0 {
		t.Fatalf("被拒编辑帧不得产生 seq,实际 %d", st.seq["c1"])
	}
}

// ③ NOTE(read) 推进 last_read_seq,回退无效(单调)。
func TestNoteReadAdvancesReadSeq(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	s1.send(t, noteReadFrame(10, 5))
	if f := s1.next(t); f.Type != frame.TypeAck {
		t.Fatalf("NOTE 应得 ACK,实际 0x%02X", f.Type)
	}
	if got := st.readSeq["c1/u1"]; got != 5 {
		t.Fatalf("水位应=5,实际 %d", got)
	}
	s1.send(t, noteReadFrame(11, 3)) // 回退
	if f := s1.next(t); f.Type != frame.TypeAck {
		t.Fatalf("回退 NOTE 也应 ACK,实际 0x%02X", f.Type)
	}
	if got := st.readSeq["c1/u1"]; got != 5 {
		t.Fatalf("水位不得回退,实际 %d", got)
	}
}

// ④ PULL_RESP 带 last_read_seq(当前用户水位)。
func TestPullRespCarriesLastReadSeq(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	s1.send(t, noteReadFrame(10, 5))
	s1.next(t) // ACK
	cv, since := "c1", uint64(0)
	s1.send(t, frame.MustJSONFrame(frame.TypePull, 11, frame.PullPayload{
		ConvID: &cv, SinceSeq: &since, Limit: 50,
	}))
	f := s1.next(t)
	if f.Type != frame.TypePullResp {
		t.Fatalf("期望 PULL_RESP,实际 0x%02X", f.Type)
	}
	var pr frame.PullRespPayload
	if err := f.DecodeJSON(&pr); err != nil {
		t.Fatal(err)
	}
	if pr.LastReadSeq == nil || *pr.LastReadSeq != 5 {
		t.Fatalf("PULL_RESP 应带 last_read_seq=5,实际 %v", pr.LastReadSeq)
	}
}
