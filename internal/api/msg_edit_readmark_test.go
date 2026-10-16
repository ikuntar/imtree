// msg_edit_readmark_test.go:审计缺陷 #9(编辑被当新消息)/#11(已读水位无写路径)
// 回归(整改批次2,2026-10-16):编辑=原地 update(§4.3),NOTE(read) 推进
// last_read_seq 且单调不回退(§2.3),PULL_RESP 带 last_read_seq(§4.4)。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// editFrame 编辑帧:conv_id+seq+新 body(§4.3;client_msg_id 可省略)。
func editFrame(rid uint32, seq uint64, body string) *frame.Frame {
	cv, k := "c1", "edit"
	return frame.MustJSONFrame(frame.TypeMsg, rid, frame.MsgPayload{
		ConvID: &cv, Kind: &k, Seq: &seq, Body: body,
	})
}

// noteReadFrame NOTE(read) 帧(§2.3)。
func noteReadFrame(rid uint32, seq uint64) *frame.Frame {
	cv, ty := "c1", "read"
	return frame.MustJSONFrame(frame.TypeNote, rid, frame.NotePayload{ConvID: &cv, Type: &ty, Seq: seq})
}

// ① kind=edit 原地更新:同 seq、body 变、edit_count=1、不产生新行;
// 第二设备收 kind=edit 重投(带目标 seq)。
func TestEditInPlace(t *testing.T) {
	st := newStubStore()
	st.edits[7] = &editRec{sender: "u1", body: "旧内容"}
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")
	s2 := login(t, srv, 2, "d2") // 同用户 u1 第二设备(应收编辑重投)

	s1.send(t, editFrame(10, 7, "新内容"))
	f := s1.next(t)
	if f.Type != frame.TypeMsgAck {
		t.Fatalf("期望 MSG_ACK,实际 0x%02X", f.Type)
	}
	var ack frame.MsgAckPayload
	if err := f.DecodeJSON(&ack); err != nil {
		t.Fatal(err)
	}
	if *ack.Seq != 7 || *ack.Status != "ok" {
		t.Fatalf("ACK 应为 seq=7 status=ok,实际 seq=%d status=%s", *ack.Seq, *ack.Status)
	}
	if st.edits[7].body != "新内容" || st.edits[7].editCount != 1 {
		t.Fatalf("原地更新失败:body=%q editCount=%d", st.edits[7].body, st.edits[7].editCount)
	}
	if st.seq["c1"] != 0 {
		t.Fatalf("编辑不得产生新 seq,实际 seq 计=%d", st.seq["c1"])
	}
	// 第二设备收 kind=edit 重投(目标 seq=7)
	f2 := s2.next(t)
	if f2.Type != frame.TypeMsg {
		t.Fatalf("第二设备期望 MSG 重投,实际 0x%02X", f2.Type)
	}
	var mp frame.MsgPayload
	if err := f2.DecodeJSON(&mp); err != nil {
		t.Fatal(err)
	}
	if mp.Kind == nil || *mp.Kind != "edit" || mp.Seq == nil || *mp.Seq != 7 {
		t.Fatalf("重投应为 kind=edit seq=7,实际 kind=%v seq=%v", mp.Kind, mp.Seq)
	}
}

// ② 非作者编辑被拒(ERR_SCOPE_DENIED),内容不动。
func TestEditNonAuthorRejected(t *testing.T) {
	st := newStubStore()
	st.edits[7] = &editRec{sender: "u2", body: "别人的"}
	srv := NewServer(st, &stubAuth{})
	s1 := login(t, srv, 1, "d1")

	s1.send(t, editFrame(10, 7, "篡改"))
	code, _ := s1.nextErr(t)
	if code != ErrScopeDenied {
		t.Fatalf("非作者编辑应拒 ERR_SCOPE_DENIED,实际 %s", code)
	}
	if st.edits[7].body != "别人的" || st.edits[7].editCount != 0 {
		t.Fatalf("非作者编辑不得改内容:body=%q editCount=%d", st.edits[7].body, st.edits[7].editCount)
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
