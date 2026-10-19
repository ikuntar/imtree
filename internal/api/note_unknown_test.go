// note_unknown_test.go:NOTE 未知 type=忽略+ACK 且不断连(审计 M-4 违例 ②)。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// TestNoteUnknownTypeIgnoredWithAck §2.2:未知 enum 值不拒帧、不回 ERR、不断连;
// 仅回 ACK 且不转发。随后同连接 PING 仍应得到 PONG(证明连接存活)。
func TestNoteUnknownTypeIgnoredWithAck(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := login(t, srv, 1, "d1")

	cv, ty := "c1", "future_type_from_v2"
	s.send(t, frame.MustJSONFrame(frame.TypeNote, 5, frame.NotePayload{ConvID: &cv, Type: &ty}))
	f := s.next(t)
	if f.Type != frame.TypeAck {
		t.Fatalf("未知 NOTE 应回 ACK(0x%02X),实际 0x%02X", frame.TypeAck, f.Type)
	}
	var ack frame.AckPayload
	if err := f.DecodeJSON(&ack); err != nil {
		t.Fatalf("ACK 载荷解码失败: %v", err)
	}
	if ack.RIDRef == nil || *ack.RIDRef != 5 || f.RID != 5 {
		t.Fatalf("ACK 应回填 rid=5,实际 rid=%d rid_ref=%v", f.RID, ack.RIDRef)
	}

	// 连接未断:后续心跳照常应答
	s.send(t, frame.MustJSONFrame(frame.TypePing, 6, frame.PingPayload{Nonce: "alive"}))
	if p := s.next(t); p.Type != frame.TypePong || p.RID != 6 {
		t.Fatalf("未知 NOTE 后连接应存活,期望 PONG(rid=6),实际 0x%02X(rid=%d)", p.Type, p.RID)
	}
}

// TestNoteMissingConvIDStillBadFrame 已知非法(缺 conv_id)仍拒帧并断连。
func TestNoteMissingConvIDStillBadFrame(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := login(t, srv, 1, "d1")

	ty := "read"
	s.send(t, frame.MustJSONFrame(frame.TypeNote, 9, frame.NotePayload{Type: &ty}))
	code, rid := s.nextErr(t)
	if code != ErrBadFrameCode || rid != 9 {
		t.Fatalf("期望 %s(rid=9),实际 %s(rid=%d)", ErrBadFrameCode, code, rid)
	}
}
