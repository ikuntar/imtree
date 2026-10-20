// audit_fixes_h3_test.go:审计 H-3/M-3/M-5/L-5/L-6/L-7 回归。
//   - H-3:MSG_ACK.msg_ts 冻结 epoch 毫秒(发送/编辑两路径,字节级 13 位断言);
//   - M-3:AUTH 缺必填 → ERR_BAD_FRAME;proto_version 越窗 → ERR_VERSION_MISMATCH;
//     GRP_LEAVE 不存在会话 → ERR_CONV_NOT_FOUND;对外 message 不含 store:/UNIQUE;
//   - M-5:head.attachments > 上限(默认 8 / 配置注入)→ ERR_BAD_REQUEST;
//   - L-5:head 键数/单值体积/reply/mentions 类型轻校验 → 400;
//   - L-6:GRP_ADD >50 → ERR_BAD_REQUEST 且不断连;
//   - L-7:会话不存在 → ERR_CONV_NOT_FOUND,存在非成员 → ERR_NOT_MEMBER。
package api

import (
	"regexp"
	"strings"
	"testing"

	"imtree/internal/frame"
)

// assertNoInternalLeak M-3 通则:ERR.message 不得含内部/SQL 串。
func assertNoInternalLeak(t *testing.T, msg string) {
	t.Helper()
	low := strings.ToLower(msg)
	for _, bad := range []string{"store:", "unique constraint", "sqlite", "select ", "insert "} {
		if strings.Contains(low, bad) {
			t.Fatalf("对外 message 泄露内部串 %q: %s", bad, msg)
		}
	}
}

// expectErrMsg 解 ERR 帧并返回 code/message。
func (s *side) expectErrMsg(t *testing.T) (code, msg string) {
	t.Helper()
	f := s.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("期望 ERR 帧,实际 type=0x%02X", f.Type)
	}
	var p frame.ErrPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatal(err)
	}
	if p.Code == nil {
		t.Fatal("ERR.code 缺失")
	}
	assertNoInternalLeak(t, p.Message)
	return *p.Code, p.Message
}

var msgTs13 = regexp.MustCompile(`"msg_ts":\d{13}`)

// assertMsgTsMillis 字节级断言:载荷原文 msg_ts 为 13 位(epoch 毫秒,>1e12),
// 并解出数值复核(秒级 10 位会同时失败两条)。
func assertMsgTsMillis(t *testing.T, f *frame.Frame) {
	t.Helper()
	if f.Type != frame.TypeMsgAck {
		t.Fatalf("期望 MSG_ACK,实际 0x%02X", f.Type)
	}
	if !msgTs13.Match(f.Payload) {
		t.Fatalf("MSG_ACK.msg_ts 应为 13 位毫秒,载荷=%s", string(f.Payload))
	}
	var p frame.MsgAckPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatal(err)
	}
	if p.MsgTs == nil || *p.MsgTs <= 1_000_000_000_000 {
		t.Fatalf("msg_ts 量级应 >1e12(毫秒),实际 %v", p.MsgTs)
	}
}

// H-3 发送路径:MSG_ACK.msg_ts 毫秒。
func TestMsgAckMsgTsMillisOnSend(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := login(t, srv, 1, "d1")
	s.send(t, msgFrame(10, "cm-h3", "hi"))
	assertMsgTsMillis(t, s.next(t))
}

// H-3 编辑路径:MSG_ACK.msg_ts 同为毫秒(此前 edit 已毫秒,防回归)。
func TestMsgAckMsgTsMillisOnEdit(t *testing.T) {
	st := newStubStore()
	st.edits[1] = &editRec{sender: "u1"}
	srv := NewServer(st, &stubAuth{})
	s := login(t, srv, 1, "d1")

	conv, kind, seq := "c1", "edit", uint64(1)
	s.send(t, frame.MustJSONFrame(frame.TypeMsg, 11, frame.MsgPayload{
		ConvID: &conv, Kind: &kind, Seq: &seq, Body: "新正文",
	}))
	assertMsgTsMillis(t, s.next(t))
}

// M-3①:AUTH 缺必填(method)→ ERR_BAD_FRAME(此前 ERR_INTERNAL)。
func TestAuthMissingFieldIsBadFrame(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := start(t, srv)
	v := 1
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, 5, map[string]any{
		"proto_version": v, "device_id": "d1",
	}))
	if code, _ := s.expectErrMsg(t); code != ErrBadFrameCode {
		t.Fatalf("AUTH 缺 method 应 %s,实际 %s", ErrBadFrameCode, code)
	}
}

// M-3②:proto_version=2 → ERR_VERSION_MISMATCH(此前 ERR_INTERNAL)。
func TestAuthProtoVersionMismatch(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := start(t, srv)
	v, method := 2, "password"
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, 6, map[string]any{
		"proto_version": v, "method": method, "device_id": "d1",
	}))
	if code, _ := s.expectErrMsg(t); code != ErrVersionMismatchCode {
		t.Fatalf("proto_version=2 应 %s,实际 %s", ErrVersionMismatchCode, code)
	}
}

// convGoneStore 让 grpPrecheck 全过、但 LeaveConv 回「不存在」:覆盖 store 层
// 竞态/目标缺失时的错误映射(M-3③)。
type convGoneStore struct{ *stubStore }

func (convGoneStore) LeaveConv(_, _ string) error { return errConvMissing }

// M-3③:GRP_LEAVE 落库时目标不存在 → ERR_CONV_NOT_FOUND + 通用文案。
func TestGrpLeaveMissingConvNotFound(t *testing.T) {
	base := grpStore()
	base.roles["c1/u2"] = "member"
	srv := NewServer(convGoneStore{base}, roleAuth{})
	s := login(t, srv, 1, "u2-mem")

	s.send(t, grpLeaveFrame(9, "c1"))
	if code, _ := s.expectErrMsg(t); code != ErrConvNotFound {
		t.Fatalf("GRP_LEAVE 目标不存在应 %s,实际 %s", ErrConvNotFound, code)
	}
}

// M-5:默认上限 8 —— 9 个附件 → ERR_BAD_REQUEST,且不落库。
func TestMsgAttachmentsOverDefaultRejected(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, &stubAuth{})
	u := login(t, srv, 1, "u1-own")

	ids := make([]string, 9)
	for i := range ids {
		ids[i] = "f" + string(rune('a'+i))
	}
	u.send(t, msgAttachFrame(10, "c1", "cm-9att", ids...))
	if code, _ := u.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("9 附件应 %s,实际 %s", ErrBadRequestCode, code)
	}
	if st.seq["c1"] != 0 {
		t.Fatalf("超限附件不得落库,实际 seq=%d", st.seq["c1"])
	}
}

// M-5:config.Messages.AttachmentsMax 接线 —— SetAttachmentsMax(2) 后 3 拒 2 收。
func TestMsgAttachmentsLimitFromConfig(t *testing.T) {
	st := grpStore()
	for _, id := range []string{"f1", "f2", "f3"} {
		st.files[id] = &stubFile{owner: "u1", status: "ready"}
	}
	srv := NewServer(st, &stubAuth{})
	srv.SetAttachmentsMax(2) // 等价 config.Messages.AttachmentsMax=2
	u := login(t, srv, 1, "u1-own")

	u.send(t, msgAttachFrame(10, "c1", "cm-3att", "f1", "f2", "f3"))
	if code, _ := u.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("配置上限 2 时 3 附件应 %s,实际 %s", ErrBadRequestCode, code)
	}
	u.send(t, msgAttachFrame(11, "c1", "cm-2att", "f1", "f2"))
	if f := u.next(t); f.Type != frame.TypeMsgAck {
		t.Fatalf("上限内(2 条)应 MSG_ACK,实际 0x%02X", f.Type)
	}
}

// L-5:head 键数 >16 → 400(不断连,后续 PING 仍回 PONG)。
func TestHeadTooManyKeysRejected(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	u := login(t, srv, 1, "d1")

	head := map[string]any{}
	for i := 0; i < 17; i++ {
		head["k"+string(rune('a'+i))] = i
	}
	conv, cmid, kind := "c1", "cm-head-keys", "text"
	u.send(t, frame.MustJSONFrame(frame.TypeMsg, 10, frame.MsgPayload{
		ConvID: &conv, ClientMsgID: &cmid, Kind: &kind, Head: head,
	}))
	if code, _ := u.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("head 17 键应 %s,实际 %s", ErrBadRequestCode, code)
	}
	u.send(t, frame.MustJSONFrame(frame.TypePing, 11, frame.PingPayload{Nonce: "n"}))
	if f := u.next(t); f.Type != frame.TypePong {
		t.Fatalf("业务拒绝后连接应存活(PONG),实际 0x%02X", f.Type)
	}
}

// L-5:单值 >1KB → 400。
func TestHeadValueTooLargeRejected(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	u := login(t, srv, 1, "d1")

	conv, cmid, kind := "c1", "cm-head-big", "text"
	u.send(t, frame.MustJSONFrame(frame.TypeMsg, 10, frame.MsgPayload{
		ConvID: &conv, ClientMsgID: &cmid, Kind: &kind,
		Head: map[string]any{"blob": strings.Repeat("x", 2048)},
	}))
	if code, _ := u.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("head 单值 >1KB 应 %s,实际 %s", ErrBadRequestCode, code)
	}
}

// L-5:reply/mentions 类型错误 → 400;类型正确 → ACK。
func TestHeadTypedKeysValidated(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	u := login(t, srv, 1, "d1")

	sendHead := func(rid uint32, cmid string, head map[string]any) {
		conv, kind := "c1", "text"
		u.send(t, frame.MustJSONFrame(frame.TypeMsg, rid, frame.MsgPayload{
			ConvID: &conv, ClientMsgID: &cmid, Kind: &kind, Head: head,
		}))
	}
	sendHead(10, "cm-reply-str", map[string]any{"reply": "1"}) // 应为数字
	if code, _ := u.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("reply 字符串应 %s,实际 %s", ErrBadRequestCode, code)
	}
	sendHead(11, "cm-mentions-obj", map[string]any{"mentions": map[string]any{"u": "u2"}})
	if code, _ := u.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("mentions 非数组应 %s,实际 %s", ErrBadRequestCode, code)
	}
	sendHead(12, "cm-head-ok", map[string]any{
		"reply": float64(1), "mentions": []any{"u2"}, "attachments": []any{},
	})
	if f := u.next(t); f.Type != frame.TypeMsgAck {
		t.Fatalf("合法 head 应 MSG_ACK,实际 0x%02X", f.Type)
	}
}

// L-6:GRP_ADD 51 人 → ERR_BAD_REQUEST 且**不断连**(PING→PONG)。
func TestGrpAddOver50BusinessRejectKeepsConn(t *testing.T) {
	srv := NewServer(grpStore(), roleAuth{})
	owner := login(t, srv, 1, "u1-own")

	members := make([]string, 51)
	for i := range members {
		members[i] = "m" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	owner.send(t, grpAddFrame(10, "c1", members...))
	if code, _ := owner.expectErrMsg(t); code != ErrBadRequestCode {
		t.Fatalf("51 人加群应 %s(非 ERR_BAD_FRAME),实际 %s", ErrBadRequestCode, code)
	}
	owner.send(t, frame.MustJSONFrame(frame.TypePing, 11, frame.PingPayload{Nonce: "n"}))
	if f := owner.next(t); f.Type != frame.TypePong {
		t.Fatalf("业务拒绝后连接应存活(PONG),实际 0x%02X", f.Type)
	}
}

// L-7:会话不存在 → ERR_CONV_NOT_FOUND;存在但非成员 → ERR_NOT_MEMBER。
func TestConvNotFoundVsNotMember(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{}) // roleAuth 按 device 前缀分用户:u9-* → u9(非 c1 成员);stubAuth 一律 u1 会误入群
	u := login(t, srv, 1, "u9-out")  // u9 不在 c1

	ghost := "c-ghost"
	cmid, kind := "cm-ghost", "text"
	u.send(t, frame.MustJSONFrame(frame.TypeMsg, 10, frame.MsgPayload{
		ConvID: &ghost, ClientMsgID: &cmid, Kind: &kind, Body: "x",
	}))
	if code, _ := u.expectErrMsg(t); code != ErrConvNotFound {
		t.Fatalf("不存在的会话应 %s,实际 %s", ErrConvNotFound, code)
	}

	conv := "c1"
	u.send(t, frame.MustJSONFrame(frame.TypeMsg, 11, frame.MsgPayload{
		ConvID: &conv, ClientMsgID: &cmid, Kind: &kind, Body: "x",
	}))
	if code, _ := u.expectErrMsg(t); code != ErrNotMember {
		t.Fatalf("存在但非成员应 %s,实际 %s", ErrNotMember, code)
	}
}
