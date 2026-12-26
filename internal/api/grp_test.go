// grp_test.go:群组成员管理(0x21/0x22/0x23)与附件挂接(MSG head.attachments)回归。
// 覆盖:加人成功/非 owner 拒/超 50 拒/踢人生效/退出生效/p2p 拒;附件 ready 挂接
// 成功变 linked/非 ready 回 ERR_FILE_NOT_READY/非属主 file_id 拒。
//
// 复用 api_test.go 的 side/start/login/msgFrame 与 api_authz_test.go 的 roleAuth
// (device_id 前缀 u1→u1、u2→u2、其余→u9),并补齐 stubStore 的接口扩展方法。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// ------------------------------------------------------- stubStore 接口扩展

func (s *stubStore) ConvType(convID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.types[convID]; ok {
		return t, nil
	}
	return "", errConvMissing
}

func (s *stubStore) MemberRole(convID, userID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.roles[convID+"/"+userID], nil
}

func (s *stubStore) MemberCount(convID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.members[convID]), nil
}

func (s *stubStore) AddMembers(convID string, userIDs []string, now int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := len(s.members[convID])
	var add []string
	for _, u := range userIDs {
		if stubContains(s.members[convID], u) || stubContains(add, u) {
			continue // 已在群中/请求内重复:幂等跳过
		}
		if cur+len(add)+1 > frame.MaxGroupMembers {
			return 0, ErrGroupFull // 整体回滚:不落任何新增(对齐 store.InTx)
		}
		add = append(add, u)
	}
	s.members[convID] = append(s.members[convID], add...)
	return len(add), nil
}

func (s *stubStore) RemoveMember(convID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ms := s.members[convID]
	for i, u := range ms {
		if u == userID {
			s.members[convID] = append(ms[:i:i], ms[i+1:]...)
			return nil
		}
	}
	return errConvMissing
}

func (s *stubStore) LeaveConv(convID, userID string) error {
	return s.RemoveMember(convID, userID)
}

func (s *stubStore) Members(convID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.members[convID]...), nil
}

// AttachMessage 附件挂接桩:幂等命中→Duplicate;逐文件校验属主+ready(任一失败
// →NotFound/NotReady,零副作用);全部通过→置 linked 并落消息。
func (s *stubStore) AttachMessage(convID, senderID, clientMsgID, kind, body,
	attachments, head string, fileIDs []string, createdAt int64) (uint64, AttachResult, error) {

	s.mu.Lock()
	defer s.mu.Unlock()
	if clientMsgID != "" {
		if seq, ok := s.byCmid[clientMsgID]; ok {
			return seq, AttachDuplicate, nil
		}
	}
	for _, fid := range fileIDs {
		f, ok := s.files[fid]
		if !ok || f.owner != senderID {
			return 0, AttachNotFound, nil
		}
		if f.status != "ready" {
			return 0, AttachNotReady, nil
		}
	}
	for _, fid := range fileIDs {
		s.files[fid].status = "linked"
	}
	s.seq[convID]++
	seq := s.seq[convID]
	s.byCmid[clientMsgID] = seq
	return seq, AttachOK, nil
}

func stubContains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// ------------------------------------------------------- 帧构造

// grpAddFrame 加人帧(conv_id+members)。
func grpAddFrame(rid uint32, conv string, members ...string) *frame.Frame {
	return frame.MustJSONFrame(frame.TypeGrpAdd, rid, frame.GrpAddPayload{
		ConvID: &conv, Members: members,
	})
}

// grpKickFrame 踢人帧(conv_id+user_id)。
func grpKickFrame(rid uint32, conv, user string) *frame.Frame {
	return frame.MustJSONFrame(frame.TypeGrpKick, rid, frame.GrpKickPayload{
		ConvID: &conv, UserID: &user,
	})
}

// grpLeaveFrame 退出帧(conv_id)。
func grpLeaveFrame(rid uint32, conv string) *frame.Frame {
	return frame.MustJSONFrame(frame.TypeGrpLeave, rid, frame.GrpLeavePayload{ConvID: &conv})
}

// msgAttachFrame 带 head.attachments 的消息帧(file_id 列表)。
func msgAttachFrame(rid uint32, conv, cmid string, fileIDs ...string) *frame.Frame {
	kind := "file"
	atts := make([]any, 0, len(fileIDs))
	for _, id := range fileIDs {
		atts = append(atts, map[string]any{"file_id": id, "kind": "file"})
	}
	return frame.MustJSONFrame(frame.TypeMsg, rid, frame.MsgPayload{
		ConvID: &conv, ClientMsgID: &cmid, Kind: &kind,
		Head: map[string]any{"attachments": atts},
	})
}

// grpStore 造一个群桩:conv c1=grp(成员 u1(owner)/u2(member)),conv p1=p2p。
func grpStore() *stubStore {
	st := newStubStore()
	st.types["c1"] = "grp"
	st.types["p1"] = "p2p"
	st.roles["c1/u1"] = "owner"
	st.roles["c1/u2"] = "member"
	return st
}

// ------------------------------------------------------- 群成员管理用例

// ① 加人成功:owner 加 u3 → ACK;u3 入群;在线成员收 NOTE(type=kp)。
func TestGrpAddSuccess(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	owner := login(t, srv, 1, "u1-own") // u1 = owner
	other := login(t, srv, 2, "u2-mem") // u2 = member(在线观察)

	owner.send(t, grpAddFrame(10, "c1", "u3"))
	if f := owner.next(t); f.Type != frame.TypeAck {
		t.Fatalf("GRP_ADD 应 ACK,实际 0x%02X", f.Type)
	}
	if !stubContains(st.members["c1"], "u3") {
		t.Fatalf("u3 应已入群,实际成员 %v", st.members["c1"])
	}
	// 其他在线成员收 NOTE(type=kp,触发刷新)
	f := other.next(t)
	if f.Type != frame.TypeNote {
		t.Fatalf("成员应收成员变更 NOTE,实际 0x%02X", f.Type)
	}
	var np frame.NotePayload
	if err := f.DecodeJSON(&np); err != nil {
		t.Fatal(err)
	}
	if np.Type == nil || *np.Type != "kp" || np.ConvID == nil || *np.ConvID != "c1" {
		t.Fatalf("NOTE 应为 conv_id=c1 type=kp,实际 %+v", np)
	}
}

// ② 非 owner 加人被拒(ERR_SCOPE_DENIED),成员集合不动。
func TestGrpAddNonOwnerRejected(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	member := login(t, srv, 1, "u2-mem") // u2 = member(非 owner)

	member.send(t, grpAddFrame(10, "c1", "u3"))
	if code, rid := member.nextErr(t); code != ErrScopeDenied || rid != 10 {
		t.Fatalf("非 owner 加人应拒 %s(rid=10),实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}
	if stubContains(st.members["c1"], "u3") {
		t.Fatalf("被拒的加人不应改成员集合:%v", st.members["c1"])
	}
}

// ③ 超 50 拒:owner 加 49 人使总数超上限 → ERR_QUOTA_EXCEEDED。
func TestGrpAddOverLimitRejected(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	owner := login(t, srv, 1, "u1-own")

	members := make([]string, 0, 49)
	for i := 0; i < 49; i++ { // 现有 2 + 49 = 51 > 50
		members = append(members, "m"+string(rune('a'+i)))
	}
	owner.send(t, grpAddFrame(10, "c1", members...))
	if code, _ := owner.nextErr(t); code != ErrQuotaExceeded {
		t.Fatalf("超上限加人应回 %s,实际 %s", ErrQuotaExceeded, code)
	}
	if n := len(st.members["c1"]); n != 2 {
		t.Fatalf("超限应整体回滚,成员数应仍 2,实际 %d", n)
	}
}

// ④ 踢人生效:owner 踢 u2 → ACK;u2 移出成员集合。
func TestGrpKickEffective(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	owner := login(t, srv, 1, "u1-own")

	owner.send(t, grpKickFrame(10, "c1", "u2"))
	if f := owner.next(t); f.Type != frame.TypeAck {
		t.Fatalf("GRP_KICK 应 ACK,实际 0x%02X", f.Type)
	}
	if stubContains(st.members["c1"], "u2") {
		t.Fatalf("u2 应被踢出,实际成员 %v", st.members["c1"])
	}
}

// ⑤ 退出生效:成员 u2 自退 → ACK;本人移出成员集合。
func TestGrpLeaveEffective(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	member := login(t, srv, 1, "u2-mem")

	member.send(t, grpLeaveFrame(10, "c1"))
	if f := member.next(t); f.Type != frame.TypeAck {
		t.Fatalf("GRP_LEAVE 应 ACK,实际 0x%02X", f.Type)
	}
	if stubContains(st.members["c1"], "u2") {
		t.Fatalf("u2 应已退出,实际成员 %v", st.members["c1"])
	}
}

// ⑥ p2p 会话拒:对 p2p 会话任一成员管理帧 → ERR_SCOPE_DENIED。
func TestGrpOnP2PRejected(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	u := login(t, srv, 1, "u1-own")

	u.send(t, grpAddFrame(10, "p1", "u3"))
	if code, _ := u.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("p2p 加人应拒 %s,实际 %s", ErrScopeDenied, code)
	}
	u.send(t, grpLeaveFrame(11, "p1"))
	if code, _ := u.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("p2p 退出应拒 %s,实际 %s", ErrScopeDenied, code)
	}
}

// ⑦ PULL_RESP 带 members 字段(群成员管理:字段只增)。
func TestPullRespCarriesMembers(t *testing.T) {
	st := grpStore()
	srv := NewServer(st, roleAuth{})
	u := login(t, srv, 1, "u1-own")

	conv, since := "c1", uint64(0)
	u.send(t, frame.MustJSONFrame(frame.TypePull, 10, frame.PullPayload{ConvID: &conv, SinceSeq: &since}))
	f := u.next(t)
	if f.Type != frame.TypePullResp {
		t.Fatalf("期望 PULL_RESP,实际 0x%02X", f.Type)
	}
	var pr frame.PullRespPayload
	if err := f.DecodeJSON(&pr); err != nil {
		t.Fatal(err)
	}
	if len(pr.Members) != 2 {
		t.Fatalf("PULL_RESP.members 应含 2 成员,实际 %v", pr.Members)
	}
}

// ------------------------------------------------------- 附件挂接用例

// ⑧ ready 挂接成功:MSG 带 ready 附件 → ACK;文件变 linked;消息落库。
func TestMsgAttachReadyLinked(t *testing.T) {
	st := grpStore()
	st.files["f1"] = &stubFile{owner: "u1", status: "ready"}
	srv := NewServer(st, roleAuth{})
	u := login(t, srv, 1, "u1-own")

	u.send(t, msgAttachFrame(10, "c1", "cm-a", "f1"))
	if f := u.next(t); f.Type != frame.TypeMsgAck {
		t.Fatalf("带 ready 附件应 MSG_ACK,实际 0x%02X", f.Type)
	}
	if st.files["f1"].status != "linked" {
		t.Fatalf("挂接后文件应 linked,实际 %s", st.files["f1"].status)
	}
	if st.seq["c1"] != 1 {
		t.Fatalf("挂接应落库 1 条,实际 seq=%d", st.seq["c1"])
	}
}

// ⑨ 非 ready 附件:MSG → ERR_FILE_NOT_READY(retryable 仅一次),不落库,文件不翻 linked。
func TestMsgAttachNotReady(t *testing.T) {
	st := grpStore()
	st.files["f2"] = &stubFile{owner: "u1", status: "uploading"}
	srv := NewServer(st, roleAuth{})
	u := login(t, srv, 1, "u1-own")

	u.send(t, msgAttachFrame(10, "c1", "cm-b", "f2"))
	f := u.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("非 ready 附件应回 ERR,实际 0x%02X", f.Type)
	}
	var ep frame.ErrPayload
	if err := f.DecodeJSON(&ep); err != nil {
		t.Fatal(err)
	}
	if ep.Code == nil || *ep.Code != ErrFileNotReady {
		t.Fatalf("应回 %s,实际 %v", ErrFileNotReady, ep.Code)
	}
	if !ep.Retryable {
		t.Fatal("ERR_FILE_NOT_READY 应 retryable=true(仅一次)")
	}
	if st.files["f2"].status != "uploading" {
		t.Fatalf("非 ready 文件不得翻 linked,实际 %s", st.files["f2"].status)
	}
	if st.seq["c1"] != 0 {
		t.Fatalf("挂接失败不得落库,实际 seq=%d", st.seq["c1"])
	}
}

// ⑩ 非属主 file_id:MSG → ERR_FILE_NOT_FOUND,不落库。
func TestMsgAttachNotOwner(t *testing.T) {
	st := grpStore()
	st.files["f3"] = &stubFile{owner: "u2", status: "ready"} // 属 u2,发送者 u1
	srv := NewServer(st, roleAuth{})
	u := login(t, srv, 1, "u1-own")

	u.send(t, msgAttachFrame(10, "c1", "cm-c", "f3"))
	if code, _ := u.nextErr(t); code != ErrFileNotFound {
		t.Fatalf("非属主附件应回 %s,实际 %s", ErrFileNotFound, code)
	}
	if st.seq["c1"] != 0 {
		t.Fatalf("非属主挂接不得落库,实际 seq=%d", st.seq["c1"])
	}
}

// ---- M-14 新授权路径桩实现(镜像 store.AddMembersAs/RemoveMemberAs/LeaveConvAs)----

func (s *stubStore) AddMembersAs(convID, actorID string, userIDs []string, now int64) (string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	typ, ok := s.types[convID]
	if !ok {
		return "not_found", 0, nil
	}
	if typ != "grp" {
		return "not_grp", 0, nil
	}
	if st, ok := s.convState[convID]; ok && st[0] {
		return "frozen", 0, nil
	}
	role := s.roles[convID+"/"+actorID]
	if role == "" {
		return "not_member", 0, nil
	}
	if role != "owner" && role != "admin" {
		return "denied", 0, nil
	}
	cur := len(s.members[convID])
	var add []string
	for _, u := range userIDs {
		if stubContains(s.members[convID], u) || stubContains(add, u) {
			continue
		}
		if cur+len(add)+1 > frame.MaxGroupMembers {
			return "group_full", 0, nil
		}
		add = append(add, u)
	}
	s.members[convID] = append(s.members[convID], add...)
	for _, u := range add {
		s.roles[convID+"/"+u] = "member"
	}
	return "ok", len(add), nil
}

func (s *stubStore) RemoveMemberAs(convID, actorID, targetID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	typ, ok := s.types[convID]
	if !ok {
		return "not_found", nil
	}
	if typ != "grp" {
		return "not_grp", nil
	}
	if st, ok := s.convState[convID]; ok && st[0] {
		return "frozen", nil
	}
	actorRole := s.roles[convID+"/"+actorID]
	if actorRole == "" {
		return "not_member", nil
	}
	if actorRole != "owner" && actorRole != "admin" {
		return "denied", nil
	}
	if actorID == targetID {
		return "self", nil
	}
	targetRole := s.roles[convID+"/"+targetID]
	if targetRole == "" {
		return "target_missing", nil
	}
	if actorRole != "owner" && targetRole != "member" {
		return "denied", nil
	}
	ms := s.members[convID]
	for i, u := range ms {
		if u == targetID {
			s.members[convID] = append(ms[:i:i], ms[i+1:]...)
			delete(s.roles, convID+"/"+targetID)
			return "ok", nil
		}
	}
	return "target_missing", nil
}

func (s *stubStore) LeaveConvAs(convID, userID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	typ, ok := s.types[convID]
	if !ok {
		return "not_found", nil
	}
	if typ != "grp" {
		return "not_grp", nil
	}
	role := s.roles[convID+"/"+userID]
	if role == "" {
		return "not_member", nil
	}
	if role == "owner" {
		return "owner", nil
	}
	ms := s.members[convID]
	for i, u := range ms {
		if u == userID {
			s.members[convID] = append(ms[:i:i], ms[i+1:]...)
			delete(s.roles, convID+"/"+userID)
			return "ok", nil
		}
	}
	return "not_member", nil
}

// ---- M-14 权限矩阵回归:admin 可加人/踢 member;不可踢 owner/admin;owner 可踢 admin ----

func TestGrpAdminMatrix(t *testing.T) {
	st := grpStore()
	// 角色:u1=owner,u2=admin,u4=member,u9=另一 admin(u9 走 roleAuth 兜底 id)
	st.roles["c1/u2"] = "admin"
	st.roles["c1/u4"] = "member"
	st.roles["c1/u9"] = "admin"
	st.members["c1"] = []string{"u1", "u2", "u4", "u9"}
	srv := NewServer(st, roleAuth{})
	admin := login(t, srv, 1, "u2-adm") // u2 admin

	// admin 可加人
	admin.send(t, grpAddFrame(10, "c1", "u5"))
	if f := admin.next(t); f.Type != frame.TypeAck {
		t.Fatalf("admin 加人应 ACK,实际 0x%02X", f.Type)
	}
	// admin 可踢 member
	admin.send(t, grpKickFrame(11, "c1", "u4"))
	if f := admin.next(t); f.Type != frame.TypeAck {
		t.Fatalf("admin 踢 member 应 ACK,实际 0x%02X", f.Type)
	}
	// admin 踢 owner 被拒
	admin.send(t, grpKickFrame(12, "c1", "u1"))
	if code, _ := admin.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("admin 踢 owner 应拒 %s,实际 %s", ErrScopeDenied, code)
	}
	// admin 踢另一 admin 被拒
	admin.send(t, grpKickFrame(13, "c1", "u9"))
	if code, _ := admin.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("admin 踢 admin 应拒 %s,实际 %s", ErrScopeDenied, code)
	}
	// owner 可踢 admin
	owner := login(t, srv, 2, "u1-own") // u1 owner(在 admin 动作之后登录,避免收 NOTE)
	owner.send(t, grpKickFrame(14, "c1", "u2"))
	if f := owner.next(t); f.Type != frame.TypeAck {
		t.Fatalf("owner 踢 admin 应 ACK,实际 0x%02X", f.Type)
	}
	// admin 踢非成员 → ERR_NOT_MEMBER(先判 targetRole=="")
	admin2 := login(t, srv, 3, "u9-adm")
	admin2.send(t, grpKickFrame(15, "c1", "ghost"))
	if code, _ := admin2.nextErr(t); code != ErrNotMember {
		t.Fatalf("踢非成员应 %s,实际 %s", ErrNotMember, code)
	}
}

// 群主不能退群(LeaveConvAs owner 分支);admin 踢自己 → self 错误。
func TestGrpLeaveOwnerAndSelfKick(t *testing.T) {
	st := grpStore()
	st.roles["c1/u2"] = "admin"
	srv := NewServer(st, roleAuth{})
	owner := login(t, srv, 1, "u1-own")
	owner.send(t, grpLeaveFrame(10, "c1"))
	if code, _ := owner.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("owner 退群应拒 %s,实际 %s", ErrScopeDenied, code)
	}
	admin := login(t, srv, 2, "u2-adm")
	admin.send(t, grpKickFrame(11, "c1", "u2"))
	if code, _ := admin.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("admin 踢自己应拒 %s,实际 %s", ErrScopeDenied, code)
	}
}
