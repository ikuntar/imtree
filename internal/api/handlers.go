// MSG/PULL/NOTE/PING 处理 + frameYield(接续 server.go dispatch 的引用)。
// 语义锚点:PROTOCOL §4(消息/补拉/墓碑)、§2.3(ACK/字段表)、§7(错误码)。
package api

import (
	"encoding/json"
	"runtime"
	"time"
	"unicode/utf8"

	"imtree/internal/frame"
)

// frameYield 写循环发帧后的调度让步(registry.drain 调用;防单连接饿死他人)。
func frameYield() { runtime.Gosched() }

// ---------------------------------------------------------------- MSG(0x10)

// handleMsg 消息发送入口(§4)。体积闸:body ≤4000 rune、整条 ≤64KB(§4.3 超限
// 拒收不拆分);解码/校验失败=ERR_BAD_FRAME 后断连(§7 帧边界语义)。
func (srv *Server) handleMsg(sess *Session, f *frame.Frame) {
	var p frame.MsgPayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	// 防御式判空(三层修复之 b):解引用不依赖 Validate 的隐含前置校验;
	// 任一必填指针为 nil 一律按非法帧断连,杜绝 *p.XXX nil panic。
	if p.ConvID == nil || p.ClientMsgID == nil || p.Kind == nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode,
			"MSG 缺必填指针字段(conv_id/client_msg_id/kind)", f.RID))
		return
	}
	if utf8.RuneCountInString(p.Body) > MaxBodyRunes || len(f.Payload) > MaxMsgBytes {
		sess.Enqueue(errFromCode(ErrMsgTooLarge,
			"body>4000 rune 或整条>64KB,超限拒收不拆分(§4.3)", f.RID))
		return
	}
	conv, uid := *p.ConvID, sess.UserID()
	cmid := *p.ClientMsgID
	if *p.Kind == "revoke" {
		srv.handleRevoke(sess, f, &p, conv, uid)
		return
	}
	if !srv.requireMember(sess, f, conv, uid) {
		return
	}
	now := time.Now().Unix()
	headJSON, attachJSON := splitHead(p.Head)
	seq, dup, err := srv.store.InsertMessage(conv, uid, cmid, *p.Kind, p.Body, attachJSON, headJSON, now)
	if err != nil {
		if err == errConvMissing {
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return
		}
		sess.Enqueue(errFromCode(ErrInternalCode, err.Error(), f.RID))
		return
	}
	// MSG_ACK 回发送方(§2.3;幂等命中回原 seq,status=duplicate)
	status := "ok"
	if dup {
		status = "duplicate"
	}
	convID, cmid := conv, *p.ClientMsgID
	sess.Enqueue(frame.MustJSONFrame(frame.TypeMsgAck, f.RID, frame.MsgAckPayload{
		ClientMsgID: &cmid, Seq: &seq, ConvID: &convID, Status: &status, MsgTs: &now,
	}))
	if dup {
		return // 幂等命中=此前已投递过,不再广播(§4.2)
	}
	// 投递:全体在线成员(含发送者其他设备;§4.5),发起连接跳过(已有 ACK)
	kind, body := *p.Kind, p.Body
	sender := uid
	msg := frame.MustJSONFrame(frame.TypeMsg, f.RID, frame.MsgPayload{
		ConvID: &convID, ClientMsgID: &cmid, Kind: &kind, Body: body,
		Head: p.Head, Seq: &seq, SenderID: sender,
	})
	srv.deliver(conv, msg, sess)
}

// handleRevoke 撤回:MSG(kind=revoke, head.reply=原 seq)→ 原行改写墓碑、
// 不占新 seq(§4.3/TV-08);随后向成员投递墓碑形态。
func (srv *Server) handleRevoke(sess *Session, f *frame.Frame, p *frame.MsgPayload, conv, uid string) {
	// 防御式判空(三层修复之 b):p.ClientMsgID 用于回 ACK,不依赖调用方前置校验。
	if p == nil || p.ClientMsgID == nil {
		sess.Enqueue(errFromCode(ErrBadFrameCode, "撤回帧缺 client_msg_id", f.RID))
		return
	}
	if !srv.requireMember(sess, f, conv, uid) {
		return
	}
	target, ok := headReplySeq(p.Head)
	if !ok {
		sess.Enqueue(errFromCode(ErrBadFrameCode,
			"撤回须 head.reply=原 seq(§4.3)", f.RID))
		return
	}
	origSeq, err := srv.store.RevokeTarget(conv, target, time.Now().Unix())
	if err != nil {
		if err == errConvMissing {
			sess.Enqueue(errFromCode(ErrConvNotFound, "撤回目标不存在(§7)", f.RID))
			return
		}
		sess.Enqueue(errFromCode(ErrInternalCode, err.Error(), f.RID))
		return
	}
	convID, cmid, kind := conv, *p.ClientMsgID, "revoke"
	status, now := "ok", time.Now().Unix()
	sess.Enqueue(frame.MustJSONFrame(frame.TypeMsgAck, f.RID, frame.MsgAckPayload{
		ClientMsgID: &cmid, Seq: &origSeq, ConvID: &convID, Status: &status, MsgTs: &now,
	}))
	tomb := true
	srv.deliver(conv, frame.MustJSONFrame(frame.TypeMsg, f.RID, frame.MsgPayload{
		ConvID: &convID, Kind: &kind, Seq: &origSeq, SenderID: uid, Tombstone: tomb,
	}), sess)
}

// -------------------------------------------------------------- PULL(0x12)

// handlePull 补拉(§4.4):升序区间含墓碑,has_more 与 max_seq 齐备。
func (srv *Server) handlePull(sess *Session, f *frame.Frame) {
	var p frame.PullPayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	// 防御式判空(三层修复之 b):PULL 必填指针(since_seq 亦用于查库)。
	if p.ConvID == nil || p.SinceSeq == nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode,
			"PULL 缺必填指针字段(conv_id/since_seq)", f.RID))
		return
	}
	conv, uid := *p.ConvID, sess.UserID()
	if !srv.requireMember(sess, f, conv, uid) {
		return
	}
	limit := clampPullLimit(p.Limit)
	rows, maxSeq, err := srv.store.PullMessages(conv, *p.SinceSeq, limit)
	if err != nil {
		if err == errConvMissing {
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return
		}
		sess.Enqueue(errFromCode(ErrInternalCode, err.Error(), f.RID))
		return
	}
	msgs := make([]frame.MsgPayload, 0, len(rows))
	for _, r := range rows {
		r := r // 指针字段防别名(非 1.22 循环语义保险)
		var head map[string]any
		if r.Head != "" {
			_ = json.Unmarshal([]byte(r.Head), &head) // 残缺 head 容错,只搬运
		}
		kind, body, sender := r.Kind, r.Body, r.SenderID
		msgs = append(msgs, frame.MsgPayload{
			ConvID: &conv, ClientMsgID: &r.ClientMsgID, Kind: &kind, Body: body,
			Head: head, Seq: &r.Seq, SenderID: sender, Tombstone: r.Tombstone,
		})
	}
	hasMore := len(rows) >= limit && len(rows) > 0 && rows[len(rows)-1].Seq < maxSeq
	sess.Enqueue(frame.MustJSONFrame(frame.TypePullResp, f.RID, frame.PullRespPayload{
		ConvID: &conv, SinceSeq: p.SinceSeq, Messages: msgs, MaxSeq: &maxSeq, HasMore: &hasMore,
	}))
}

// -------------------------------------------------------------- NOTE(0x20)

// handleNote read/kp 转发给会话其他在线连接(§4.5 尽力而为不持久化)。
// TODO(store): last_read_seq 用户级游标持久化待 store 适配层补(§4.4)。
func (srv *Server) handleNote(sess *Session, f *frame.Frame) {
	var p frame.NotePayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	// 防御式判空(三层修复之 b):NOTE 必填指针 conv_id。
	if p.ConvID == nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, "NOTE 缺必填指针字段(conv_id)", f.RID))
		return
	}
	conv, uid := *p.ConvID, sess.UserID()
	if !srv.requireMember(sess, f, conv, uid) {
		return
	}
	p.UserID = uid // S→C 转发时必填(§2.3)
	srv.deliver(conv, frame.MustJSONFrame(frame.TypeNote, f.RID, p), sess)
}

// ------------------------------------------------------------- PING(0xF0)

// handlePing 心跳:回 PONG 回填 rid 与 nonce(§2.3)。
func (srv *Server) handlePing(sess *Session, f *frame.Frame) {
	var p frame.PingPayload
	_ = f.DecodeJSON(&p) // nonce 可空,语法错也不断连(心跳宽容)
	sess.Enqueue(frame.MustJSONFrame(frame.TypePong, f.RID, frame.PongPayload{Nonce: p.Nonce}))
}

// ------------------------------------------------------------------ 共用

// requireMember 成员判定统一入口(false=已回 ERR,调用方直接 return)。
func (srv *Server) requireMember(sess *Session, f *frame.Frame, conv, uid string) bool {
	ok, err := srv.store.IsMember(conv, uid)
	if err != nil {
		sess.Enqueue(errFromCode(ErrInternalCode, err.Error(), f.RID))
		return false
	}
	if !ok {
		sess.Enqueue(errFromCode(ErrNotMember, "非会话成员(§7)", f.RID))
		return false
	}
	return true
}

// deliver 投递帧给会话全体在线成员连接(§4.5:含发送者其他设备),skip 跳过
// 发起连接(已收 ACK)。投递尽力而为,离线成员重连后 PULL 兜底。
func (srv *Server) deliver(conv string, fr *frame.Frame, skip *Session) {
	ids, err := srv.store.MemberIDs(conv)
	if err != nil {
		return
	}
	for _, id := range ids {
		for _, s := range srv.registry.SessionsOf(id) {
			if s == skip {
				continue
			}
			s.Enqueue(fr)
		}
	}
}

// splitHead head JSON 原文 + attachments 子集(§4.3;store 双列存)。
func splitHead(head map[string]any) (headJSON, attachJSON string) {
	if head == nil {
		return "", ""
	}
	if b, err := json.Marshal(head); err == nil {
		headJSON = string(b)
	}
	if a, ok := head["attachments"]; ok {
		if b, err := json.Marshal(a); err == nil {
			attachJSON = string(b)
		}
	}
	return headJSON, attachJSON
}

// headReplySeq 取 head.reply 的原 seq(撤回目标;§4.3)。
func headReplySeq(head map[string]any) (uint64, bool) {
	if head == nil {
		return 0, false
	}
	switch v := head["reply"].(type) {
	case float64:
		if v >= 0 {
			return uint64(v), true
		}
	case json.Number:
		n, err := v.Int64()
		if err == nil && n >= 0 {
			return uint64(n), true
		}
	}
	return 0, false
}
