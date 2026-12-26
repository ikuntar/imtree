// MSG/PULL/NOTE/PING 处理 + frameYield(接续 server.go dispatch 的引用)。
// 语义锚点:PROTOCOL §4(消息/补拉/墓碑)、§2.3(ACK/字段表)、§7(错误码)。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"imtree/internal/frame"
	"imtree/internal/principal"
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
	// conv_id/kind/client_msg_id 三者必填,杜绝 *p.XXX nil panic
	// (消息不可编辑:原 kind=edit 分支已移除,所有 MSG 均需 client_msg_id)。
	if p.ConvID == nil || p.Kind == nil || p.ClientMsgID == nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode,
			"MSG 缺必填指针字段(conv_id/kind/client_msg_id)", f.RID))
		return
	}
	if utf8.RuneCountInString(p.Body) > MaxBodyRunes || len(f.Payload) > MaxMsgBytes {
		sess.Enqueue(errFromCode(ErrMsgTooLarge,
			"body>4000 rune 或整条>64KB,超限拒收不拆分(§4.3)", f.RID))
		return
	}
	// head 自由 JSON 轻校验(L-5)+ 附件上限(M-5,协议 §4.3 ≤8):业务拒绝,
	// 回 ERR_BAD_REQUEST 但不断连(帧边界完好,区别于 ERR_BAD_FRAME)。
	if err := validateHead(p.Head, srv.msgAttachmentsMax()); err != nil {
		sess.Enqueue(errFromCode(ErrBadRequestCode, err.Error(), f.RID))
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
	// 冻结闸(会话治理):冻结=只读。撤回在上面已分流,不受冻结影响——
	// 治理的目的是停止生产内容,不是阻止撤回纠错。
	if frozen, dissolved, found, cerr := srv.store.ConvState(conv); cerr != nil {
		srv.enqueueInternalErr(sess, f, cerr)
		return
	} else if !found || dissolved {
		sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
		return
	} else if frozen {
		sess.Enqueue(errFromCode(ErrConvFrozen,
			"会话已被管理员冻结,暂时不能发送新消息(§7)", f.RID))
		return
	}
	// H-3:msg_ts 冻结 epoch 毫秒(§2.3);messages.created_at 仍用秒——
	// store 的 30 天幂等窗以秒计(IdempotencyWindowSecs),不可混用毫秒。
	t := time.Now()
	nowMs, createdAt := t.UnixMilli(), t.Unix()
	headJSON, attachJSON := splitHead(p.Head)
	fileIDs := headAttachmentFileIDs(p.Head)
	var seq uint64
	var dup bool
	var err error
	if len(fileIDs) > 0 {
		// MSG 携带 head.attachments:逐个校验(属主=发送者 ∧ status='ready')并挂接,
		// 与消息 INSERT 同一事务(§4.3/Q13);任一失败整体回滚(无消息行)。
		var res AttachResult
		seq, res, err = srv.store.AttachMessage(conv, uid, cmid, *p.Kind, p.Body,
			attachJSON, headJSON, fileIDs, createdAt)
		if err != nil {
			srv.enqueueMsgInsertErr(sess, f, err)
			return
		}
		switch res {
		case AttachNotFound:
			sess.Enqueue(errFromCode(ErrFileNotFound,
				"附件 file_id 不存在或非本人所有(§7)", f.RID))
			return
		case AttachNotReady:
			sess.Enqueue(errFromCode(ErrFileNotReady,
				"附件引用非 ready 文件,complete 后重试一次(§7)", f.RID))
			return
		case AttachDuplicate:
			dup = true
		}
	} else {
		seq, dup, err = srv.store.InsertMessage(conv, uid, cmid, *p.Kind, p.Body, attachJSON, headJSON, createdAt)
		if err != nil {
			srv.enqueueMsgInsertErr(sess, f, err)
			return
		}
	}
	// MSG_ACK 回发送方(§2.3;幂等命中回原 seq,status=duplicate)
	status := "ok"
	if dup {
		status = "duplicate"
	}
	convID, cmid := conv, *p.ClientMsgID
	sess.Enqueue(frame.MustJSONFrame(frame.TypeMsgAck, f.RID, frame.MsgAckPayload{
		ClientMsgID: &cmid, Seq: &seq, ConvID: &convID, Status: &status, MsgTs: &nowMs,
	}))
	if dup {
		return // 幂等命中=此前已投递过,不再广播(§4.2)
	}
	// 投递:全体在线成员(含发送者其他设备;§4.5),发起连接跳过(已有 ACK)
	kind, body := *p.Kind, p.Body
	sender := uid
	msg := frame.MustJSONFrame(frame.TypeMsg, f.RID, frame.MsgPayload{
		ConvID: &convID, ClientMsgID: &cmid, Kind: &kind, Body: body,
		Head: p.Head, Seq: &seq, SenderID: sender, MsgTs: &nowMs,
	})
	srv.deliver(conv, msg, sess)
	if srv.pushNotifier != nil {
		srv.enqueueOfflineNotify(conv, sender, p.Head)
	}
}

// pushSubscribedStore 可选存储面(*adapters.StoreAdapter 实现):返回会话成员中
// 有活跃推送订阅的用户集合;未实现时(测试桩)不过滤。
type pushSubscribedStore interface {
	PushSubscribedMembers(convID string) (map[string]bool, error)
}

// enqueueOfflineNotify 把离线唤醒扇出投进有界队列(满则丢弃唤醒 ping,永不
// 阻塞消息发送热路径,C-06)。
func (srv *Server) enqueueOfflineNotify(conv, sender string, head map[string]any) {
	mentioned := map[string]bool{}
	if head != nil {
		if arr, ok := head["mentions"].([]any); ok {
			for _, it := range arr {
				if s, ok := it.(string); ok {
					bare := strings.TrimPrefix(s, "user:")
					if bare != "" {
						mentioned[bare] = true
					}
				}
			}
		}
	}
	srv.pushOnce.Do(func() {
		srv.pushCh = make(chan pushNotifyTask, 256)
		go srv.pushWorker()
	})
	select {
	case srv.pushCh <- pushNotifyTask{conv: conv, sender: sender, mentioned: mentioned}:
	default:
	}
}

func (srv *Server) pushWorker() {
	for task := range srv.pushCh {
		srv.notifyOfflineMembers(task.conv, task.sender, task.mentioned)
	}
}

func (srv *Server) notifyOfflineMembers(conv, sender string, mentioned map[string]bool) {
	members, err := srv.store.Members(conv)
	if err != nil {
		return
	}
	var subscribed map[string]bool
	if ps, ok := srv.store.(pushSubscribedStore); ok {
		subscribed, err = ps.PushSubscribedMembers(conv)
		if err != nil {
			return
		}
	}
	senderBare := strings.TrimPrefix(sender, "user:")
	for _, m := range members {
		bare := strings.TrimPrefix(m, "user:")
		if bare == "" || bare == senderBare {
			continue
		}
		if subscribed != nil && !subscribed[bare] {
			continue
		}
		if srv.registry.HasUserOnline(bare) {
			continue
		}
		// unread 固定 1 表示「有至少一条新消息」(wake-only 提示;精确未读数由
		// 客户端经 PULL_RESP.last_read_seq 自行计算)。
		srv.pushNotifier.NotifyWake(bare, conv, 1, mentioned[bare])
	}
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
	// 授权(G-14 拍板):作者本人在窗口内,或管理员(不限时间)。
	// 此前这里不做任何授权判定 —— 任何成员都能撤他人消息(消息完整性缺口)。
	author, createdAt, found, err := srv.store.MessageMeta(conv, target)
	if err != nil {
		srv.enqueueInternalErr(sess, f, err)
		return
	}
	if !found {
		sess.Enqueue(errFromCode(ErrMsgNotFound, "撤回目标消息不存在(§7)", f.RID))
		return
	}
	me := uid
	if up, perr := principal.ParseOrUser(uid); perr == nil && up.IsUser() {
		me = up.ID // 仅 user 型剥前缀;agent:<id> 保留全形(与历史 TrimPrefix 语义一致)
	}
	isAuthor := author != "" && author == me
	// 管理员判定**优先**:管理员给自己发的旧消息做撤回也是治理动作,
	// 不应被作者 120s 窗口拦住(时序验证 A4 抓到:管理员超窗撤自己的消息被拒)。
	if role, rerr := srv.store.UserRole(uid); rerr == nil && role == "admin" {
		// 直接放行,跳过下面的作者窗口分支
	} else if isAuthor {
		if window := srv.retractWindowSecs(); window > 0 {
			if elapsed := time.Now().Unix() - createdAt; elapsed > window {
				sess.Enqueue(errFromCode(ErrScopeDenied,
					fmt.Sprintf("作者撤回窗口已过(%d 秒,§4.3)", window), f.RID))
				return
			}
		}
	} else {
		role, rerr := srv.store.UserRole(uid)
		if rerr != nil {
			srv.enqueueInternalErr(sess, f, rerr)
			return
		}
		if role != "admin" {
			sess.Enqueue(errFromCode(ErrScopeDenied, "仅作者或管理员可撤回该消息(§4.3)", f.RID))
			return
		}
	}
	// now 与 msg_ts 同一时间轴:撤回时刻按 epoch 毫秒落库(§2.3/§4.3)。
	origSeq, err := srv.store.RevokeTarget(conv, target, time.Now().UnixMilli())
	if err != nil {
		if errors.Is(err, errConvMissing) {
			sess.Enqueue(errFromCode(ErrConvNotFound, "撤回目标不存在(§7)", f.RID))
			return
		}
		srv.enqueueInternalErr(sess, f, err)
		return
	}
	convID, cmid, kind := conv, *p.ClientMsgID, "revoke"
	status, now := "ok", time.Now().UnixMilli() // msg_ts 冻结 epoch 毫秒(§2.3)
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
		if errors.Is(err, errConvMissing) {
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return
		}
		srv.enqueueInternalErr(sess, f, err)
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
		ts := r.CreatedAt * 1000 // 库内秒 → 出口毫秒(与 ACK.msg_ts 同口径)
		msgs = append(msgs, frame.MsgPayload{
			ConvID: &conv, ClientMsgID: &r.ClientMsgID, Kind: &kind, Body: body,
			Head: head, Seq: &r.Seq, SenderID: sender, Tombstone: r.Tombstone,
			MsgTs: &ts,
		})
	}
	hasMore := len(rows) >= limit && len(rows) > 0 && rows[len(rows)-1].Seq < maxSeq
	// last_read_seq:当前用户在该会话的已读水位(§4.4;字段只增不删,兼容旧客户端)
	lastRead, err := srv.store.LastReadSeq(conv, uid)
	if err != nil {
		srv.enqueueInternalErr(sess, f, err)
		return
	}
	// members:会话成员裸 user_id 数组(群成员管理;字段只增,旧客户端可忽略)
	members, err := srv.store.Members(conv)
	if err != nil {
		srv.enqueueInternalErr(sess, f, err)
		return
	}
	sess.Enqueue(frame.MustJSONFrame(frame.TypePullResp, f.RID, frame.PullRespPayload{
		ConvID: &conv, SinceSeq: p.SinceSeq, Messages: msgs, MaxSeq: &maxSeq,
		HasMore: &hasMore, LastReadSeq: &lastRead, Members: members,
	}))
}

// -------------------------------------------------------------- NOTE(0x20)

// handleNote 即时通知(§2.3/§4.5):
//   - type=read:①成员校验 ②推进 last_read_seq(单调不回退,§4.4)③回 ACK
//     ④向会话其他在线成员转发该 NOTE(S→C,user_id=当前用户;投递失败静默);
//   - type=kp|typing(二期):仅回 ACK,不转发;
//   - 未知 type(§2.2 未知 enum 值):**忽略该帧并 ACK**,不报错不断连、不转发
//     ——不做成员校验(该帧无任何可观察副作用,忽略即安全)。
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
	// 未知 type 值:ACK 后直接丢弃(§2.2 前向兼容;审计 M-4 违例 ②)。
	if p.Type != nil && !frame.NoteTypeKnown(*p.Type) {
		sess.Enqueue(ackFrame(f.RID, nil))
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
	isRead := p.Type != nil && *p.Type == "read"
	// 已读水位写路径:READ 推进 last_read_seq(§2.3/§4.4);单调不回退由 store 保证
	if isRead {
		// W5 的夹取在 store.AdvanceReadSeq 内完成(单事务读会话 seq 再比较),
		// 这里只做透传 —— 帧层不需要知道会话水位。
		if err := srv.store.AdvanceReadSeq(conv, uid, p.Seq); err != nil {
			srv.enqueueInternalErr(sess, f, err)
			return
		}
	}
	// ACK(rid 回填;现成 ackFrame 路径,§2.3)
	sess.Enqueue(ackFrame(f.RID, nil))
	// read 转发给会话其他在线成员(§4.5 尽力而为;deliver 静默忽略投递失败)
	if isRead {
		srv.deliver(conv, frame.MustJSONFrame(frame.TypeNote, f.RID, p), sess)
	}
}

// ------------------------------------------------------------- PING(0xF0)

// handlePing 心跳:回 PONG 回填 rid 与 nonce(§2.3)。
// 载荷语法错不视为断连理由(心跳宽容),但 nonce 仍**原样回填**已解出的部分:
// DecodeJSON 失败不清空已有字段,回填 p.Nonce 即「能解多少回多少」。
// 审计 M-4:此前 0xF0/0xF1 不在 IsJSONType 白名单,DecodeJSON 恒 ErrBadFrame
// 且错误被吞,PONG 永远回 {};白名单修复后此路径正常拿到 nonce。
func (srv *Server) handlePing(sess *Session, f *frame.Frame) {
	var p frame.PingPayload
	if err := f.DecodeJSON(&p); err != nil {
		// 容错:只记日志,仍回 PONG(边界完好,nonce 缺省为空)。
		log.Printf("api: PING 载荷解码失败(按空 nonce 回 PONG): %v", err)
	}
	sess.Enqueue(frame.MustJSONFrame(frame.TypePong, f.RID, frame.PongPayload{Nonce: p.Nonce}))
}

// ------------------------------------------ 群组成员管理(0x21/0x22/0x23)

// groupMemberAuthStore 可选存储面(*adapters.StoreAdapter 实现):授权判定与成员
// 写入同一事务,消除帧面 GRP_ADD/GRP_KICK/GRP_LEAVE 的 TOCTOU(M-14)。
type groupMemberAuthStore interface {
	AddMembersAs(convID, actorID string, userIDs []string, now int64) (status string, added int, err error)
	RemoveMemberAs(convID, actorID, targetID string) (status string, err error)
	LeaveConvAs(convID, userID string) (status string, err error)
}

// handleGrpAdd 群加人(0x21):群主或群管理员可加;p2p 会话拒;群上限 50。
// 成功后回通用 ACK,并向会话其他在线成员投递 NOTE(type=kp)触发成员刷新。
func (srv *Server) handleGrpAdd(sess *Session, f *frame.Frame) {
	var p frame.GrpAddPayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if p.ConvID == nil { // 防御式判空(三层修复之 b)
		sess.closeAfter(errFromCode(ErrBadFrameCode, "GRP_ADD 缺必填指针(conv_id)", f.RID))
		return
	}
	// L-6:单帧 members 数超协议上限=业务拒绝(ERR_BAD_REQUEST),**不断连**——
	// 帧边界完好,断连过重(此前走 Validate 的 ERR_BAD_FRAME + closeAfter)。
	if len(p.Members) > frame.MaxGroupMembers {
		sess.Enqueue(errFromCode(ErrBadRequestCode,
			"GRP_ADD members 数超上限 50(§群成员管理)", f.RID))
		return
	}
	conv, uid := *p.ConvID, sess.UserID()
	if gs, ok := srv.store.(groupMemberAuthStore); ok {
		status, _, err := gs.AddMembersAs(conv, uid, p.Members, time.Now().Unix())
		if err != nil {
			srv.enqueueInternalErr(sess, f, err)
			return
		}
		switch status {
		case "ok":
			sess.Enqueue(ackFrame(f.RID, nil))
			srv.notifyGroupChange(conv, uid, sess)
		case "not_found":
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
		case "not_grp":
			sess.Enqueue(errFromCode(ErrScopeDenied, "p2p 会话不支持群成员管理(§7)", f.RID))
		case "frozen":
			sess.Enqueue(errFromCode(ErrConvFrozen, "会话已被管理员冻结,暂不能变更成员(§7)", f.RID))
		case "not_member":
			sess.Enqueue(errFromCode(ErrNotMember, "非会话成员(§7)", f.RID))
		case "denied":
			sess.Enqueue(errFromCode(ErrScopeDenied, "仅群主或群管理员可加人/踢人(§7)", f.RID))
		case "unknown_member":
			sess.Enqueue(errFromCode(ErrBadRequestCode, "待加入成员不存在或 id 非法(§7)", f.RID))
		case "group_full":
			sess.Enqueue(errFromCode(ErrQuotaExceeded, "群成员数已达上限 50(§7)", f.RID))
		default:
			srv.enqueueInternalErr(sess, f, fmt.Errorf("GRP_ADD 未知状态 %q", status))
		}
		return
	}
	// 兼容测试桩(旧 Store 接口):先读角色再写(生产走上面的单事务路径)。
	if !srv.grpPrecheck(sess, f, conv, uid, true) {
		return
	}
	if _, err := srv.store.AddMembers(conv, p.Members, time.Now().Unix()); err != nil {
		switch {
		case errors.Is(err, ErrGroupFull):
			sess.Enqueue(errFromCode(ErrQuotaExceeded, "群成员数已达上限 50(§7)", f.RID))
		case errors.Is(err, ErrUnknownMember):
			sess.Enqueue(errFromCode(ErrBadRequestCode,
				"待加入成员不存在或 id 非法(§7)", f.RID))
		case errors.Is(err, errConvMissing):
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
		default:
			srv.enqueueInternalErr(sess, f, err)
		}
		return
	}
	sess.Enqueue(ackFrame(f.RID, nil))
	srv.notifyGroupChange(conv, uid, sess)
}

type convMemberTempRevoker interface {
	RevokeTempSharesForConvMember(ctx context.Context, convID, userID, reason string, now int64) ([]string, error)
}

func (srv *Server) revokeConvMemberTempShares(convID, targetUser, reason string) {
	if srv.store != nil {
		if r, ok := srv.store.(convMemberTempRevoker); ok {
			if ids, err := r.RevokeTempSharesForConvMember(context.Background(), convID, targetUser, reason, time.Now().Unix()); err == nil {
				for _, sid := range ids {
					srv.CloseByShare(sid)
				}
			}
		}
	}
	if srv.temp != nil {
		srv.temp.InvalidateIssuer(targetUser)
	}
}

// handleGrpKick 群踢人(0x22):owner 可踢 admin/member;admin 仅可踢 member;
// p2p 会话拒;目标须为成员;不能踢自己。
func (srv *Server) handleGrpKick(sess *Session, f *frame.Frame) {
	var p frame.GrpKickPayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if p.ConvID == nil || p.UserID == nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, "GRP_KICK 缺必填指针(conv_id/user_id)", f.RID))
		return
	}
	conv, uid := *p.ConvID, sess.UserID()
	if gs, ok := srv.store.(groupMemberAuthStore); ok {
		status, err := gs.RemoveMemberAs(conv, uid, *p.UserID)
		if err != nil {
			srv.enqueueInternalErr(sess, f, err)
			return
		}
		switch status {
		case "ok":
			srv.revokeConvMemberTempShares(conv, *p.UserID, "conv_member_kicked")
			sess.Enqueue(ackFrame(f.RID, nil))
			srv.notifyGroupChange(conv, uid, sess)
		case "not_found":
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
		case "not_grp":
			sess.Enqueue(errFromCode(ErrScopeDenied, "p2p 会话不支持群成员管理(§7)", f.RID))
		case "frozen":
			sess.Enqueue(errFromCode(ErrConvFrozen, "会话已被管理员冻结,暂不能变更成员(§7)", f.RID))
		case "not_member":
			sess.Enqueue(errFromCode(ErrNotMember, "非会话成员(§7)", f.RID))
		case "self":
			sess.Enqueue(errFromCode(ErrScopeDenied, "不能踢出自己:请退群或转让群主后退群", f.RID))
		case "denied":
			sess.Enqueue(errFromCode(ErrScopeDenied, "群管理员仅可移除普通成员", f.RID))
		case "target_missing":
			sess.Enqueue(errFromCode(ErrNotMember, "目标用户非会话成员(§7)", f.RID))
		default:
			srv.enqueueInternalErr(sess, f, fmt.Errorf("GRP_KICK 未知状态 %q", status))
		}
		return
	}
	// 兼容测试桩(旧 Store 接口):授权判定在写事务外,仅测试使用。
	if !srv.grpPrecheck(sess, f, conv, uid, true) {
		return
	}
	if principal.Same(*p.UserID, uid) {
		sess.Enqueue(errFromCode(ErrScopeDenied, "不能踢出自己:请退群或转让群主后退群", f.RID))
		return
	}
	actorRole, aerr := srv.store.MemberRole(conv, uid)
	if aerr != nil {
		srv.enqueueInternalErr(sess, f, aerr)
		return
	}
	targetRole, terr := srv.store.MemberRole(conv, *p.UserID)
	if terr != nil {
		srv.enqueueInternalErr(sess, f, terr)
		return
	}
	if targetRole == "" {
		sess.Enqueue(errFromCode(ErrNotMember, "目标用户非会话成员(§7)", f.RID))
		return
	}
	// fail-closed:任何非 owner 角色都只可移除 member。
	if actorRole != "owner" && targetRole != "member" {
		sess.Enqueue(errFromCode(ErrScopeDenied, "群管理员仅可移除普通成员", f.RID))
		return
	}
	if err := srv.store.RemoveMember(conv, *p.UserID); err != nil {
		if errors.Is(err, errConvMissing) {
			sess.Enqueue(errFromCode(ErrNotMember, "目标用户非会话成员(§7)", f.RID))
			return
		}
		srv.enqueueInternalErr(sess, f, err)
		return
	}
	srv.revokeConvMemberTempShares(conv, *p.UserID, "conv_member_kicked")
	sess.Enqueue(ackFrame(f.RID, nil))
	srv.notifyGroupChange(conv, uid, sess)
}

// handleGrpLeave 群退出(0x23):任何成员可退出(删除本人成员行);p2p 会话拒。
func (srv *Server) handleGrpLeave(sess *Session, f *frame.Frame) {
	var p frame.GrpLeavePayload
	if err := f.DecodeJSON(&p); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if err := p.Validate(); err != nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, err.Error(), f.RID))
		return
	}
	if p.ConvID == nil {
		sess.closeAfter(errFromCode(ErrBadFrameCode, "GRP_LEAVE 缺必填指针(conv_id)", f.RID))
		return
	}
	conv, uid := *p.ConvID, sess.UserID()
	if gs, ok := srv.store.(groupMemberAuthStore); ok {
		status, err := gs.LeaveConvAs(conv, uid)
		if err != nil {
			srv.enqueueInternalErr(sess, f, err)
			return
		}
		switch status {
		case "ok":
			srv.revokeConvMemberTempShares(conv, uid, "conv_member_left")
			sess.Enqueue(ackFrame(f.RID, nil))
			srv.notifyGroupChange(conv, uid, sess)
		case "not_found":
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
		case "not_grp":
			sess.Enqueue(errFromCode(ErrScopeDenied, "p2p 会话不支持群成员管理(§7)", f.RID))
		case "not_member":
			sess.Enqueue(errFromCode(ErrNotMember, "非会话成员(§7)", f.RID))
		case "owner":
			sess.Enqueue(errFromCode(ErrScopeDenied,
				"群主不能直接退群:请解散该群(或先转让群主)", f.RID))
		default:
			srv.enqueueInternalErr(sess, f, fmt.Errorf("GRP_LEAVE 未知状态 %q", status))
		}
		return
	}
	// 兼容测试桩(旧 Store 接口):授权判定在写事务外,仅测试使用。
	if !srv.grpPrecheck(sess, f, conv, uid, false) {
		return
	}
	// W6:群主退群会让群变成"无主"—— 直接拒,给明确出路:解散群或先转让群主。
	if role, err := srv.store.MemberRole(conv, uid); err != nil {
		srv.enqueueInternalErr(sess, f, err)
		return
	} else if role == "owner" {
		sess.Enqueue(errFromCode(ErrScopeDenied,
			"群主不能直接退群:请解散该群(或先转让群主)", f.RID))
		return
	}
	if err := srv.store.LeaveConv(conv, uid); err != nil {
		if errors.Is(err, errConvMissing) {
			// M-3③:会话不存在 → ERR_CONV_NOT_FOUND(不再与「非成员」同码),
			// message 不含 store 原始错误串。
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return
		}
		srv.enqueueInternalErr(sess, f, err)
		return
	}
	srv.revokeConvMemberTempShares(conv, uid, "conv_member_left")
	sess.Enqueue(ackFrame(f.RID, nil))
	srv.notifyGroupChange(conv, uid, sess)
}

// grpPrecheck 群成员管理公共前置:①会话存在 ②非 p2p(否则 ERR_SCOPE_DENIED)
// ③请求者为成员(否则 ERR_NOT_MEMBER)④needOwner 时角色须为 owner(否则
// ERR_SCOPE_DENIED)。通过返回 true;失败已回 ERR 帧。
func (srv *Server) grpPrecheck(sess *Session, f *frame.Frame, conv, uid string, needOwner bool) bool {
	typ, err := srv.store.ConvType(conv)
	if err != nil {
		if errors.Is(err, errConvMissing) {
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return false
		}
		srv.enqueueInternalErr(sess, f, err)
		return false
	}
	if typ != "grp" {
		sess.Enqueue(errFromCode(ErrScopeDenied, "p2p 会话不支持群成员管理(§7)", f.RID))
		return false
	}
	// 冻结闸:加人/踢人属写操作,冻结期间一律拒;退群(needOwner=false)放行
	// ——冻结不该把人关在群里。
	if needOwner {
		if frozen, _, found, cerr := srv.store.ConvState(conv); cerr != nil {
			srv.enqueueInternalErr(sess, f, cerr)
			return false
		} else if found && frozen {
			sess.Enqueue(errFromCode(ErrConvFrozen, "会话已被管理员冻结,暂不能变更成员(§7)", f.RID))
			return false
		}
	}
	role, err := srv.store.MemberRole(conv, uid)
	if err != nil {
		srv.enqueueInternalErr(sess, f, err)
		return false
	}
	if role == "" {
		sess.Enqueue(errFromCode(ErrNotMember, "非会话成员(§7)", f.RID))
		return false
	}
	if needOwner && role != "owner" && role != "admin" {
		sess.Enqueue(errFromCode(ErrScopeDenied, "仅群主或群管理员可加人/踢人(§7)", f.RID))
		return false
	}
	return true
}

// notifyGroupChange 成员变更通知:向会话其他在线成员投递 NOTE(conv_id+type=kp,
// 触发客户端刷新成员列表;复用既有 NOTE 词表,不发明新 enum)。发起连接跳过。
func (srv *Server) notifyGroupChange(conv, uid string, skip *Session) {
	ty := "kp"
	srv.deliver(conv, frame.MustJSONFrame(frame.TypeNote, 0, frame.NotePayload{
		ConvID: &conv, Type: &ty, UserID: uid,
	}), skip)
}

// ------------------------------------------------------------------ 共用

// requireMember 成员判定统一入口(false=已回 ERR,调用方直接 return)。
func (srv *Server) requireMember(sess *Session, f *frame.Frame, conv, uid string) bool {
	ok, err := srv.store.IsMember(conv, uid)
	if err != nil {
		srv.enqueueInternalErr(sess, f, err)
		return false
	}
	if !ok {
		// L-7:区分「会话不存在」(ERR_CONV_NOT_FOUND)与「存在但非成员」
		// (ERR_NOT_MEMBER)。IsMember 对两种情况都回 false,故回查存在性;
		// 存在性查询失败时保守回 NOT_MEMBER(不泄露内部错误)。
		exists, e := srv.store.ConvExists(conv)
		if e == nil && !exists {
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return false
		}
		// 已解散:成员关系已清空,但会话行还在(审计保留)。对客户端必须等价于
		// "不存在" —— 回 ERR_NOT_MEMBER 会让它认为还能重试/刷新后无限重试。
		if _, dissolved, _, ce := srv.store.ConvState(conv); ce == nil && dissolved {
			sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
			return false
		}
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
	// 广播投递帧 rid 恒 0(PROTOCOL §2.1:rid=0 保留给无请求关联的服务端主动帧;
	// 跨连接投递必须复制并改写 RID)。此前原样转发发送方的 rid,接收端会把自己
	// 某次请求的 rid 与投递帧撞号,把别人的消息误判成应答(前端已实测复现)。
	// 载荷只读,可共享底层数组;每次投递一份独立帧头,避免同一指针被多会话排队后
	// 被任何一方改写。
	for _, id := range ids {
		for _, s := range srv.registry.SessionsOf(id) {
			if s == skip {
				continue
			}
			s.Enqueue(&frame.Frame{Header: frame.Header{Ver: fr.Ver, Type: fr.Type, Flags: fr.Flags, RID: 0}, Payload: fr.Payload})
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

// head 自由 JSON 轻校验上限(L-5:键数 ≤16、单值 ≤1KB;§4.3 head 为预留键
// 对象,不是任意大 blob 的旁路)。值长度按「该值序列化后的字节数」计。
const (
	maxHeadKeys       = 16
	maxHeadValueBytes = 1024
)

// DefaultAttachmentsMax 附件条数缺省上限(协议 §4.3 ≤8;config.Messages.
// AttachmentsMax 覆盖)。
const DefaultAttachmentsMax = 8

// msgAttachmentsMax 当前生效附件上限(未注入/非正值回落到协议缺省 8)。
func (srv *Server) msgAttachmentsMax() int {
	if srv != nil && srv.attachmentsMax > 0 {
		return srv.attachmentsMax
	}
	return DefaultAttachmentsMax
}

// validateHead head 轻校验(L-5/M-5):键数、单值体积、reply/mentions/
// attachments 类型与附件条数。返回 error 即业务拒绝(回 ERR_BAD_REQUEST)。
func validateHead(head map[string]any, maxAttachments int) error {
	if head == nil {
		return nil
	}
	if len(head) > maxHeadKeys {
		return fmt.Errorf("head 键数 %d 超上限 %d(§4.3)", len(head), maxHeadKeys)
	}
	for k, v := range head {
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Errorf("head.%s 不是合法 JSON 值", k)
		}
		if len(b) > maxHeadValueBytes {
			return fmt.Errorf("head.%s 单值超 1KB(§4.3)", k)
		}
	}
	if v, ok := head["reply"]; ok {
		switch n := v.(type) {
		case float64:
			if n < 0 || n != float64(uint64(n)) {
				return fmt.Errorf("head.reply 须为非负整数 seq(§4.3)")
			}
		case json.Number:
			if i, err := n.Int64(); err != nil || i < 0 {
				return fmt.Errorf("head.reply 须为非负整数 seq(§4.3)")
			}
		default:
			return fmt.Errorf("head.reply 须为非负整数 seq(§4.3)")
		}
	}
	if v, ok := head["mentions"]; ok {
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("head.mentions 须为数组(§4.3)")
		}
		for _, it := range arr {
			if _, ok := it.(string); !ok {
				return fmt.Errorf("head.mentions 元素须为 user_id 字符串(§4.3)")
			}
		}
	}
	if v, ok := head["attachments"]; ok {
		arr, ok := v.([]any)
		if !ok {
			return fmt.Errorf("head.attachments 须为数组(§4.3)")
		}
		if maxAttachments > 0 && len(arr) > maxAttachments {
			return fmt.Errorf("head.attachments 条数 %d 超上限 %d(§4.3)",
				len(arr), maxAttachments)
		}
	}
	return nil
}

// enqueueMsgInsertErr 消息落库错误统一映射:会话不存在 → ERR_CONV_NOT_FOUND,
// 其余 → ERR_INTERNAL(§7;原始错误串只进日志)。
func (srv *Server) enqueueMsgInsertErr(sess *Session, f *frame.Frame, err error) {
	if errors.Is(err, errConvMissing) {
		sess.Enqueue(errFromCode(ErrConvNotFound, "会话不存在(§7)", f.RID))
		return
	}
	srv.enqueueInternalErr(sess, f, err)
}

// headAttachmentFileIDs 从 head.attachments 提取 file_id 列表(§4.3;元素含
// file_id 键)。非数组/元素非法一律忽略(容错不报错);空 file_id 跳过。
func headAttachmentFileIDs(head map[string]any) []string {
	raw, ok := head["attachments"]
	if !ok {
		return nil
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	ids := make([]string, 0, len(arr))
	for _, it := range arr {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if fid, ok := m["file_id"].(string); ok && fid != "" {
			ids = append(ids, fid)
		}
	}
	return ids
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
