// Package adapters:进程装配用的薄适配器(P1 收口集成)。
// 本包把 *store.DB / *auth.Service 接成 api.Store / api.Authenticator
// 小接口(见 internal/api/doc.go)——api 包自身不 import store/auth,
// 解耦在这里收口。约定:
//   - "会话/目标行不存在"归一化为 ErrConvMissing:串携带 api 私有哨兵
//     errConvMissing(doc.go)全文与 store 侧 "store: 未找到"(api/errors.go
//     storeErrToCode 双串匹配);errors.Is 亦可判;
//   - auth 失败必须回 *auth.Error 形态("ERR_XXX: ..." 前缀),
//     api.handleAuth 走 authErrToCode 前缀解析(§7)。
package adapters

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"imtree/internal/api"
	"imtree/internal/store"
)

// ErrConvMissing 适配器侧"会话/目标行不存在"归一化哨兵(可 errors.Is)。
// 串构造对齐 api:前半 = api/doc.go errConvMissing.Error() 原文,后半保留
// store 底层错误(含 "store: 未找到")→ api storeErrToCode 两条 Contains 皆命中。
var ErrConvMissing = errors.New("api: 会话或目标行不存在")

// StoreAdapter 把 *store.DB 适配为 api.Store 七方法(接口全集见
// internal/api/doc.go)。无状态,值即句柄;并发安全随 store.DB。
type StoreAdapter struct {
	DB *store.DB
}

// 编译期断言:适配器必须满足 api 的存储小接口。
var _ api.Store = (*StoreAdapter)(nil)

// NewStoreAdapter 构造适配器;不做 nil 检查(api 层缺依赖回 ERR_INTERNAL 兜底)。
func NewStoreAdapter(db *store.DB) *StoreAdapter { return &StoreAdapter{DB: db} }

// unwrapConv 把 store 侧"未找到"类错误归一化为 ErrConvMissing 语义,其余直通。
func unwrapConv(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("%w(store: 未找到: %v)", ErrConvMissing, err)
	}
	return err
}

// userPrincipalPrefix api 主凭证串前缀(与 internal/auth/auth.go userPrefix
// 同值;auth 该常量私有,此处按 PROTOCOL §2.3 文本重复,申报联动)。
const userPrincipalPrefix = "user:"

// stripPrincipal "user:<id>" → "<id>";裸 id 直通。
func stripPrincipal(id string) string { return strings.TrimPrefix(id, userPrincipalPrefix) }

// principalOf "<id>" → "user:<id>";已是主凭证串则直通。
func principalOf(id string) string {
	if strings.HasPrefix(id, userPrincipalPrefix) {
		return id
	}
	return userPrincipalPrefix + id
}

// InsertMessage 直通 store.DB.InsertMessage(seq 事务内递增 + client_msg_id
// 幂等**限 30 天窗**,§4.1/§4.2/Q12:窗内同 cmid 回原 seq,窗外视为新消息);
// seq int64→uint64、duplicate 原样透传。sender_id 剥前缀后进库
// (schema messages.sender_id FK→users.id 存裸 id)。
func (a *StoreAdapter) InsertMessage(convID, senderID, clientMsgID, kind, body,
	attachments, head string, createdAt int64) (uint64, bool, error) {

	seq, dup, err := a.DB.InsertMessage(context.Background(), convID,
		stripPrincipal(senderID), clientMsgID, kind, body, attachments, head, createdAt)
	if err != nil {
		return 0, false, unwrapConv(err)
	}
	return uint64(seq), dup, nil
}

// RevokeTarget 撤回墓碑化(store.RevokeMessage:原地改写原行、不占新 seq,§4.3)。
// store 侧不回传 seq,但目标即 (convID,targetSeq) → 成功时原样返回 targetSeq;
// 目标行/会话不存在 → store.ErrNotFound → ErrConvMissing。重复撤回已墓碑行
// 由 store 幂等吞掉(不报错)。
func (a *StoreAdapter) RevokeTarget(convID string, targetSeq uint64, now int64) (uint64, error) {
	if err := a.DB.RevokeMessage(context.Background(), convID, int64(targetSeq), now); err != nil {
		return 0, unwrapConv(err)
	}
	return targetSeq, nil
}

// MessageMeta 撤回授权元信息(G-14):sender 剥前缀与库里裸 id 对齐。
func (a *StoreAdapter) MessageMeta(convID string, targetSeq uint64) (string, int64, bool, error) {
	sender, createdAt, found, err := a.DB.MessageMeta(context.Background(), convID, int64(targetSeq))
	if err != nil {
		return "", 0, false, err
	}
	return sender, createdAt, found, nil
}

// ConvState 会话治理状态(api 帧面准入闸;见 store.ConvState)。
func (a *StoreAdapter) ConvState(convID string) (frozen, dissolved, found bool, err error) {
	st, ok, err := a.DB.ConvState(context.Background(), convID)
	if err != nil {
		return false, false, false, err
	}
	if !ok {
		return false, false, false, nil
	}
	return st.Frozen, st.Dissolved, true, nil
}

// UserRole 用户角色(撤回的「管理员可撤他人消息」判定)。
func (a *StoreAdapter) UserRole(userID string) (string, error) {
	var role string
	err := a.DB.QueryRow(context.Background(), `SELECT role FROM users WHERE id=?`,
		stripPrincipal(userID)).Scan(&role)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil // 用户不存在 → 空串(按非管理员处理)
		}
		return "", err
	}
	return role, nil
}

// AdvanceReadSeq 已读水位推进(store.AdvanceReadSeq,§2.3);userID 剥前缀。
func (a *StoreAdapter) AdvanceReadSeq(convID, userID string, seq uint64) error {
	return a.DB.AdvanceReadSeq(context.Background(), convID, stripPrincipal(userID), int64(seq))
}

// LastReadSeq 读已读水位(store.LastReadSeq,§4.4);userID 剥前缀,无成员行=0。
func (a *StoreAdapter) LastReadSeq(convID, userID string) (uint64, error) {
	seq, err := a.DB.LastReadSeq(context.Background(), convID, stripPrincipal(userID))
	if err != nil {
		return 0, err
	}
	return uint64(seq), nil
}

// CheckGrant 显式授权判定(grants;store 层自带裸/前缀双候选,这里原样透传)。
// devicePubkey=会话设备公钥(base64url 32B 文本);grant 带 cnf 时仅绑定设备可用。
func (a *StoreAdapter) CheckGrant(principal, resource, perm, devicePubkey string, now int64) (bool, error) {
	return a.DB.CheckGrant(context.Background(), principal, resource, perm, devicePubkey, now)
}

// InsertGrantBound 写带可选 cnf 设备绑定的授权(devicePubkey 空=不绑定设备)。
func (a *StoreAdapter) InsertGrantBound(ctx context.Context, id, principal, resource, perm, jti, issuedBy, cnfPubkey string, exp int64) error {
	return a.DB.InsertGrantBound(ctx, id, principal, resource, perm, jti, issuedBy, cnfPubkey, exp)
}

// ConvExists conversations 表存在性判定(ERR_CONV_NOT_FOUND)。
func (a *StoreAdapter) ConvExists(convID string) (bool, error) {
	var one int
	err := a.DB.QueryRow(context.Background(),
		`SELECT 1 FROM conversations WHERE id=?`, convID).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, err
	}
}

// IsMember conversation_members 成员判定(ERR_NOT_MEMBER);userID 主凭证串剥前缀。
func (a *StoreAdapter) IsMember(convID, userID string) (bool, error) {
	var one int
	err := a.DB.QueryRow(context.Background(),
		`SELECT 1 FROM conversation_members WHERE conv_id=? AND user_id=?`,
		convID, stripPrincipal(userID)).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, err
	}
}

// MemberIDs 全部成员裸 id → 主凭证串("user:<id>"),与 Registry 会话键
// (sess.UserID())同形态,保证 deliver→SessionsOf 对得上(§4.5)。
func (a *StoreAdapter) MemberIDs(convID string) ([]string, error) {
	rows, err := a.DB.Query(context.Background(),
		`SELECT user_id FROM conversation_members WHERE conv_id=?`, convID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, principalOf(id))
	}
	return ids, rows.Err()
}

// PullMessages 补拉:since_seq < seq ≤ since_seq+limit 升序含墓碑(§4.4);
// 顺带取会话当前 seq(不存在 → ErrConvMissing)。NULL 列经 IFNULL 归一空串,
// Tombstone = kind='revoke'(schema messages 表头,§4.3)。
func (a *StoreAdapter) PullMessages(convID string, sinceSeq uint64, limit int) ([]api.MsgRow, uint64, error) {
	// PARAMS:分页协议上限 500(sync_batch_size,Q16 全量档)/ 1024 防御界:
	// 调用方 limit 越界时归一化——limit<=0 会命中 SQLite `LIMIT 0`(空结果)
	// 或 `LIMIT -1`(无上限拉全表),>1024 则单次响应过大。
	if limit <= 0 || limit > 1024 {
		limit = 1024
	}
	var maxSeq int64
	err := a.DB.QueryRow(context.Background(),
		`SELECT seq FROM conversations WHERE id=?`, convID).Scan(&maxSeq)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, 0, fmt.Errorf("%w(PullMessages: conversations %q)", ErrConvMissing, convID)
	}
	if err != nil {
		return nil, 0, err
	}

	rows, err := a.DB.Query(context.Background(),
		`SELECT seq, IFNULL(sender_id,''), IFNULL(client_msg_id,''), kind,
		        IFNULL(body,''), IFNULL(head,''), created_at
		 FROM messages WHERE conv_id=? AND seq>? ORDER BY seq LIMIT ?`,
		convID, sinceSeq, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := make([]api.MsgRow, 0, limit)
	for rows.Next() {
		var r api.MsgRow
		var seq, createdAt int64
		if err := rows.Scan(&seq, &r.SenderID, &r.ClientMsgID, &r.Kind,
			&r.Body, &r.Head, &createdAt); err != nil {
			return nil, 0, err
		}
		r.Seq = uint64(seq)
		r.CreatedAt = createdAt
		r.Tombstone = r.Kind == "revoke" // §4.3:墓碑判定
		// sender_id 库内裸 id → 主凭证串(PULL 回填后 §2.3 sender_id 语义)
		if r.SenderID != "" {
			r.SenderID = principalOf(r.SenderID)
		}
		out = append(out, r)
	}
	return out, uint64(maxSeq), rows.Err()
}

// MaxSeq 会话当前最大 seq(conversations.seq,§4.1 单真相)。
func (a *StoreAdapter) MaxSeq(convID string) (uint64, error) {
	var seq int64
	err := a.DB.QueryRow(context.Background(),
		`SELECT seq FROM conversations WHERE id=?`, convID).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("%w(MaxSeq: conversations %q)", ErrConvMissing, convID)
	}
	if err != nil {
		return 0, err
	}
	return uint64(seq), nil
}

// ------------------------------------------------------- 群组成员管理(gap 补齐)

// stripAll 逐个剥 "user:" 前缀(群成员管理入参为客户端 user_id 数组)。
func stripAll(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, stripPrincipal(id))
	}
	return out
}

// ConvType 会话类型(p2p|grp)。
func (a *StoreAdapter) ConvType(convID string) (string, error) {
	t, err := a.DB.ConvType(context.Background(), convID)
	if err != nil {
		return "", unwrapConv(err)
	}
	return t, nil
}

// MemberRole 成员角色(owner/admin/member);非成员 → ""。
func (a *StoreAdapter) MemberRole(convID, userID string) (string, error) {
	return a.DB.MemberRole(context.Background(), convID, stripPrincipal(userID))
}

// AddMembersAs 单事务授权判定+加人(status 见 store.AddMembersAs)。
func (a *StoreAdapter) AddMembersAs(convID, actorID string, userIDs []string, now int64) (string, int, error) {
	return a.DB.AddMembersAs(context.Background(), convID, stripPrincipal(actorID), stripAll(userIDs), now)
}

// RemoveMemberAs 单事务授权判定+踢人(status 见 store.RemoveMemberAs)。
func (a *StoreAdapter) RemoveMemberAs(convID, actorID, targetID string) (string, error) {
	return a.DB.RemoveMemberAs(context.Background(), convID, stripPrincipal(actorID), stripPrincipal(targetID))
}

// LeaveConvAs 单事务角色判定+退群(status 见 store.LeaveConvAs)。
func (a *StoreAdapter) LeaveConvAs(convID, userID string) (string, error) {
	return a.DB.LeaveConvAs(context.Background(), convID, stripPrincipal(userID))
}

// MemberCount 会话当前成员数。
func (a *StoreAdapter) MemberCount(convID string) (int, error) {
	return a.DB.MemberCount(context.Background(), convID)
}

// AddMembers 加人;store.ErrGroupFull → api.ErrGroupFull(errors.Is 可判)。
func (a *StoreAdapter) AddMembers(convID string, userIDs []string, now int64) (int, error) {
	n, err := a.DB.AddMembers(context.Background(), convID, stripAll(userIDs), now)
	if errors.Is(err, store.ErrGroupFull) {
		return 0, api.ErrGroupFull
	}
	if errors.Is(err, store.ErrUnknownMember) {
		return 0, api.ErrUnknownMember
	}
	if err != nil {
		return 0, unwrapConv(err)
	}
	return n, nil
}

// RemoveMember 踢人(userID 剥前缀;未命中 → ErrConvMissing)。
func (a *StoreAdapter) RemoveMember(convID, userID string) error {
	return unwrapConv(a.DB.RemoveMember(context.Background(), convID, stripPrincipal(userID)))
}

// LeaveConv 退出(userID 剥前缀;未命中 → ErrConvMissing)。
func (a *StoreAdapter) LeaveConv(convID, userID string) error {
	return unwrapConv(a.DB.LeaveConv(context.Background(), convID, stripPrincipal(userID)))
}

// Members 会话成员裸 user_id 数组(PULL_RESP.members;不加主凭证前缀)。
func (a *StoreAdapter) Members(convID string) ([]string, error) {
	return a.DB.MemberIDs(context.Background(), convID)
}

// PushSubscribedMembers 会话成员中有活跃推送订阅的用户集合(api 可选面断言)。
func (a *StoreAdapter) PushSubscribedMembers(convID string) (map[string]bool, error) {
	return a.DB.PushSubscribedMembers(context.Background(), convID)
}

// AttachMessage MSG 附件挂接+落库(store.AttachFilesToMessage 多附件原子核心):
// senderID 剥前缀进库(messages.sender_id/ files.owner_id 存裸 id)。store.AttachResult
// 逐值映射为 api.AttachResult(枚举同序)。
func (a *StoreAdapter) AttachMessage(convID, senderID, clientMsgID, kind, body,
	attachments, head string, fileIDs []string, createdAt int64) (uint64, api.AttachResult, error) {

	msg := &store.MessageDraft{
		ConvID: convID, SenderID: stripPrincipal(senderID), ClientMsgID: clientMsgID,
		Kind: kind, Body: body, Attachments: attachments, Head: head, CreatedAt: createdAt,
	}
	seq, res, err := a.DB.AttachFilesToMessage(context.Background(), msg, fileIDs)
	if err != nil {
		return 0, api.AttachOK, unwrapConv(err)
	}
	return uint64(seq), api.AttachResult(res), nil
}

// ------------------------------------------------- nodes/shares 两表消费面

// UpsertNode 节点注册落库(api.handleSvcReg → nodes 表;幂等 upsert 语义)。
func (a *StoreAdapter) UpsertNode(ctx context.Context, id, name, addr string) error {
	return a.DB.UpsertNode(ctx, id, name, addr)
}

// ResolveActiveUser 节点属主标识(用户 id/用户名)→ 活跃裸 uid(节点资源跟随真实账号)。
func (a *StoreAdapter) ResolveActiveUser(ctx context.Context, ident string) (string, bool, error) {
	return a.DB.ResolveActiveUser(ctx, ident)
}

// SetNodeOwner 刷新 nodes.owner_id。
func (a *StoreAdapter) SetNodeOwner(ctx context.Context, nodeID, ownerID string) error {
	return a.DB.SetNodeOwner(ctx, nodeID, ownerID)
}

// SetNodeOffline 节点会话拆除 → nodes.tunnel_status='down'(幂等)。
func (a *StoreAdapter) SetNodeOffline(ctx context.Context, id string) error {
	return a.DB.SetNodeOffline(ctx, id)
}

// UpsertNodeShares 节点注册声明的共享目录批量 upsert(api.ShareDecl →
// store.ShareSpec;两包类型有意分离,见 api/shares.go)。ownerID=注册主体,
// 由 store 归一为 owner_id("user:" 剥前缀,agent/空 → NULL)。
func (a *StoreAdapter) UpsertNodeShares(ctx context.Context, nodeID, ownerID string, shares []api.ShareDecl) error {
	specs := make([]store.ShareSpec, 0, len(shares))
	for _, s := range shares {
		specs = append(specs, store.ShareSpec{Name: s.Name, Path: s.Path, BindConv: s.BindConv})
	}
	return a.DB.UpsertNodeShares(ctx, nodeID, ownerID, specs)
}

// ShareByService 按服务条目定位共享目录行(STREAM_OPEN ACL=会话第三条的取数面)。
func (a *StoreAdapter) ShareByService(ctx context.Context, nodeID, serviceID, serviceName string) (api.ShareInfo, bool, error) {
	sh, ok, err := a.DB.ShareByService(ctx, nodeID, serviceID, serviceName)
	if err != nil || !ok {
		return api.ShareInfo{}, ok, err
	}
	return api.ShareInfo{
		ID: sh.ID, NodeID: sh.NodeID, Name: sh.Name, Path: sh.Path,
		BindConv: sh.BindConv, Online: sh.Online,
	}, true, nil
}

// ------------------------------------------------- 节点自助注册状态消费面

// NodeEnrollment 节点自助注册/登记状态(api.nodeEnrollmentStore 接线面):
// 调 store.DB.NodeEnrollState;ErrNodeNotFound 归一为 Found=false(legacy/静态
// 节点,旧行为不变)。字段转换只在适配器层收口。
func (a *StoreAdapter) NodeEnrollment(ctx context.Context, nodeID string) (api.NodeEnrollState, error) {
	st, err := a.DB.NodeEnrollState(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNodeNotFound) {
			return api.NodeEnrollState{}, nil
		}
		return api.NodeEnrollState{}, err
	}
	return api.NodeEnrollState{
		Source:        st.EnrollmentSource,
		EnrolledBy:    st.EnrolledBy,
		OwnerID:       st.OwnerID,
		CertSerial:    st.CertSerial,
		LanCertSerial: st.LanCertSerial,
		Revoked:       st.Revoked,
		OwnerDisabled: st.OwnerDisabled,
		Found:         st.Found,
	}, nil
}

// RevokeTempSharesForConvMember 退群/踢群时级联撤销该成员通过群 svc:forward 签发的临时分享。
func (a *StoreAdapter) RevokeTempSharesForConvMember(ctx context.Context, convID, userID, reason string, now int64) ([]string, error) {
	return a.DB.RevokeTempSharesForConvMember(ctx, convID, userID, reason, now)
}
