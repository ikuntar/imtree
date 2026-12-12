// 消息事务辅助:conv.seq 事务内递增、client_msg_id 幂等插入、ready→linked
// 与消息 INSERT 同事务的文件挂接(PARAMS Q13「单库红利」、PROTOCOL §4.1/§4.2)。
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mattn/go-sqlite3"
)

// ErrNotFound 语义化未命中(邀请核销 affected=0 等路径复用,Q10)。
var ErrNotFound = errors.New("store: 未找到")

// IdempotencyWindowSecs 是 client_msg_id 幂等窗(30 天)。
//
// 拍板(Q12):幂等判定「限窗」而非「删消息」——窗口内同 (conv_id,client_msg_id)
// 视为同一消息(回原 seq + duplicate)、窗口外同 client_msg_id 视为新消息(取新
// seq、正常广播)。历史消息永久保留:窗口只约束「去重判定」,从不触碰存量行
// (幂等窗 ≠ 消息删除;撤回/编辑的原地墓碑语义不受影响)。
//
// 落地方式:幂等命中探测加 created_at >= now-30d 条件;DDL 侧的
// ux_messages_client_msg 已由 migrateIdempotencyWindow(store.go)放宽为非唯一
// 索引,否则窗口外的同 cmid 插入会被旧 UNIQUE 约束误拒。
const IdempotencyWindowSecs int64 = 30 * 24 * 3600

// InsertMessage 在单写事务内:①UPDATE conversations SET seq=seq+1 取回新 seq
// (§4.1 事务内递增;回滚整体作废=不消耗号);②INSERT messages。
// clientMsgID 非空且**幂等窗内(createdAt-30d)**命中同 conv 已有行 → 不新增,
// 返回原 seq + duplicate=true(§4.2/Q12:窗口外视为新消息,msg 永久保留)。
// 单 writer 串行化保证「先查窗内再插」无竞态(Q8),故窗口语义不依赖唯一索引。
func (d *DB) InsertMessage(ctx context.Context, convID, senderID, clientMsgID,
	kind, body, attachments, head string, createdAt int64) (seq int64, duplicate bool, err error) {

	err = d.InTx(ctx, func(tx *sql.Tx) error {
		// ① 幂等前置探测:同 conv 同 client_msg_id **且落在 30 天窗口内**已有行
		// → 返回原 seq,不占新号(§4.2);窗口外的同 cmid 走正常插入(新 seq)。
		if clientMsgID != "" {
			var dup int64
			// 强制走 (conv_id, client_msg_id) 幂等索引:仅按 conv_id 的
			// 主键扫描会在长会话里退化为 7 万行全扫(实测单条消息 45k
			// 页读、2.5s);索引命中通常 0~1 行,ORDER BY 只对命中行排序。
			e := tx.QueryRow(
				`SELECT seq FROM messages INDEXED BY ix_messages_client_msg
				 WHERE conv_id=? AND client_msg_id=? AND created_at>=?
				 ORDER BY seq DESC LIMIT 1`,
				convID, clientMsgID, createdAt-IdempotencyWindowSecs).Scan(&dup)
			switch {
			case e == nil:
				seq, duplicate = dup, true
				return nil // 命中幂等:整个事务只读,零副作用
			case !errors.Is(e, sql.ErrNoRows):
				return fmt.Errorf("store: 幂等探测: %w", e)
			}
		}

		// ② seq 事务内递增(§4.1):UPDATE 后同事务读回,单 writer 无竞态
		if _, e := tx.Exec(`UPDATE conversations SET seq = seq + 1 WHERE id=?`, convID); e != nil {
			return fmt.Errorf("store: seq 递增: %w", e)
		}
		var cur int64
		if e := tx.QueryRow(`SELECT seq FROM conversations WHERE id=?`, convID).Scan(&cur); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrNotFound // 会话不存在 → 回滚,seq 未消耗
			}
			return fmt.Errorf("store: seq 回读: %w", e)
		}
		seq = cur

		// ③ 插入消息行;NULL 化空串字段(schema:attachments/head/body 可 NULL)
		_, e := tx.Exec(
			`INSERT INTO messages(conv_id,seq,sender_id,client_msg_id,kind,body,attachments,head,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?)`,
			convID, seq, nullStr(senderID), nullStr(clientMsgID), kind,
			nullStr(body), nullStr(attachments), nullStr(head), createdAt)
		if e != nil {
			// 唯一/主键约束冲突:幂等窗判定已放宽为非唯一索引(见
			// migrateIdempotencyWindow),此分支仅作防御兜底——若仍有并发写者
			// 绕过单写队列,窗口内同 cmid 冲突按幂等命中处理。
			if isUniqueViolation(e) && clientMsgID != "" {
				var dup int64
				if e2 := tx.QueryRow(`SELECT seq FROM messages INDEXED BY ix_messages_client_msg
					WHERE conv_id=? AND client_msg_id=? AND created_at>=?`,
					convID, clientMsgID, createdAt-IdempotencyWindowSecs).Scan(&dup); e2 == nil {
					seq, duplicate = dup, true
					return nil
				}
			}
			return fmt.Errorf("store: 消息插入(seq=%d): %w", seq, e)
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return seq, duplicate, nil
}

// CreateConv 建会话+成员(单事务,§4.1;首成员=owner)。
// convID/convType 由调用方给(id 稳定原则,type=p2p|grp)。
func (d *DB) CreateConv(ctx context.Context, convID, convType, createdBy string,
	memberIDs []string, now int64) error {
	if convID == "" || len(memberIDs) == 0 {
		return fmt.Errorf("store: 建会话缺 id 或成员")
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO conversations (id, type, seq, created_by, created_at) VALUES (?, ?, 0, ?, ?)`,
			convID, convType, createdBy, now); err != nil {
			return err
		}
		for i, uid := range memberIDs {
			role := "member"
			if i == 0 {
				role = "owner" // 首成员=owner(schema role CHECK)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO conversation_members (conv_id, user_id, role, last_read_seq, joined_at)
				 VALUES (?, ?, ?, 0, ?)`, convID, uid, role, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// AttachFileToMessage 文件挂接(单文件):委托 AttachFilesToMessage 的多附件原子
// 核心(ready→linked 置位 + messages INSERT 同一事务,Q13「单库红利」)。文件状态
// 非 ready / 非属主 → ErrNotFound(保持既有单文件调用语义,上层引导重传)。
func (d *DB) AttachFileToMessage(ctx context.Context, fileID string,
	msg *MessageDraft) (seq int64, duplicate bool, err error) {

	seq, res, err := d.AttachFilesToMessage(ctx, msg, []string{fileID})
	if err != nil {
		return 0, false, err
	}
	switch res {
	case AttachDuplicate:
		return seq, true, nil
	case AttachNotReady, AttachNotFound:
		return 0, false, ErrNotFound // 既有单文件语义:状态不符/不存在统一 ErrNotFound
	}
	return seq, false, nil
}

// MessageDraft 挂接/插入的载荷(字段语义见 schema.sql messages 表头,Q12)。
type MessageDraft struct {
	ConvID      string
	SenderID    string
	ClientMsgID string
	Kind        string // text|image|file|audio|video|edit|revoke
	Body        string
	Attachments string // JSON 数组字符串
	Head        string
	CreatedAt   int64
}

// RevokeMessage 撤回:原地改写**原行**为墓碑(kind='revoke'、清 body/attachments、
// 清 head(原回复引用/附件线索随墓碑一起失效),不占新 seq、禁止物理删行
// (PROTOCOL §4.3/Q12)。
// 附带 files.ref_count 维护:被引用文件引用 -1(GC 判据联动,Q13)。引用来源
// 同时包含 messages.attachments 与 head 里的可选 "attachments" 数组(同一
// [{file_id,...}] schema,按 fid 去重,避免双计);撤回最后一条引用时文件回到
// ready 并清 conv_id/linked_at(不再构成任何会话的挂接件,§7 不变式)。
//
// 变更计数(第三批需求 #2 方案 A):撤回同样不产生新 seq,离线客户端靠 rev 才能
// 发现「这条已经被撤了」。故在同一事务内先 bump 会话 rev,再把 rev 与
// updated_at(revokedAt,毫秒)随墓碑一起写回;updated_at/rev 此前**没落库**
// (revokedAt 参数被忽略),这里补齐。幂等:已是 revoke 的行直接 return,
// 不 bump(重复撤回不得制造虚假变更),ref_count 也不再递减。
func (d *DB) RevokeMessage(ctx context.Context, convID string, targetSeq int64, revokedAt int64) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		var att sql.NullString
		var head, kind string
		e := tx.QueryRow(`SELECT kind, attachments, COALESCE(head,'') FROM messages WHERE conv_id=? AND seq=?`,
			convID, targetSeq).Scan(&kind, &att, &head)
		if errors.Is(e, sql.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return e
		}
		if kind == "revoke" {
			return nil // 幂等:重复撤回已墓碑行
		}
		// 变更计数:先 bump 会话 rev 并回读,再随墓碑一次写回本行
		newRev, e := bumpConvRev(tx, convID)
		if e != nil {
			return e
		}
		// 墓碑改写:body/attachments/head 置 NULL(FTS 触发器据此摘索引,
		// Q16「墓碑不进索引」;head 里的回复/附件线索不得在墓碑上残留)。
		if _, e = tx.Exec(`UPDATE messages SET rev=?, updated_at=?, kind='revoke',
			body=NULL, attachments=NULL, head=NULL
			WHERE conv_id=? AND seq=?`, newRev, revokedAt, convID, targetSeq); e != nil {
			return e
		}
		// 引用计数递减(GC「引用 0」判据,Q13):attachments 与 head.attachments
		// 两个来源合并去重,同一文件只减一次。最后一个引用撤销时文件回 ready 并
		// 解除会话挂接(conv_id/linked_at 置 NULL),否则会留下「linked 但引用 0」
		// 的孤儿行——既违 §7 不变式,也让非成员鉴权按 conv_id 误放行。
		var fids []string
		if att.Valid && att.String != "" {
			fids = append(fids, fileIDsFromJSON(att.String)...)
		}
		fids = append(fids, fileIDsFromHeadJSON(head)...)
		seen := make(map[string]struct{}, len(fids))
		for _, fid := range fids {
			if fid == "" {
				continue
			}
			if _, dup := seen[fid]; dup {
				continue
			}
			seen[fid] = struct{}{}
			if _, e = tx.Exec(`UPDATE files
   SET ref_count = CASE WHEN ref_count > 1 THEN ref_count - 1 ELSE 0 END,
       status    = CASE WHEN status = 'linked' AND ref_count <= 1 THEN 'ready' ELSE status END,
       conv_id   = CASE WHEN ref_count <= 1 THEN NULL ELSE conv_id END,
       linked_at = CASE WHEN status = 'linked' AND ref_count <= 1 THEN NULL ELSE linked_at END
 WHERE id = ?`, fid); e != nil {
				return e
			}
		}
		return nil
	})
}

// MessageMeta 取撤回授权所需的目标行元信息(sender/创建时间/kind)。
//
// 为什么单独一条:撤回的授权规则是「作者(120 秒内)或管理员」,必须在改写墓碑
// **之前**判定;把判定所需的最小列单独读出,避免在 store 层掺入角色/策略。
// 目标行不存在 → found=false(上层按 ERR_MSG_NOT_FOUND 处理)。
func (d *DB) MessageMeta(ctx context.Context, convID string, seq int64) (senderID string, createdAt int64, found bool, err error) {
	var s sql.NullString
	e := d.QueryRow(ctx, `SELECT sender_id, created_at FROM messages WHERE conv_id=? AND seq=?`,
		convID, seq).Scan(&s, &createdAt)
	if errors.Is(e, sql.ErrNoRows) {
		return "", 0, false, nil
	}
	if e != nil {
		return "", 0, false, fmt.Errorf("store: 读消息元信息(seq=%d): %w", seq, e)
	}
	return s.String, createdAt, true, nil // 系统消息 sender_id 为 NULL → 空串(无人是作者)
}

// EditMessage 编辑 = 原地 UPDATE(§4.3,Q12「单真相,不用 Matrix 追加式」):
// 不产生新 seq、不改 client_msg_id;仅原 sender 可编辑。单写队列内先探测目标行
// (存在性/作者/当前 head/edit_count),再条件 UPDATE(WHERE conv_id+seq+sender_id);
// RowsAffected==0 由前置探测区分「不存在(found=false)」/「非作者(author=false)」。
// head JSON 同步 edited_at(epoch 毫秒)/edit_count,editedAt 同写列(§4.3)。
func (d *DB) EditMessage(ctx context.Context, convID, senderID string, targetSeq int64,
	body, head string, editedAt int64) (found, author bool, editCount int64, err error) {

	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var curSender sql.NullString
		var curCount int64
		var curHead sql.NullString
		var curKind string
		e := tx.QueryRow(`SELECT sender_id, edit_count, head, kind FROM messages WHERE conv_id=? AND seq=?`,
			convID, targetSeq).Scan(&curSender, &curCount, &curHead, &curKind)
		if errors.Is(e, sql.ErrNoRows) {
			return nil // found=false:目标行不存在 → 上层回 ERR_MSG_NOT_FOUND
		}
		if e != nil {
			return fmt.Errorf("store: 编辑探测(seq=%d): %w", targetSeq, e)
		}
		found = true
		// 墓碑是终态(W1):撤回后 author 仍保留 sender_id,若不挡,作者可以 edit
		// 把 body 写回来 —— 撤回就成了"假撤回"(管理员审核场景尤其致命)。
		if curKind == "revoke" {
			return nil // author=false → 上层回 ERR_SCOPE_DENIED
		}
		if !curSender.Valid || curSender.String != senderID {
			return nil // author=false:非作者(含系统消息 sender_id IS NULL)→ ERR_SCOPE_DENIED
		}
		// 作者比对通过 → author 必须置 true(2026-10-22 修复:此前漏置,导致
		// UPDATE 已落库、上层却按 author=false 回 ERR_SCOPE_DENIED,且不重投)。
		author = true
		editCount = curCount + 1
		base := head
		if base == "" {
			base = curHead.String // 客户端未改 head:保留原值,仅叠加编辑元数据
		}
		merged := mergeHeadEditMeta(base, editedAt, editCount)
		res, e := tx.Exec(
			`UPDATE messages SET body=?, head=?, edited_at=?, edit_count=?
			 WHERE conv_id=? AND seq=? AND sender_id=?`,
			nullStr(body), nullStr(merged), editedAt, editCount, convID, targetSeq, senderID)
		if e != nil {
			return fmt.Errorf("store: 消息编辑(seq=%d): %w", targetSeq, e)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			found, author = true, false // 防御:条件不匹配则降级为非作者
			return nil
		}
		// 变更计数(第三批需求 #2 方案 A):同一事务内 bump 会话 rev → 回读 →
		// 写回本行的 rev/updated_at。放在 UPDATE **成功之后**:目标不存在、
		// 非作者、条件不匹配三条路径都已在上面提前 return,绝不会碰 rev
		// (rev 是离线补拉的唯一线索,误 bump 等于给所有客户端发噪音)。
		newRev, e := bumpConvRev(tx, convID)
		if e != nil {
			return e
		}
		if _, e := tx.Exec(
			`UPDATE messages SET rev=?, updated_at=? WHERE conv_id=? AND seq=?`,
			newRev, editedAt, convID, targetSeq); e != nil {
			return fmt.Errorf("store: 编辑变更标记(seq=%d): %w", targetSeq, e)
		}
		return nil
	})
	if err != nil {
		return false, false, 0, err
	}
	return found, author, editCount, nil
}

// mergeHeadEditMeta 把编辑元数据(edited_at epoch 毫秒 / edit_count)并入 head JSON;
// base 非法 JSON 时退化为仅含元数据的对象(存储层不因客户端脏 head 报错)。
func mergeHeadEditMeta(base string, editedAt, editCount int64) string {
	m := map[string]any{}
	if base != "" {
		_ = json.Unmarshal([]byte(base), &m) // 残缺 head 容错:解析失败则丢弃,只留元数据
	}
	if m == nil {
		m = map[string]any{}
	}
	m["edited_at"] = editedAt
	m["edit_count"] = editCount
	b, err := json.Marshal(m)
	if err != nil {
		return base
	}
	return string(b)
}

// AdvanceReadSeq 推进已读水位(§2.3):条件 UPDATE 仅在新值 > 旧值(WHERE
// last_read_seq < ?)时生效,单调不回退;非成员/回退值 → affected=0 → 静默 no-op。
func (d *DB) AdvanceReadSeq(ctx context.Context, convID, userID string, seq int64) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		// W5:水位夹到会话当前 seq。客户端自报 1e9 若照收,未读计数会永久归零,
		// 且该假水位会经 members_read 广播成"对端已读"。
		var maxSeq int64
		if e := tx.QueryRow(`SELECT seq FROM conversations WHERE id=?`, convID).Scan(&maxSeq); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return nil // 会话不存在:静默 no-op(与"非成员"同口径)
			}
			return fmt.Errorf("store: 读会话水位: %w", e)
		}
		if seq > maxSeq {
			seq = maxSeq
		}
		if _, e := tx.Exec(
			`UPDATE conversation_members SET last_read_seq=?
			 WHERE conv_id=? AND user_id=? AND last_read_seq < ?`,
			seq, convID, userID, seq); e != nil {
			return fmt.Errorf("store: 已读水位推进: %w", e)
		}
		return nil // affected=0 亦合法:回退/非成员均静默拒绝(单调不回退)
	})
}

// IsMember 会话成员判定(§5.4 下载鉴权:属主之外,已挂接到会话的文件对该会话
// 成员可下)。conversation_members 主键 (conv_id,user_id) 命中即成员;不存在返回
// false,nil(非成员非错误,交由调用方统一回 404 不泄露存在性)。
func (d *DB) IsMember(ctx context.Context, convID, userID string) (bool, error) {
	var one int
	err := d.QueryRow(ctx,
		`SELECT 1 FROM conversation_members WHERE conv_id=? AND user_id=?`,
		convID, userID).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, fmt.Errorf("store: 成员判定: %w", err)
	}
}

// LastReadSeq 读用户在某会话的已读水位(未读计数/对端已读,§4.4);
// 无成员行返回 0(非成员视作未读)。
func (d *DB) LastReadSeq(ctx context.Context, convID, userID string) (int64, error) {
	var seq int64
	e := d.QueryRow(ctx,
		`SELECT last_read_seq FROM conversation_members WHERE conv_id=? AND user_id=?`,
		convID, userID).Scan(&seq)
	if errors.Is(e, sql.ErrNoRows) {
		return 0, nil
	}
	if e != nil {
		return 0, fmt.Errorf("store: 读已读水位: %w", e)
	}
	return seq, nil
}

// fileIDsFromJSON 从 attachments JSON 数组提取 file_id 列表。
// 用标准库 encoding/json 解已知 schema [{file_id,...}](Q12),避免手写扫描。
func fileIDsFromJSON(s string) []string {
	var arr []struct {
		FileID string `json:"file_id"`
	}
	if err := jsonUnmarshalBytes([]byte(s), &arr); err != nil {
		return nil // 非法 JSON:引用维护降级为 no-op,由 manifest 对账兜底(Q14)
	}
	ids := make([]string, 0, len(arr))
	for _, a := range arr {
		if a.FileID != "" {
			ids = append(ids, a.FileID)
		}
	}
	return ids
}

// fileIDsFromHeadJSON 从 head JSON 对象的可选 "attachments" 数组提取 file_id。
// head 是 JSON 对象,其 attachments 与 messages.attachments 同 schema
// ([{file_id,...}]);缺省/非法 JSON 一律 nil(引用维护降级为 no-op,不阻断撤回)。
func fileIDsFromHeadJSON(s string) []string {
	if s == "" {
		return nil
	}
	var obj struct {
		Attachments json.RawMessage `json:"attachments"`
	}
	if err := jsonUnmarshalBytes([]byte(s), &obj); err != nil {
		return nil
	}
	if len(obj.Attachments) == 0 {
		return nil
	}
	return fileIDsFromJSON(string(obj.Attachments))
}

// nullStr 空串 → NULL(schema 约定:body/attachments/head 等可 NULL)。
func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// isUniqueViolation 匹配 SQLite 唯一约束冲突:mattn 驱动的
// sqlite3.Error(ErrorCode= SQLITE_CONSTRAINT_UNIQUE/PRIMARY)或以错误串兜底。
func isUniqueViolation(err error) bool {
	var se sqlite3.Error
	if errors.As(err, &se) {
		return se.Code == sqlite3.ErrConstraint &&
			(se.ExtendedCode == sqlite3.ErrConstraintUnique ||
				se.ExtendedCode == sqlite3.ErrConstraintPrimaryKey)
	}
	return errStrContains(err, "UNIQUE constraint failed: messages.conv_id, messages.client_msg_id")
}
