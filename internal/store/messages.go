// 消息事务辅助:conv.seq 事务内递增、client_msg_id 幂等插入、ready→linked
// 与消息 INSERT 同事务的文件挂接(PARAMS Q13「单库红利」、PROTOCOL §4.1/§4.2)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/mattn/go-sqlite3"
)

// ErrNotFound 语义化未命中(邀请核销 affected=0 等路径复用,Q10)。
var ErrNotFound = errors.New("store: 未找到")

// InsertMessage 在单写事务内:①UPDATE conversations SET seq=seq+1 取回新 seq
// (§4.1 事务内递增;回滚整体作废=不消耗号);②INSERT messages。
// clientMsgID 非空且命中同 conv 已有行 → 不新增,返回原 seq + duplicate=true(§4.2)。
// 幂等窗 30 天(§4.2/v1 接受窗口边界,由 outbox 层保证;此处按唯一索引长期去重,
// 窗口裁剪属应用层策略,锚 PARAMS Q12/schema 注释)。
func (d *DB) InsertMessage(ctx context.Context, convID, senderID, clientMsgID,
	kind, body, attachments, head string, createdAt int64) (seq int64, duplicate bool, err error) {

	err = d.InTx(ctx, func(tx *sql.Tx) error {
		// ① 幂等前置探测:同 conv 同 client_msg_id 已有行 → 返回原 seq,不占新号(§4.2)
		if clientMsgID != "" {
			var dup int64
			e := tx.QueryRow(
				`SELECT seq FROM messages WHERE conv_id=? AND client_msg_id=?`,
				convID, clientMsgID).Scan(&dup)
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
			// 唯一索引竞态(理论上单 writer 串行不会发生;防御式映射为幂等命中)
			if isUniqueViolation(e) && clientMsgID != "" {
				var dup int64
				if e2 := tx.QueryRow(`SELECT seq FROM messages WHERE conv_id=? AND client_msg_id=?`,
					convID, clientMsgID).Scan(&dup); e2 == nil {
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

// AttachFileToMessage 文件挂接:ready→linked 置位与消息 INSERT 在**同一事务**
// (PARAMS Q13「单库红利」);files.ref_count +1(引用计数是 GC「引用 0」判据的落列)。
// 输入即 InsertMessage 的载荷集;文件状态非 ready(已回收/未完成)→ ErrNotFound,
// 上层回「文件已回收」错误码引导重传(Q13,禁止死循环重试)。
func (d *DB) AttachFileToMessage(ctx context.Context, fileID string,
	msg *MessageDraft) (seq int64, duplicate bool, err error) {

	err = d.InTx(ctx, func(tx *sql.Tx) error {
		// 幂等探测同 InsertMessage(挂接重发也走 client_msg_id 去重,§4.2)
		if msg.ClientMsgID != "" {
			var dup int64
			e := tx.QueryRow(`SELECT seq FROM messages WHERE conv_id=? AND client_msg_id=?`,
				msg.ConvID, msg.ClientMsgID).Scan(&dup)
			if e == nil {
				seq, duplicate = dup, true
				return nil
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return e
			}
		}

		// ready→linked:条件 UPDATE,affected=0 即状态不符(回滚 → 消息不插入)
		res, e := tx.Exec(`UPDATE files SET status='linked', linked_at=?
			WHERE id=? AND status='ready'`, msg.CreatedAt, fileID)
		if e != nil {
			return fmt.Errorf("store: 挂接置位: %w", e)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound // 文件不存在或非 ready(Q13)
		}

		// seq 事务内递增(同 InsertMessage ②)
		if _, e = tx.Exec(`UPDATE conversations SET seq = seq + 1 WHERE id=?`, msg.ConvID); e != nil {
			return e
		}
		var cur int64
		if e = tx.QueryRow(`SELECT seq FROM conversations WHERE id=?`, msg.ConvID).Scan(&cur); e != nil {
			return e
		}
		seq = cur

		if _, e = tx.Exec(
			`INSERT INTO messages(conv_id,seq,sender_id,client_msg_id,kind,body,attachments,head,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?)`,
			msg.ConvID, seq, nullStr(msg.SenderID), nullStr(msg.ClientMsgID), msg.Kind,
			nullStr(msg.Body), nullStr(msg.Attachments), nullStr(msg.Head), msg.CreatedAt); e != nil {
			return e
		}

		// 引用计数 +1(GC 判据,Q13;attachments JSON 由调用方组装,Q12 ≤8 项应用层校验)
		if _, e = tx.Exec(`UPDATE files SET ref_count = ref_count + 1 WHERE id=?`, fileID); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	return seq, duplicate, nil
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
// head.reply 记录),不占新 seq、禁止物理删行(PROTOCOL §4.3/Q12)。
// 附带 files.ref_count 维护:被引用文件引用 -1(GC 判据联动,Q13)。
func (d *DB) RevokeMessage(ctx context.Context, convID string, targetSeq int64, revokedAt int64) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		var att sql.NullString
		var kind string
		e := tx.QueryRow(`SELECT kind, attachments FROM messages WHERE conv_id=? AND seq=?`,
			convID, targetSeq).Scan(&kind, &att)
		if errors.Is(e, sql.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return e
		}
		if kind == "revoke" {
			return nil // 幂等:重复撤回已墓碑行
		}
		// 墓碑改写:body/attachments 置 NULL(FTS 触发器据此摘索引,Q16「墓碑不进索引」)
		if _, e = tx.Exec(`UPDATE messages SET kind='revoke', body=NULL, attachments=NULL
			WHERE conv_id=? AND seq=?`, convID, targetSeq); e != nil {
			return e
		}
		// 引用计数递减(GC「引用 0」判据,Q13;JSON 解析在应用层完成属二期,
		// 此处对已挂接文件粗粒度 -1 由 attachments 携带的 file_id 列表驱动)
		if att.Valid && att.String != "" {
			for _, fid := range fileIDsFromJSON(att.String) {
				if _, e = tx.Exec(`UPDATE files SET ref_count = CASE WHEN ref_count>0 THEN ref_count-1 ELSE 0 END
					WHERE id=?`, fid); e != nil {
					return e
				}
			}
		}
		return nil
	})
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
