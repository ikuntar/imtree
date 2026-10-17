// MSG 附件挂接(§5/PROTOCOL §4.3「ready→linked 置位与 messages INSERT 同一
// 事务」)。与既有 AttachFileToMessage(单文件)共享本文件的原子挂接核心,差别在
// 支持一次挂接多个 file_id,并在条件 UPDATE(RowsAffected==0)时区分失败原因。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// AttachResult 附件挂接结果(api 层按此映射 §7 码:NotReady→ERR_FILE_NOT_READY,
// NotFound→ERR_FILE_NOT_FOUND)。
type AttachResult int

const (
	// AttachOK 全部挂接成功且消息落库。
	AttachOK AttachResult = iota
	// AttachDuplicate client_msg_id 幂等命中(seq=原 seq,零副作用)。
	AttachDuplicate
	// AttachNotReady 文件存在且归发送者但状态非 ready。
	AttachNotReady
	// AttachNotFound 文件不存在或非发送者所有。
	AttachNotFound
)

// errAttachAbort 内部哨兵:触发事务回滚但对外以 AttachResult 表达(不冒泡 error)。
var errAttachAbort = errors.New("store: 附件挂接中止")

// AttachFilesToMessage 多附件原子挂接:fileIDs 内每个文件须 owner_id=msg.SenderID
// 且 status='ready'(条件 UPDATE:ready→linked、ref_count+1、linked_at),与消息
// INSERT 同一事务(Q13「单库红利」)。任一文件失败整体回滚(无消息行、无 linked 置位)。
// client_msg_id 幂等命中(同 InsertMessage:**30 天窗内**同 conv 同 cmid)
// → AttachDuplicate(不新增行、不重复挂接);窗外的同 cmid 视为新消息(Q12),
// 此时附件的 ready 前置条件由文件侧状态机自然裁决(已 linked 的文件→NotReady)。
// fileIDs 为空时等价普通 InsertMessage 语义。
func (d *DB) AttachFilesToMessage(ctx context.Context, msg *MessageDraft, fileIDs []string) (seq int64, res AttachResult, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		// 幂等前置探测(同 InsertMessage:带 30 天幂等窗条件;命中即整事务只读)
		if msg.ClientMsgID != "" {
			var dup int64
			e := tx.QueryRow(`SELECT seq FROM messages WHERE conv_id=? AND client_msg_id=? AND created_at>=?
				ORDER BY seq DESC LIMIT 1`,
				msg.ConvID, msg.ClientMsgID, msg.CreatedAt-IdempotencyWindowSecs).Scan(&dup)
			if e == nil {
				seq, res = dup, AttachDuplicate
				return nil
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return fmt.Errorf("store: 挂接幂等探测: %w", e)
			}
		}

		// 逐文件条件 UPDATE:属主 + ready 才置 linked;未命中即回滚并记原因
		for _, fid := range fileIDs {
			if fid == "" {
				continue
			}
			r, e := tx.Exec(`UPDATE files SET status='linked', linked_at=?, conv_id=?, ref_count=ref_count+1
				WHERE id=? AND owner_id=? AND status='ready'`,
				msg.CreatedAt, msg.ConvID, fid, msg.SenderID)
			if e != nil {
				return fmt.Errorf("store: 附件挂接置位: %w", e)
			}
			if n, _ := r.RowsAffected(); n == 0 {
				res = classifyAttachFailure(tx, fid, msg.SenderID)
				return errAttachAbort
			}
		}

		// seq 事务内递增(同 InsertMessage ②)
		if _, e := tx.Exec(`UPDATE conversations SET seq = seq + 1 WHERE id=?`, msg.ConvID); e != nil {
			return fmt.Errorf("store: 挂接 seq 递增: %w", e)
		}
		var cur int64
		if e := tx.QueryRow(`SELECT seq FROM conversations WHERE id=?`, msg.ConvID).Scan(&cur); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("store: 挂接 seq 回读: %w", e)
		}
		seq = cur

		if _, e := tx.Exec(
			`INSERT INTO messages(conv_id,seq,sender_id,client_msg_id,kind,body,attachments,head,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?)`,
			msg.ConvID, seq, nullStr(msg.SenderID), nullStr(msg.ClientMsgID), msg.Kind,
			nullStr(msg.Body), nullStr(msg.Attachments), nullStr(msg.Head), msg.CreatedAt); e != nil {
			return fmt.Errorf("store: 挂接消息插入(seq=%d): %w", seq, e)
		}
		return nil
	})
	if errors.Is(err, errAttachAbort) {
		return 0, res, nil // 业务失败:回滚已发生,以 AttachResult 表达,err=nil
	}
	if err != nil {
		return 0, AttachOK, err
	}
	return seq, res, nil
}

// classifyAttachFailure 条件 UPDATE 未命中时判定原因(读同事务内文件行):
// 不存在或非属主 → AttachNotFound;存在且归发送者但非 ready → AttachNotReady。
func classifyAttachFailure(tx *sql.Tx, fileID, owner string) AttachResult {
	var ownerID, status string
	e := tx.QueryRow(`SELECT owner_id, status FROM files WHERE id=?`, fileID).Scan(&ownerID, &status)
	if errors.Is(e, sql.ErrNoRows) || ownerID != owner {
		return AttachNotFound
	}
	if status != "ready" {
		return AttachNotReady
	}
	return AttachNotFound
}
