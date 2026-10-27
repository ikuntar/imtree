// conv_gov.go:会话治理(冻结 / 解散)。冻结=平台治理(管理员),解散=群主权利。
//
// 为什么冻结不做成"删除会话":冻结要可逆,且历史必须留在原地(溯源/纠错)。
// 为什么解散不物理删行:messages 引用会话,删行会连带毁掉历史与审计主体;
// 解散=打墓碑(dissolved_at)+ 清空成员关系,于是所有"仅成员可用"的路径
// 自动变成"不是成员"(列表消失、发送 404),不需要在每个 handler 里再加闸。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ConvState 会话治理状态(found=false=会话不存在)。
type ConvState struct {
	Frozen    bool
	Dissolved bool
}

// ConvState 读会话治理状态(api 帧面发送/群操作前的准入闸)。
func (d *DB) ConvState(ctx context.Context, convID string) (ConvState, bool, error) {
	var frozen int
	var dissolved sql.NullInt64
	e := d.QueryRow(ctx,
		`SELECT frozen, dissolved_at FROM conversations WHERE id=?`, convID).Scan(&frozen, &dissolved)
	if errors.Is(e, sql.ErrNoRows) {
		return ConvState{}, false, nil
	}
	if e != nil {
		return ConvState{}, false, fmt.Errorf("store: 读会话状态: %w", e)
	}
	return ConvState{Frozen: frozen == 1, Dissolved: dissolved.Valid}, true, nil
}

// SetConvFrozen 冻结/解冻(管理员治理动作)。found=会话存在;changed=状态是否真的变了
// (幂等:重复冻结/解冻 changed=false,不重复写时间)。
func (d *DB) SetConvFrozen(ctx context.Context, convID string, frozen bool, by string, now int64) (found, changed bool, err error) {
	flag := 0
	var at, byVal any
	if frozen {
		flag, at, byVal = 1, now, by
	}
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var cur int
		e := tx.QueryRowContext(ctx, `SELECT frozen FROM conversations WHERE id=?`, convID).Scan(&cur)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if (cur == 1) == frozen {
			return nil
		}
		_, e = tx.ExecContext(ctx,
			`UPDATE conversations SET frozen=?, frozen_at=?, frozen_by=? WHERE id=?`,
			flag, at, byVal, convID)
		if e != nil {
			return e
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, false, fmt.Errorf("store: 冻结/解冻会话: %w", err)
	}
	return found, changed, nil
}

// DissolveConv 群主解散群:打墓碑 + 清空成员关系(消息与文件保留,审计可追溯)。
//   - already=true:已经解散过(幂等;调用方据 by 判定回 200 还是 404)
//   - notOwner=true:调用者不是群主(上层回 403)
//
// p2p 会话不允许解散(上层先判 type)。
func (d *DB) DissolveConv(ctx context.Context, convID, by string, now int64) (found, already, notOwner bool, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var disAt sql.NullInt64
		var typ string
		e := tx.QueryRowContext(ctx,
			`SELECT type, dissolved_at FROM conversations WHERE id=?`, convID).Scan(&typ, &disAt)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if disAt.Valid {
			already = true
			return nil
		}
		var role string
		e = tx.QueryRowContext(ctx,
			`SELECT role FROM conversation_members WHERE conv_id=? AND user_id=?`, convID, by).Scan(&role)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && role != "owner") {
			notOwner = true
			return nil
		}
		if e != nil {
			return e
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE conversations SET dissolved_at=?, dissolved_by=? WHERE id=?`, now, by, convID); e != nil {
			return e
		}
		// 清成员关系:此后 IsMember/MemberIDs/ListConvs 全按"不是成员"处理。
		if _, e := tx.ExecContext(ctx, `DELETE FROM conversation_members WHERE conv_id=?`, convID); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return false, false, false, fmt.Errorf("store: 解散会话: %w", err)
	}
	return found, already, notOwner, nil
}
