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
// DissolveConv 解散会话。除墓碑与清成员外,同一事务内还要:
//   - 显式撤销该会话的 conv: 授权(revoked=1 + reason='conv_dissolved'),
//     不允许"行还在、没人匹配"的隐式失效成为终态(审计必须看得见);
//   - 把绑定到该会话的共享目录置 NULL(目录属于属主,不因会话消失而消失)。
//
// revoked 返回本次撤销的授权条数(审计 detail 用)。
func (d *DB) DissolveConv(ctx context.Context, convID, by string, now int64) (found, already, notOwner bool, revoked int, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var disAt sql.NullInt64
		var disBy sql.NullString
		var typ string
		e := tx.QueryRowContext(ctx,
			`SELECT type, dissolved_at, dissolved_by FROM conversations WHERE id=?`, convID).
			Scan(&typ, &disAt, &disBy)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		if disAt.Valid {
			// 已解散:只有原解散者(群主)能拿到幂等 200;其他人一律按
			// 「不存在」处理(404),避免用重复解散刺探会话存在性。
			if disBy.Valid && disBy.String == by {
				found = true
				already = true
			}
			return nil
		}
		var role string
		e = tx.QueryRowContext(ctx,
			`SELECT role FROM conversation_members WHERE conv_id=? AND user_id=?`, convID, by).Scan(&role)
		if errors.Is(e, sql.ErrNoRows) {
			return nil // 非成员:found 保持 false,上层回 404 抗枚举(M-1)
		}
		if e != nil {
			return e
		}
		if role != "owner" {
			found = true
			notOwner = true
			return nil
		}
		found = true
		if _, e := tx.ExecContext(ctx,
			`UPDATE conversations SET dissolved_at=?, dissolved_by=? WHERE id=?`, now, by, convID); e != nil {
			return e
		}
		// 清成员关系:此后 IsMember/MemberIDs/ListConvs 全按"不是成员"处理。
		if _, e := tx.ExecContext(ctx, `DELETE FROM conversation_members WHERE conv_id=?`, convID); e != nil {
			return e
		}
		// 撤销 conv: 授权(显式、留痕)
		res, e := tx.ExecContext(ctx, `UPDATE grants
			SET revoked=1, revoked_at=?, revoked_reason='conv_dissolved'
			WHERE principal=? AND revoked=0`, now, "conv:"+convID)
		if e != nil {
			return e
		}
		if n, e2 := res.RowsAffected(); e2 == nil {
			revoked = int(n)
		}
		// 解绑目录(只清绑定,不删行)
		if _, e := tx.ExecContext(ctx, `UPDATE shares SET bind_conv=NULL, public=0 WHERE bind_conv=?`, convID); e != nil {
			return e
		}
		// 服务绑定同样清空(ACL 随会话):会话已解散,残留 bind_conv 会让
		// 成员判定永远失败且留下悬空语义;行保留(服务属于属主/节点)。
		if _, e := tx.ExecContext(ctx, `UPDATE services SET bind_conv=NULL WHERE bind_conv=?`, convID); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return false, false, false, 0, fmt.Errorf("store: 解散会话: %w", err)
	}
	return found, already, notOwner, revoked, nil
}
